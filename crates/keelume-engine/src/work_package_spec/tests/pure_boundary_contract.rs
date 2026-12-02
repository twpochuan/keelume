//! Pure values and policy boundaries; no acquired Approved context, source, or owner retry.
use super::*;
use crate::work_package_spec::{
    WorkPackageSpecConfirmationStatusV1, WorkPackageSpecHumanConfirmationV1,
    WorkPackageSpecMutationQuoteV1, WorkPackageSpecScopeBaselineV1, WorkPackageSpecScopeDeltaV1,
    WorkPackageSpecWorksetPolicyDeltaV1,
};

#[test]
fn maintenance_index_pairs_equal_the_old_sorted_complete_values() {
    use crate::planning::coverage::{
        PlanCommitmentEndpointV3, PlanCommitmentSourceV1, PlanSourceAssignmentEntryV1,
        PlanSourceAssignmentV1,
    };
    use crate::work_package_spec::context::WorkPackageMaintenancePlanValuesV3;
    use keelume_model::Sha256Digest;
    use serde_json::{Value, json};

    fn hash(value: &Value) -> Sha256Digest {
        crate::compile::sha256(&keelume_model::canonicalize_json_value_v1(value).unwrap())
    }
    fn endpoint(support_b: bool, changed_literal: bool) -> PlanCommitmentEndpointV3 {
        let a = keelume_model::WorkPackageId::new("A").unwrap();
        let b = keelume_model::WorkPackageId::new("B").unwrap();
        let assignment = PlanSourceAssignmentV1 {
            owner_work_package_id: a.clone(),
            required_support: keelume_model::PlanResponsibilitySupportV1::WorkPackages {
                work_package_ids: if support_b { vec![b.clone()] } else { vec![] },
            },
            scope: if support_b { vec![a, b] } else { vec![a] },
        };
        let assignment_root = assignment.root().unwrap();
        // Goal sorts first by the old complete-value key, but requirement B
        // sorts first by its canonical source ID; keep both orders distinct.
        let mut sources = [
            json!({"kind":"goal"}),
            json!({"kind":"requirement","requirement_id":"B"}),
        ]
        .into_iter()
        .map(|reference| {
            let key = json!({"kind":"responsibility_source","source_ref":reference});
            let id = hash(&json!({"algorithm":"keelume.plan.commitment-source-id.v1","key":key}));
            PlanCommitmentSourceV1 {
                id: id.clone(),
                key,
                content: Value::Null,
                root: id,
            }
        })
        .collect::<Vec<_>>();
        sources.sort_by(|a, b| a.id.cmp(&b.id));
        for (index, source) in sources.iter_mut().enumerate() {
            source.content = json!({"content":{"text":format!("{}", 1 - index),
                "literal":{"$ref":"/not/a/bundle/leaf","assignment_ref":"literal","endpoint_ref":"literal"},
                "changed":changed_literal && index == 0},"assignment_ref":assignment_root});
            source.root = hash(&json!({"algorithm":"keelume.plan.commitment-source.v2",
                "key":source.key,"content":source.content}));
        }
        PlanCommitmentEndpointV3::from_parts(
            sources,
            vec![PlanSourceAssignmentEntryV1 {
                assignment_root,
                assignment,
            }],
        )
        .unwrap()
    }
    fn expanded_oracle(endpoint: &PlanCommitmentEndpointV3, ids: &[Sha256Digest]) -> Vec<Value> {
        let mut rows = endpoint.sources().iter().filter(|source| ids.contains(&source.id)).map(|source| {
            let assignment = &endpoint.assignments().iter()
                .find(|entry| json!(entry.assignment_root) == source.content["assignment_ref"])
                .unwrap().assignment;
            json!({"key":source.key,"content":{"content":source.content["content"],
                "owner_work_package_id":assignment.owner_work_package_id,"required_support":assignment.required_support,
                "scope":assignment.scope}})
        }).collect::<Vec<_>>();
        rows.sort_by_cached_key(|value| serde_json::to_string(value).unwrap());
        rows
    }
    let before_endpoint = endpoint(false, false);
    let before_ids = before_endpoint
        .sources()
        .iter()
        .map(|source| source.id.clone())
        .collect::<Vec<_>>();
    let before_oracle = expanded_oracle(&before_endpoint, &before_ids);
    let before = WorkPackageMaintenancePlanValuesV3::from_selected(
        before_endpoint.clone(),
        before_ids.clone(),
    )
    .unwrap();
    assert_eq!(before_oracle[0]["content"]["content"]["text"], "0");
    assert_eq!(before_endpoint.sources()[0].content["content"]["text"], "1");
    for (after_endpoint, take, expected) in [
        (endpoint(false, false), 2, true),
        (endpoint(false, true), 2, false),
        (endpoint(true, false), 2, false),
        (endpoint(false, false), 1, false),
    ] {
        let mut ids = after_endpoint
            .sources()
            .iter()
            .take(take)
            .map(|source| source.id.clone())
            .collect::<Vec<_>>();
        ids.reverse();
        assert_eq!(
            before_oracle == expanded_oracle(&after_endpoint, &ids),
            expected
        );
        let after = WorkPackageMaintenancePlanValuesV3::from_selected(after_endpoint, ids).unwrap();
        assert_eq!(before.same_complete_values_for_test(&after), expected);
        assert_eq!(after.same_complete_values_for_test(&before), expected);
    }
    // Private corruption bypasses constructors to prove that neither claimed
    // endpoint nor assignment roots are an exact equality shortcut.
    let mut different = endpoint(true, false);
    different.endpoint_root = before_endpoint.endpoint_root.clone();
    std::sync::Arc::make_mut(&mut different.assignments)[0].assignment_root =
        before_endpoint.assignments()[0].assignment_root.clone();
    for (source, original) in std::sync::Arc::make_mut(&mut different.sources)
        .iter_mut()
        .zip(before_endpoint.sources())
    {
        source.content["assignment_ref"] = original.content["assignment_ref"].clone();
        source.root = original.root.clone();
    }
    let different =
        WorkPackageMaintenancePlanValuesV3::from_selected(different, before_ids.clone()).unwrap();
    assert!(!before.same_complete_values_for_test(&different));
    assert!(
        WorkPackageMaintenancePlanValuesV3::from_selected(
            before_endpoint,
            [before_ids[0].clone(), before_ids[0].clone()]
        )
        .is_err()
    );
}

#[test]
fn current_track_fields_match_complete_v8_preimages_and_canonical_errors() {
    use crate::work_package_spec::live_replay::CanonicalWorkPackageTrackFieldsV7;
    use serde_json::{Value, json};

    let project = review_support::project().id;
    let generation = keelume_model::GenerationId::new(digest_number(998).as_str()).unwrap();
    let work_package = keelume_model::WorkPackageId::new("T-ENCODING").unwrap();
    let complete = |head: Value, reviewed: Value, latest: Value, direct: Value| {
        json!({"domain":"keelume/current/work_package-track/v8","track_version":8,
            "project_id":project,"generation_id":generation,"work_package_id":work_package,
            "head":head,"reviewed":reviewed,"latest_approval":latest,"direct_approvals":direct,"originals":[]})
    };
    let encode = |head, reviewed, latest, direct| {
        CanonicalWorkPackageTrackFieldsV7::new(
            &project,
            &generation,
            &work_package,
            head,
            reviewed,
            latest,
            direct,
            json!([]),
            json!([]),
        )
    };
    // Representation inputs, not fabricated Approved owner state. The public
    // lifecycle families independently exercise real typed endpoint retention.
    let rich = json!({"z":[null,false,true,i64::MIN,u64::MAX],
        "a/b":{"~":"quote\"∕backslash\\∕newline\n\u{0000}"},"é":"é","e\u{0301}":"e\u{0301}"});
    for (head, reviewed, latest, direct) in [
        (json!({}), Value::Null, Value::Null, json!([])),
        (
            rich.clone(),
            rich.clone(),
            rich.clone(),
            json!([rich.clone(), {"revision":2}]),
        ),
    ] {
        // The oracle uses the original inputs, never the new payload/root.
        let original = complete(
            head.clone(),
            reviewed.clone(),
            latest.clone(),
            direct.clone(),
        );
        let preimage = keelume_model::canonicalize_json_value_v1(&original).unwrap();
        let digest = crate::compile::sha256(&preimage);
        let expected_payload = keelume_model::canonicalize_json_value_v1(&json!({
            "work_package_id":work_package,"head":head,"reviewed":reviewed,
            "latest_approval":latest,"direct_approvals":direct,"originals":[],"track_digest":digest,
        }))
        .unwrap();
        let actual = encode(head, reviewed, latest, direct).unwrap();
        assert_eq!(actual.preimage(), preimage);
        assert_eq!(crate::compile::sha256(&actual.preimage()), digest);
        assert_eq!(actual.payload(&digest).unwrap().as_ref(), expected_payload);
    }
    for name in ["head", "reviewed", "latest_approval", "direct_approvals"] {
        let bad = json!({"a/b":[{"~":1.5}]});
        let mut original = complete(json!({}), Value::Null, Value::Null, json!([]));
        original[name] = bad;
        let expected = crate::work_package_spec::live_codec::bytes(&original).unwrap_err();
        let actual = encode(
            original["head"].clone(),
            original["reviewed"].clone(),
            original["latest_approval"].clone(),
            original["direct_approvals"].clone(),
        );
        let Err(actual) = actual else {
            panic!("non-canonical field was accepted")
        };
        assert_eq!(actual, expected);
    }
}

#[test]
fn work_package_original_semantics_bind_the_root_while_committed_receipts_bind_payload_bytes() {
    use crate::work_package_spec::live_replay::CanonicalWorkPackageTrackFieldsV7;
    use serde_json::json;
    let project = review_support::project().id;
    let generation = keelume_model::GenerationId::new(digest_number(998).as_str()).unwrap();
    let work_package = keelume_model::WorkPackageId::new("T-ORIGINAL").unwrap();
    // Encoding inputs only: this test cannot construct admitted owner authority.
    let semantics = json!([{"coordinate":{"sequence":7},"approval":{"reviewed_revision":2}}]);
    let encode = |facts: serde_json::Value, receipt: serde_json::Value| {
        CanonicalWorkPackageTrackFieldsV7::new(
            &project,
            &generation,
            &work_package,
            json!({}),
            json!(null),
            json!(null),
            json!([]),
            facts.clone(),
            json!([{"record":facts[0],"receipt":receipt}]),
        )
        .unwrap()
    };
    let staged = encode(semantics.clone(), json!(null));
    let committed = encode(semantics.clone(), json!({"event_digest":digest_number(4)}));
    let other_receipt = encode(semantics.clone(), json!({"event_digest":digest_number(5)}));
    let root = crate::compile::sha256(&staged.preimage());
    assert_eq!(staged.preimage(), committed.preimage());
    assert_eq!(committed.preimage(), other_receipt.preimage());
    assert_ne!(
        staged.payload(&root).unwrap(),
        committed.payload(&root).unwrap()
    );
    assert_ne!(
        committed.payload(&root).unwrap(),
        other_receipt.payload(&root).unwrap()
    );
    let mut changed = semantics;
    changed[0]["approval"]["reviewed_revision"] = json!(3);
    assert_ne!(staged.preimage(), encode(changed, json!(null)).preimage());
}

#[test]
fn work_package_original_receipt_requires_the_same_generation_and_full_coordinate() {
    use crate::work_package_spec::live::WorkPackageCurrentCoordinateV2;
    use crate::work_package_spec::live_replay::validate_original_receipt;
    let generation = keelume_model::GenerationId::new(digest_number(901).as_str()).unwrap();
    let coordinate = WorkPackageCurrentCoordinateV2::from_parts(
        keelume_model::OperationEpoch::new(2).unwrap(),
        digest_number(902),
        7,
    )
    .unwrap();
    let receipt = keelume_model::event::EventReceipt {
        protocol: keelume_model::NG_PROTOCOL.to_owned(),
        generation_id: generation.clone(),
        operation_id: coordinate.operation_id().clone(),
        sequence: coordinate.sequence(),
        draft_digest: digest_number(903),
        event_digest: digest_number(904),
    };
    validate_original_receipt(&receipt, &generation, &coordinate).unwrap();
    let mut changed = receipt.clone();
    changed.protocol = "another-protocol".to_owned();
    assert!(validate_original_receipt(&changed, &generation, &coordinate).is_err());
    changed = receipt.clone();
    changed.generation_id = keelume_model::GenerationId::new(digest_number(905).as_str()).unwrap();
    assert!(validate_original_receipt(&changed, &generation, &coordinate).is_err());
    changed = receipt.clone();
    changed.operation_id = digest_number(906);
    assert!(validate_original_receipt(&changed, &generation, &coordinate).is_err());
    changed = receipt;
    changed.sequence += 1;
    assert!(validate_original_receipt(&changed, &generation, &coordinate).is_err());
}

fn work_package_epoch_request_value() -> serde_json::Value {
    use serde_json::json;
    let mut spec = json!(candidate(1, DeclarationState::Draft));
    spec.as_object_mut().unwrap().remove("semantic_inventory");
    // A parser value only. Empty behavior rows cannot establish admission.
    spec["behavior_contract"] = json!({"version":1,"scenarios":[],"sources":[],
        "decisions":{"kind":"applicable","decisions":[]},
        "interactions":{"kind":"applicable","selection_rationale":"Parser witness","interactions":[]},
        "external_bases":[],"existing_behavior_bases":[],"method_limits":[],"unfinished_capabilities":[]});
    json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "generation_id":digest_number(900),"project_id":"PROJECT","operation_epoch":2,"operation_id":digest_number(901),
        "route":"work_package_save_draft","actor_reference":"courier","author_reference":"author",
        "confirmation":{"actor_reference":"courier","statement":"Publish exact candidate"},
        "expected_planning_root":digest_number(902),"expected_work_package_root":digest_number(903),
        "workspace_binding_digest":digest_number(904),"plan_ref":{"plan_id":"P","revision":1},
        "selection_event_digest":digest_number(905),"previous":null,"candidate":spec,
        "risk":{"flags":[],"rationale":"Parser witness"},"milestone_bindings":[],
        "markdown_body":"WorkPackage epoch original","additional_contributions":[]})
}

fn work_package_epoch_review_value() -> serde_json::Value {
    use serde_json::json;
    json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "generation_id":digest_number(900),"project_id":"PROJECT","operation_epoch":2,"operation_id":digest_number(901),
        "route":"work_package_review_record","workspace_binding_digest":digest_number(904),
        "candidate_ref":{"work_package_id":"T","revision":2},"candidate_root":digest_number(906),
        "participant_basis_root":digest_number(907),"coverage_root":digest_number(908),"packet_root":digest_number(909),
        "slot":"decomposition_primary","reviewer_reference":"reviewer","courier_reference":"courier",
        "expected_planning_root":digest_number(902),"expected_work_package_root":digest_number(903),
        "predecessor_batch_root":digest_number(910),"verdict":"pass","summary":"Parser witness",
        "passed_obligations":[],"findings":[],"predecessor_dispositions":[],"supporting_originals":[]})
}

#[test]
fn work_package_live_requests_require_positive_explicit_epochs_and_bind_complete_fingerprints() {
    use crate::work_package_spec::live::{
        WorkPackageCandidateRequestV1, WorkPackageReviewRequestV1,
    };
    use serde_json::{Value, json};
    let candidate_value = work_package_epoch_request_value();
    let review_value = work_package_epoch_review_value();
    let parse_candidate = |value: &Value| {
        WorkPackageCandidateRequestV1::from_json(&serde_json::to_vec(value).unwrap())
    };
    let parse_review = |value: &Value| {
        WorkPackageReviewRequestV1::from_json(&serde_json::to_vec(value).unwrap(), &[])
    };
    let original = parse_candidate(&candidate_value).unwrap();
    let review = parse_review(&review_value).unwrap();
    for invalid in [Value::Null, json!(0), json!(-1), json!("2")] {
        let mut changed = candidate_value.clone();
        changed["operation_epoch"] = invalid.clone();
        assert!(parse_candidate(&changed).is_err());
        let mut changed = review_value.clone();
        changed["operation_epoch"] = invalid;
        assert!(parse_review(&changed).is_err());
    }
    let mut missing = candidate_value.clone();
    missing.as_object_mut().unwrap().remove("operation_epoch");
    assert!(parse_candidate(&missing).is_err());
    let mut missing = review_value.clone();
    missing.as_object_mut().unwrap().remove("operation_epoch");
    assert!(parse_review(&missing).is_err());
    let mut old = candidate_value.clone();
    old["schema_version"] = json!(1);
    assert!(parse_candidate(&old).is_err());
    let mut old = review_value.clone();
    old["schema_version"] = json!(1);
    assert!(parse_review(&old).is_err());
    let mut changed = candidate_value;
    changed["operation_epoch"] = json!(3);
    let another = parse_candidate(&changed).unwrap();
    assert_eq!(original.operation_id(), another.operation_id());
    assert_ne!(original.operation_key(), another.operation_key());
    assert_ne!(
        original.request_digest().unwrap(),
        another.request_digest().unwrap()
    );
    assert_eq!(
        original.candidate_content_root().unwrap(),
        another.candidate_content_root().unwrap()
    );
    assert_eq!(
        another.declared_additions().unwrap()[0].source_operation_epoch,
        another.operation_epoch()
    );
    changed["additional_contributions"] = json!(original.declared_additions().unwrap());
    assert!(parse_candidate(&changed).is_err());
    changed["additional_contributions"][0]["source_operation_epoch"] = json!(3);
    assert!(parse_candidate(&changed).is_ok());
    let mut changed = review_value;
    changed["operation_epoch"] = json!(3);
    let another = parse_review(&changed).unwrap();
    assert_ne!(review.operation_key(), another.operation_key());
    assert_ne!(
        review.request_digest().unwrap(),
        another.request_digest().unwrap()
    );
    changed["courier_reference"] = json!("another-courier");
    assert_eq!(
        another.request_digest().unwrap(),
        parse_review(&changed).unwrap().request_digest().unwrap()
    );
}

#[test]
fn work_package_original_coordinates_preserve_epoch_without_defaulting_a_missing_source() {
    use crate::work_package_spec::live::WorkPackageCurrentCoordinateV2;
    use serde_json::json;
    let epoch = keelume_model::OperationEpoch::new(2).unwrap();
    let generation = keelume_model::GenerationId::new(digest_number(900).as_str()).unwrap();
    let original =
        WorkPackageCurrentCoordinateV2::from_parts(epoch, digest_number(901), 8).unwrap();
    let raw = json!(original);
    let restored =
        WorkPackageCurrentCoordinateV2::from_json(&serde_json::to_vec(&raw).unwrap()).unwrap();
    assert_eq!(restored, original);
    let another = WorkPackageCurrentCoordinateV2::from_parts(
        keelume_model::OperationEpoch::new(3).unwrap(),
        digest_number(901),
        9,
    )
    .unwrap();
    assert_ne!(
        original.operation_key(&generation),
        another.operation_key(&generation)
    );
    for invalid in [json!(null), json!(0)] {
        let mut changed = raw.clone();
        changed["operation_epoch"] = invalid;
        assert!(
            WorkPackageCurrentCoordinateV2::from_json(&serde_json::to_vec(&changed).unwrap())
                .is_err()
        );
    }
    let mut missing = raw;
    missing.as_object_mut().unwrap().remove("operation_epoch");
    assert!(
        WorkPackageCurrentCoordinateV2::from_json(&serde_json::to_vec(&missing).unwrap()).is_err()
    );
}

#[test]
fn work_package_review_finding_identity_keeps_the_original_epoch_across_same_id_reuse() {
    use crate::work_package_spec::live::{WorkPackageReviewAssignedV2, WorkPackageReviewRequestV1};
    use serde_json::json;
    let key = json!({"kind":"formal","key":{"kind":"outcome"}});
    let obligation_root = digest_number(930);
    let assignment = WorkPackageReviewAssignedV2 {
        key: key.clone(),
        obligation_root: obligation_root.clone(),
    };
    let mut value = work_package_epoch_review_value();
    value["verdict"] = json!("changes_requested");
    value["findings"] = json!([{"obligation_key":key,"obligation_root":obligation_root,
        "severity":"major","summary":"Direct source witness","required_risk_flags":[]}]);
    let request =
        WorkPackageReviewRequestV1::from_json(&serde_json::to_vec(&value).unwrap(), &[]).unwrap();
    let first = crate::work_package_spec::live_review::build_result(
        std::slice::from_ref(&assignment),
        &request.packet_root,
        &[],
        &request,
        &[],
    )
    .unwrap();
    value["operation_epoch"] = json!(3);
    let request =
        WorkPackageReviewRequestV1::from_json(&serde_json::to_vec(&value).unwrap(), &[]).unwrap();
    let second = crate::work_package_spec::live_review::build_result(
        std::slice::from_ref(&assignment),
        &request.packet_root,
        &[],
        &request,
        &[],
    )
    .unwrap();
    let before = &first.open_findings[0].finding;
    let after = &second.open_findings[0].finding;
    assert_eq!(before.source_operation_id, after.source_operation_id);
    assert_ne!(before.source_operation_epoch, after.source_operation_epoch);
    assert_ne!(before.finding_root, after.finding_root);
    let raw = json!(first.open_findings[0]);
    assert_eq!(
        crate::work_package_spec::live_review_wire::current_open_finding(&raw).unwrap(),
        first.open_findings[0]
    );
    for invalid in [json!(null), json!(0)] {
        let mut changed = raw.clone();
        changed["finding"]["source_operation_epoch"] = invalid;
        assert!(
            crate::work_package_spec::live_review_wire::current_open_finding(&changed).is_err()
        );
    }
    let mut missing = raw;
    missing["finding"]
        .as_object_mut()
        .unwrap()
        .remove("source_operation_epoch");
    assert!(crate::work_package_spec::live_review_wire::current_open_finding(&missing).is_err());
}

#[test]
fn work_package_recorded_grant_occurrences_are_distinct_by_epoch_after_cold_decode() {
    use crate::work_package_spec::live::{
        WorkPackageDecisionGrantV1, WorkPackageDecisionPurposeV1,
    };
    use crate::work_package_spec::live_decision::WorkPackageDecisionAuthorityV2;
    use serde_json::json;
    let project = review_support::project().id;
    let grant = WorkPackageDecisionGrantV1 {
        grant_id: digest_number(940),
        issuer_reference: keelume_model::DeclaredRef::new("issuer").unwrap(),
        delegate_reference: keelume_model::DeclaredRef::new("delegate").unwrap(),
        project_id: project.clone(),
        plan_ref: PlanRef {
            plan_id: keelume_model::PlanId::new("P").unwrap(),
            revision: Revision::new(1).unwrap(),
        },
        work_package_id: keelume_model::WorkPackageId::new("T").unwrap(),
        allowed_operations: vec![WorkPackageDecisionPurposeV1::Approve],
        maximum_revision: None,
        not_before_unix_ms: None,
        expires_at_unix_ms: None,
        permitted_couriers: None,
        statement: review_support::text("Scoped grant"),
        source_reference: review_support::text("Declared source"),
        original_text: "Exact declared grant".to_owned(),
    };
    let first_epoch = keelume_model::OperationEpoch::new(2).unwrap();
    let next_epoch = keelume_model::OperationEpoch::new(3).unwrap();
    let operation = digest_number(941);
    let first = WorkPackageDecisionAuthorityV2::default()
        .with_committed_facts(first_epoch, &operation, 7, Some(&grant), &[])
        .unwrap();
    assert!(
        first
            .with_committed_facts(first_epoch, &operation, 8, Some(&grant), &[])
            .is_err()
    );
    let second = first
        .with_committed_facts(next_epoch, &operation, 8, Some(&grant), &[])
        .unwrap();
    let raw = json!(second);
    assert_eq!(
        raw["occurrences"]["2"][operation.as_str()]["sequence"],
        json!(7)
    );
    assert_eq!(
        raw["occurrences"]["3"][operation.as_str()]["sequence"],
        json!(8)
    );
    assert_eq!(
        WorkPackageDecisionAuthorityV2::from_current_value(&raw, &project, 8).unwrap(),
        second
    );
    let mut invalid = raw;
    let epoch = invalid["occurrences"]
        .as_object_mut()
        .unwrap()
        .remove("2")
        .unwrap();
    invalid["occurrences"]["0"] = epoch;
    assert!(WorkPackageDecisionAuthorityV2::from_current_value(&invalid, &project, 8).is_err());
}

#[test]
fn pure_scope_policy_and_confirmation_roots_bind_all_inputs() {
    let candidate = candidate(1, DeclarationState::Draft);
    let root = roots::scope_contract_root(&candidate).unwrap();
    for field in 0..6 {
        let mut changed = candidate.clone();
        match field {
            0 => changed.goal = review_support::text("Different goal"),
            1 => changed.integration_outcome = Some(review_support::text("Different integration")),
            2 => changed
                .in_scope
                .push(review_support::text("Another responsibility")),
            3 => changed.out_of_scope.clear(),
            4 => changed
                .allowed_paths
                .push(RepoRelativePath::new("new/path").unwrap()),
            _ => changed.workset_policy = Some(policy()),
        }
        assert_ne!(roots::scope_contract_root(&changed).unwrap(), root);
    }
    let mut delta = WorkPackageSpecScopeDeltaV1 {
        baseline: WorkPackageSpecScopeBaselineV1::None,
        candidate_scope_contract_root: root.clone(),
        goal_changed: false,
        integration_outcome_changed: false,
        added_in_scope: Vec::new(),
        removed_out_of_scope: Vec::new(),
        added_allowed_paths: Vec::new(),
        expands_scope: false,
        workset_policy_delta: None,
        scope_delta_root: keelume_model::Sha256Digest::zero(),
    };
    let legacy_delta = roots::scope_delta_root(&delta).unwrap();
    delta.workset_policy_delta = Some(WorkPackageSpecWorksetPolicyDeltaV1 {
        version: ModelSchemaVersion::V1,
        previous: None,
        candidate: Some(policy()),
        changed: true,
    });
    delta.expands_scope = true;
    delta.scope_delta_root = roots::scope_delta_root(&delta).unwrap();
    assert_ne!(delta.scope_delta_root, legacy_delta);
    for field in 0..3 {
        let mut changed = delta.clone();
        let policy = changed.workset_policy_delta.as_mut().unwrap();
        match field {
            0 => policy.previous = policy.candidate.clone(),
            1 => policy.candidate = None,
            _ => policy.changed = false,
        }
        assert_ne!(
            roots::scope_delta_root(&changed).unwrap(),
            delta.scope_delta_root
        );
    }
    let mut quoted = WorkPackageSpecMutationQuoteV1 {
        actor: planning_actor(),
        expected_state_root: digest_number(100),
        command_kind: "save_draft".into(),
        work_package_id: work_package_id(),
        candidate_ref: reference(1),
        scope_delta: delta,
        confirmation_status: WorkPackageSpecConfirmationStatusV1::Required,
        mutation_quote_root: keelume_model::Sha256Digest::zero(),
        stats: WorkPackageSpecStatsV1::default(),
    };
    quoted.mutation_quote_root = roots::mutation_quote_root(&quoted).unwrap();
    for field in 0..7 {
        let mut changed = quoted.clone();
        match field {
            0 => changed.actor.session_id = keelume_model::ActorId::new("other").unwrap(),
            1 => changed.expected_state_root = digest_number(101),
            2 => changed.command_kind = "freeze".into(),
            3 => changed.work_package_id = keelume_model::WorkPackageId::new("OTHER").unwrap(),
            4 => changed.candidate_ref.revision = Revision::new(2).unwrap(),
            5 => changed.scope_delta.scope_delta_root = digest_number(102),
            _ => changed.confirmation_status = WorkPackageSpecConfirmationStatusV1::NotRequired,
        }
        assert_ne!(
            roots::mutation_quote_root(&changed).unwrap(),
            quoted.mutation_quote_root
        );
    }
    let confirmation = WorkPackageSpecHumanConfirmationV1 {
        actor: planning_actor(),
        mutation_quote_root: quoted.mutation_quote_root.clone(),
        statement: review_support::text("Synthetic policy confirmation"),
    };
    assert_eq!(
        quote::validate_confirmation(&quoted, Some(&confirmation), &planning_actor())
            .unwrap()
            .1,
        Some(roots::human_confirmation_root(&confirmation).unwrap())
    );
    assert_eq!(
        quote::validate_confirmation(&quoted, None, &planning_actor())
            .unwrap_err()
            .code,
        WorkPackageSpecErrorCodeV1::MissingHumanConfirmation
    );
    for field in 0..3 {
        let mut changed = confirmation.clone();
        match field {
            0 => changed.actor.session_id = keelume_model::ActorId::new("other").unwrap(),
            1 => changed.mutation_quote_root = digest_number(103),
            _ => changed.statement = review_support::text("Different statement"),
        }
        assert_ne!(
            roots::human_confirmation_root(&changed).unwrap(),
            roots::human_confirmation_root(&confirmation).unwrap()
        );
        if field != 2 {
            assert_eq!(
                quote::validate_confirmation(&quoted, Some(&changed), &planning_actor())
                    .unwrap_err()
                    .code,
                WorkPackageSpecErrorCodeV1::HumanConfirmationMismatch
            );
        }
    }
    quoted.confirmation_status = WorkPackageSpecConfirmationStatusV1::NotRequired;
    assert_eq!(
        quote::validate_confirmation(&quoted, None, &planning_actor()).unwrap(),
        (None, None)
    );
    assert_eq!(
        quote::validate_confirmation(&quoted, Some(&confirmation), &planning_actor())
            .unwrap_err()
            .code,
        WorkPackageSpecErrorCodeV1::UnexpectedHumanConfirmation
    );
    let carried_root = roots::human_confirmation_root(&confirmation).unwrap();
    quoted.confirmation_status = WorkPackageSpecConfirmationStatusV1::Carried {
        confirmation_root: carried_root.clone(),
    };
    assert_eq!(
        quote::validate_confirmation(&quoted, None, &planning_actor()).unwrap(),
        (None, Some(carried_root))
    );
    assert_eq!(
        quote::validate_confirmation(&quoted, Some(&confirmation), &planning_actor())
            .unwrap_err()
            .code,
        WorkPackageSpecErrorCodeV1::UnexpectedHumanConfirmation
    );
}

#[test]
fn pure_scope_quote_marks_workset_change_and_preserves_absence() {
    let plain = candidate(1, DeclarationState::Draft);
    let command = |candidate| WorkPackageSpecCommandV1::SaveDraft {
        plan_ref: record_values(&plain, risk()).plan_ref,
        previous: None,
        candidate,
        risk: risk(),
        milestone_bindings: Vec::new(),
        markdown_body: "# Draft\n".into(),
    };
    let quote_values = |candidate| {
        quote::scope_for_candidate(candidate, None, None, WorkPackageSpecStatsV1::default())
            .unwrap()
            .finish(
                planning_actor(),
                digest_number(200),
                &command(plain.clone()),
                None,
                None,
            )
            .unwrap()
    };
    let absent = quote_values(plain.clone());
    assert_eq!(
        absent.confirmation_status,
        WorkPackageSpecConfirmationStatusV1::NotRequired
    );
    assert!(absent.scope_delta.workset_policy_delta.is_none());
    let mut explicit = plain.clone();
    explicit.workset_policy = Some(policy());
    let changed = quote_values(explicit);
    assert_eq!(
        changed.confirmation_status,
        WorkPackageSpecConfirmationStatusV1::Required
    );
    let policy = changed.scope_delta.workset_policy_delta.unwrap();
    assert_eq!(policy.previous, None);
    assert!(policy.candidate.is_some());
    assert!(policy.changed);
    assert_ne!(absent.mutation_quote_root, changed.mutation_quote_root);
}

#[test]
fn pure_record_roots_and_failed_insertions_preserve_state() {
    let record = record_values(&candidate(1, DeclarationState::Draft), risk());
    let expected = record.record_root.clone();
    for field in 0..10 {
        let mut changed = record.clone();
        match field {
            0 => changed.plan_ref.revision = Revision::new(2).unwrap(),
            1 => {
                changed.artifact_ref.generation_id =
                    keelume_model::GenerationId::new(digest_number(300).as_str()).unwrap()
            }
            2 => changed.semantic_digest = digest_number(301),
            3 => changed.risk_root = digest_number(302),
            4 => changed.binding_roots.push(digest_number(303)),
            5 => changed.preparer = Some(planning_actor()),
            6 => changed.event_workspace_binding_digest = digest_number(304),
            7 => changed.previous = Some(reference(9)),
            8 => changed.revision_edge = super::super::WorkPackageSpecRevisionEdgeV1::ReviseDraft,
            _ => changed.human_confirmation_root = Some(digest_number(305)),
        }
        assert_ne!(roots::record_root(&changed).unwrap(), expected);
    }
    let mut state = state::empty_state(review_support::project().id).unwrap();
    let empty_root = state.state_root.clone();
    state::apply_record(&mut state, record.clone()).unwrap();
    state::recompute_state_root(&mut state).unwrap();
    assert_ne!(state.state_root, empty_root);
    assert_eq!(state.latest(&work_package_id()), Some(&reference(1)));
    assert_eq!(state.latest_approved(&work_package_id()), None);
    let before = state.clone();
    assert_eq!(
        state::apply_record(&mut state, record).unwrap_err().code,
        WorkPackageSpecErrorCodeV1::RevisionMismatch
    );
    assert_eq!(state, before);
    let mut wrong_lineage = record_values(&candidate(2, DeclarationState::Draft), risk());
    wrong_lineage.previous = Some(reference(9));
    wrong_lineage.record_root = roots::record_root(&wrong_lineage).unwrap();
    assert_eq!(
        state::apply_record(&mut state, wrong_lineage)
            .unwrap_err()
            .code,
        WorkPackageSpecErrorCodeV1::RevisionLineageMismatch
    );
    assert_eq!(state, before);
}

fn policy() -> keelume_model::WorksetPolicyV1 {
    keelume_model::WorksetPolicyV1::from_json_v1(
        br#"{"version":1,"profile":"none","effective_rules":[]}"#,
    )
    .unwrap()
}

#[test]
fn current_responsibility_policy_tracks_roles_scope_and_transitive_providers() {
    use crate::review::pure_test_support as data;
    use crate::work_package_spec::live_applicability::{compare as legacy_compare, context_value};
    use crate::work_package_spec::{ApprovedPlanProvenanceV1, WorkPackageSpecPlanContextV1};
    use keelume_model::PlanRevision;
    use serde_json::{Value, json};

    // These complete Frozen values exercise only this owner's pure comparison.
    // The provenance identity is a policy input, not an Approved membership,
    // event, source observation or execution qualification.
    fn context(value: &Value) -> WorkPackageSpecPlanContextV1 {
        let plan =
            PlanRevision::from_json_v1(&keelume_model::canonicalize_json_value_v1(value).unwrap())
                .unwrap();
        assert_eq!(plan.state, DeclarationState::Frozen);
        let project = data::project();
        let coverage = crate::CoverageCompiler::compile(crate::CoverageInputV1 {
            project: project.clone(),
            candidate: plan.clone(),
        })
        .unwrap();
        let plan_ref = PlanRef {
            plan_id: plan.id.clone(),
            revision: plan.revision,
        };
        let semantic = coverage.plan_semantic_digest.clone();
        let bytes = keelume_model::canonicalize_json_value_v1(value).unwrap();
        let artifact_ref = keelume_model::artifact::ArtifactRef {
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            generation_id: keelume_model::GenerationId::new(data::digest('7').as_str()).unwrap(),
            path: format!(
                ".keelume/plans/{}/revisions/{}.md",
                plan.id.as_str(),
                plan.revision.get()
            ),
            raw_digest: crate::compile::sha256(&bytes),
            content_digest: crate::compile::sha256(&bytes),
            semantic_digest: semantic.clone(),
        };
        let provenance = ApprovedPlanProvenanceV1 {
            root: roots::plan_provenance_root(&plan_ref, &artifact_ref, &semantic).unwrap(),
            plan_ref,
            artifact_ref,
            plan_semantic_digest: semantic,
        };
        WorkPackageSpecPlanContextV1 {
            project,
            plan,
            provenance,
            coverage: std::sync::Arc::new(coverage),
            computation: None,
            facts: std::sync::OnceLock::new(),
        }
    }

    // Only declared responsibility projection positions are references. Once
    // an original leaf is reached, its literal contents (including $ref) stay
    // opaque. This is not a recursive JSON reference interpreter.
    fn original_leaf(value: &Value, bundle: &Value, suffix: &[&str]) -> Value {
        let fields = value.as_object().expect("declared Plan leaf reference");
        assert_eq!(fields.len(), 1);
        let path = fields["$ref"].as_str().unwrap();
        let parts = path.split('/').collect::<Vec<_>>();
        assert!(parts.len() >= 6);
        assert_eq!(&parts[..3], &["", "common", "plan_facts"]);
        assert!(parts[3].parse::<usize>().is_ok());
        assert_eq!(parts[4], "facts");
        if suffix == ["source_documents"] {
            assert_eq!(&parts[5..], suffix);
        } else if suffix == ["assignment", "required_support"] || suffix == ["assignment", "scope"]
        {
            assert_eq!(parts[5], "source_assignments");
            assert!(parts[6].parse::<usize>().is_ok());
            assert_eq!(&parts[7..], suffix);
        } else {
            assert_eq!(parts[5], "commitment_sources");
            assert!(parts[6].parse::<usize>().is_ok());
            assert_eq!(&parts[7..], suffix);
        }
        bundle
            .pointer(path)
            .expect("closed original reference")
            .clone()
    }

    fn local(value: &Value, bundle: &Value) -> Value {
        let reference = value.as_object().expect("local projection reference");
        assert_eq!(reference.len(), 1);
        let path = reference["$ref"].as_str().unwrap();
        let parts = path.split('/').collect::<Vec<_>>();
        assert_eq!(parts.len(), 5);
        assert_eq!(&parts[..3], &["", "common", "responsibility_projections"]);
        assert!(parts[3].parse::<usize>().is_ok());
        assert_eq!(parts[4], "value");
        let indices = bundle.pointer(path).unwrap().as_array().unwrap();
        let rows = bundle["common"]["responsibility_rows"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|group| group["rows"].as_array().unwrap())
            .collect::<Vec<_>>();
        let mut result = serde_json::Map::new();
        for index in indices {
            let entry = rows[index.as_u64().unwrap() as usize];
            let key = entry["key"].as_str().unwrap();
            let value = &entry["value"];
            let source: Value = serde_json::from_str(key).unwrap();
            let mut row = value.clone();
            match source["kind"].as_str().unwrap() {
                "responsibility_source" => {
                    for (field, suffix) in [
                        ("source_ref", &["key", "source_ref"][..]),
                        ("content", &["content", "content"][..]),
                        ("required_support", &["assignment", "required_support"][..]),
                        ("scope", &["assignment", "scope"][..]),
                    ] {
                        if let Some(leaf) = value.get(field) {
                            row[field] = original_leaf(leaf, bundle, suffix);
                        }
                    }
                }
                "guarantee_use" | "source_purpose" | "work_package_membership" => {
                    row = original_leaf(value, bundle, &["content"])
                }
                "milestone_membership" => {}
                other => panic!("unexpected responsibility row {other}"),
            }
            assert!(result.insert(key.to_owned(), row).is_none());
        }
        Value::Object(result)
    }

    fn responsibility(value: &Value, bundle: &Value) -> Value {
        if value.is_null() {
            return Value::Null;
        }
        assert!(value.get("required_providers").is_none());
        json!({"work_package":local(&value["work_package"], bundle),
            "consumed_guarantees":value["consumed_guarantees"],
            "normative_sources":value["normative_sources"],
            "execution_dependencies":value["execution_dependencies"]})
    }

    // Independent current LP3/RC3 preimages over complete local originals.
    // Source-key order is not source-ID order, and a support does not acquire
    // its owner's scope/support fragment. Legacy provider assertions stay below.
    fn j(value: &Value) -> Value {
        json!(crate::compile::sha256(
            &keelume_model::canonicalize_json_value_v1(value).unwrap()
        ))
    }
    fn local_root(value: &Value) -> Value {
        let mut originals = value.as_object().unwrap().iter().collect::<Vec<_>>();
        originals.sort_by(|left, right| left.0.cmp(right.0));
        let rows = originals.into_iter().map(|(key, row)| {
            let key: Value = serde_json::from_str(key).unwrap();
            match key["kind"].as_str().unwrap() {
                "responsibility_source" => json!({
                    "kind":"responsibility_source","source_key":key,
                    "source_ref":row["source_ref"],"content_root":j(&row["content"]),
                    "owner_work_package_id":row["owner_work_package_id"],"role":row["role"],
                    "work_package_in_scope":row["work_package_in_scope"],
                    "owner_scope_root":if row["role"] == "owner" {
                        j(&json!({"required_support":row["required_support"],"scope":row["scope"]}))
                    } else { Value::Null }
                }),
                "work_package_membership" => json!({"kind":"work_package_membership",
                    "source_key":key,"content_root":j(row)}),
                "milestone_membership" => json!({"kind":"milestone_membership",
                    "source_key":key,"milestone_id":row["milestone_id"],
                    "work_package_is_member":row["work_package_is_member"],
                    "work_package_is_integration":row["work_package_is_integration"]}),
                "guarantee_use" | "source_purpose" => json!({"kind":key["kind"],"source_key":key,
                    "content_root":j(&json!({"algorithm":"keelume.plan.commitment-source.v2","key":key,"content":row}))}),
                other => panic!("unexpected oracle source kind {other}"),
            }
        }).collect::<Vec<_>>();
        j(&json!({"algorithm":"keelume.work_package.local-responsibility.v3","rows":rows}))
    }
    fn composition(value: &Value) -> Value {
        if value.is_null() {
            return Value::Null;
        }
        json!({"local_projection_root":local_root(&value["work_package"]),
            "consumed_guarantees":value["consumed_guarantees"],
            "normative_sources":value["normative_sources"],
            "execution_dependencies":value["execution_dependencies"]})
    }
    // Candidate-only finite reconstruction, not a production wire validator.
    // It never interprets row originals or their literal "$ref" contents.
    fn restore_dictionary(
        dictionary: &[(&str, &Value)],
        projections: &[Value],
    ) -> Result<Value, &'static str> {
        let mut restored = Vec::new();
        for projection in projections {
            let mut projection = projection.clone(); // Compact metadata/indices only.
            if !projection["value"].is_null() {
                let mut rows = serde_json::Map::new();
                let mut previous: Option<&str> = None;
                for index in projection["value"].as_array().ok_or("indices")? {
                    let index = index
                        .as_u64()
                        .and_then(|value| usize::try_from(value).ok())
                        .ok_or("bounds")?;
                    let (facts_ref, row) = dictionary.get(index).ok_or("bounds")?;
                    if projection["facts_ref"].as_str() != Some(*facts_ref) {
                        return Err("endpoint");
                    }
                    let key = row["key"].as_str().ok_or("key")?;
                    if rows.contains_key(key) {
                        return Err("duplicate_key");
                    }
                    if previous.is_some_and(|previous| previous >= key) {
                        return Err("source_key_order");
                    }
                    previous = Some(key);
                    rows.insert(key.to_owned(), row["value"].clone());
                }
                projection["value"] = Value::Object(rows);
            }
            restored.push(projection);
        }
        Ok(Value::Array(restored))
    }

    fn row_dictionary_diagnostic(bundle: &Value, controls: bool) -> Value {
        use std::collections::{BTreeMap, BTreeSet};
        assert_eq!(
            bundle["facts_encoding"],
            "work_package-facts-v5-with-bundle-json-pointers"
        );
        let groups = bundle["common"]["responsibility_rows"].as_array().unwrap();
        assert!(
            groups
                .windows(2)
                .all(|pair| pair[0]["facts_ref"].as_str() < pair[1]["facts_ref"].as_str())
        );
        assert!(
            groups
                .iter()
                .all(|group| !group["rows"].as_array().unwrap().is_empty())
        );
        let dictionary = groups
            .iter()
            .flat_map(|group| {
                group["rows"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| (group["facts_ref"].as_str().unwrap(), row))
            })
            .collect::<Vec<_>>();
        let projections = bundle["common"]["responsibility_projections"]
            .as_array()
            .unwrap();
        let incidences = projections
            .iter()
            .filter_map(|row| row["value"].as_array())
            .map(Vec::len)
            .sum::<usize>();
        let referenced = projections
            .iter()
            .filter_map(|row| row["value"].as_array())
            .flatten()
            .map(|index| index.as_u64().unwrap() as usize)
            .collect::<BTreeSet<_>>();
        assert_eq!(referenced, (0..dictionary.len()).collect());
        let mut variants = BTreeSet::new();
        let mut source_counts = BTreeMap::new();
        for (facts_ref, entry) in &dictionary {
            let key: Value = serde_json::from_str(entry["key"].as_str().unwrap()).unwrap();
            let row = &entry["value"];
            variants.insert((
                key["kind"].as_str().unwrap().to_owned(),
                row["role"].as_str(),
                row["work_package_in_scope"].as_bool(),
                row["work_package_is_integration"].as_bool(),
            ));
            *source_counts
                .entry((*facts_ref, entry["source_index"].as_u64().unwrap()))
                .or_insert(0_usize) += 1;
        }
        let index_descent_tuples = projections
            .iter()
            .filter(|row| {
                row["value"].as_array().is_some_and(|indices| {
                    indices
                        .windows(2)
                        .any(|pair| pair[0].as_u64().unwrap() > pair[1].as_u64().unwrap())
                })
            })
            .count();
        // Explicit test oracle only. The actual wire remains grouped throughout.
        let restored = restore_dictionary(&dictionary, projections).unwrap();
        assert_eq!(restored.as_array().unwrap().len(), projections.len());
        if controls {
            let sample = projections
                .iter()
                .find(|row| row["value"].as_array().is_some_and(|rows| rows.len() >= 2))
                .unwrap();
            let other = projections
                .iter()
                .find(|row| row["facts_ref"] != sample["facts_ref"])
                .unwrap();
            let reject = |row: &Value, code| {
                assert_eq!(
                    restore_dictionary(&dictionary, std::slice::from_ref(row)),
                    Err(code)
                );
            };
            let mut bad = sample.clone();
            bad["facts_ref"] = other["facts_ref"].clone();
            reject(&bad, "endpoint");
            let mut bad = sample.clone();
            bad["value"][0] = json!(dictionary.len());
            reject(&bad, "bounds");
            let mut bad = sample.clone();
            let first = bad["value"][0].clone();
            bad["value"].as_array_mut().unwrap().insert(1, first);
            reject(&bad, "duplicate_key");
            let mut bad = sample.clone();
            bad["value"].as_array_mut().unwrap().swap(0, 1);
            reject(&bad, "source_key_order");
        }
        json!({
            "I":incidences,"V":dictionary.len(),"F":groups.len(),
            "row_sharing_observed":incidences > dictionary.len(),
            "facts_ref_source_index_pairs_with_multiple_variants":
                source_counts.values().filter(|count| **count > 1).count(),
            "key_ordered_tuples_with_index_descent":index_descent_tuples,
            "grouped_bundle_canonical_json_bytes":keelume_model::canonicalize_json_value_v1(bundle).unwrap().len(),
            "grouped_index_space":"global concatenation in group and row order",
            "projection_tuples":projections.len(),
            "null_projections":projections.iter().filter(|row| row["value"].is_null()).count(),
            "absent_projections":projections.iter().filter(|row| row["present"] == false).count(),
            "unknown_classification_projections":projections.iter().filter(|row| row["classification"] == "unknown").count(),
            "observed_variants_kind_role_in_scope_integration":variants,
            "structural_refusal_controls_completed":if controls {4} else {0},
            "limitations":[
                "actual grouped producer wire with explicit full-value test oracle",
                "counts and bytes describe this pure boundary case only",
                "unlisted variants are not claimed covered",
                "not RSS, latency, RF-scale, persistence, cold-validation or public-operation PASS"
            ]
        })
    }

    fn compare(
        before: &WorkPackageSpecPlanContextV1,
        after: &WorkPackageSpecPlanContextV1,
        work_package: &keelume_model::WorkPackageId,
        case: &str,
    ) -> Result<Value, crate::work_package_spec::WorkPackageSpecErrorV1> {
        // Preserve the complete historical provider-closure oracle as history.
        // It no longer specifies current qualification. V1 has no use/purpose
        // declarations, so the current RC3 must keep that proof unknown.
        use crate::work_package_spec::live_applicability::{WorkPackagePlanBasisV2, compare_facts};
        let oracle = legacy_compare(before, after, work_package)?;
        let left = WorkPackagePlanBasisV2::from_context(before, work_package)?;
        let right = WorkPackagePlanBasisV2::from_context(after, work_package)?;
        let finite = compare_facts(&left, &right, work_package)?;
        let (status, reason) = if !left.present || !right.present {
            ("changed", "work_package_membership_changed")
        } else {
            ("unknown", "unclassified_responsibility_basis")
        };
        assert_eq!(
            finite["status"], status,
            "{case}: historical classification cannot upgrade"
        );
        assert_eq!(finite["reason"], reason);
        let expected = json!({"algorithm":"keelume.work_package.responsibility-comparison.v3",
            "work_package_id":work_package,"before_plan":before.plan_ref(),"after_plan":after.plan_ref(),
            "before_facts_ref":left.facts.root(),"after_facts_ref":right.facts.root(),
            "before_context_root":left.context_root,"after_context_root":right.context_root,
            "status":status,"reason":reason,"before":null,"after":null});
        assert_eq!(finite["root"], j(&expected));
        Ok(oracle)
    }

    fn assignment_work_and_definition_reassignment(plan: &Value) {
        use crate::planning::coverage::PlanSourceAssignmentPairEq;
        use crate::work_package_spec::live_basis::{
            WorkPackageBehaviorBasisV1, WorkPackageFactsPairEq,
        };
        use crate::work_package_spec::live_plan_facts::{
            WorkPackagePlanFactsV2, WorkPackagePlanSourcesV4,
        };
        use crate::work_package_spec::live_policy::{
            WorkPackageResponsibilityWorkEvent as Event, WorkPackageRootWorkProbe,
        };
        use std::collections::BTreeMap;
        use std::sync::Arc;

        let mut split = plan.clone();
        let definitions = split["responsibility_contract"]["definitions"]
            .as_array_mut()
            .unwrap();
        let original = definitions
            .iter_mut()
            .find(|row| row["id"] == "common")
            .unwrap();
        let mut refs = original["source_refs"].as_array().unwrap().clone();
        assert!(refs.len() >= 3);
        let moved_source = refs.pop().unwrap();
        let sibling_source = refs.pop().unwrap();
        original["source_refs"] = json!(refs);
        let mut peer = original.clone();
        peer["id"] = json!("common-peer");
        peer["source_refs"] = json!([moved_source, sibling_source]);
        definitions.push(peer);
        let mut relocated = split.clone();
        let definitions = relocated["responsibility_contract"]["definitions"]
            .as_array_mut()
            .unwrap();
        definitions
            .iter_mut()
            .find(|row| row["id"] == "common")
            .unwrap()["source_refs"]
            .as_array_mut()
            .unwrap()
            .push(moved_source.clone());
        definitions
            .iter_mut()
            .find(|row| row["id"] == "common-peer")
            .unwrap()["source_refs"]
            .as_array_mut()
            .unwrap()
            .retain(|row| row != &moved_source);
        let left = context(&split);
        let right = context(&relocated);
        let definitions = left.coverage.responsibility_definitions.as_ref().unwrap();
        let originals = definitions
            .iter()
            .map(|definition| {
                let original = json!({"owner_work_package_id":definition.owner_work_package_id,
                "required_support":definition.required_support,"scope":definition.scope});
                (serde_json::to_string(&original).unwrap(), original)
            })
            .collect::<BTreeMap<_, _>>();
        let unique = originals.len() as u64;
        assert!(
            unique > 0 && unique < definitions.len() as u64,
            "the legal fixture must contain duplicate complete assignments"
        );
        let assignment_bytes = originals
            .values()
            .map(|original| {
                let mut preimage = original.clone();
                preimage["algorithm"] = json!("keelume.plan.source-assignment.v1");
                keelume_model::canonicalize_json_value_v1(&preimage)
                    .unwrap()
                    .len() as u64
            })
            .sum::<u64>();
        let compile_sources = |context: &WorkPackageSpecPlanContextV1| {
            crate::CoverageCompiler::commitment_sources(crate::CoverageInputV1 {
                project: context.project.clone(),
                candidate: context.plan.clone(),
            })
            .unwrap()
        };
        crate::CoverageCompiler::take_assignment_work();
        let left_endpoint = compile_sources(&left);
        let producer_work = crate::CoverageCompiler::take_assignment_work();
        assert_eq!(producer_work.original_lookups, definitions.len() as u64);
        assert_eq!(producer_work.constructed, unique);
        assert_eq!(producer_work.validated, 0);
        assert_eq!(producer_work.canonical_calls, unique);
        assert_eq!(producer_work.hash_calls, unique);
        assert_eq!(producer_work.canonical_bytes, assignment_bytes);
        assert_eq!(producer_work.hash_bytes, assignment_bytes);
        let right_endpoint = compile_sources(&right);
        assert_eq!(left_endpoint, right_endpoint);
        assert_eq!(left_endpoint.assignments().len() as u64, unique);
        assert_ne!(
            definitions.iter().map(|row| &row.root).collect::<Vec<_>>(),
            right
                .coverage
                .responsibility_definitions
                .as_ref()
                .unwrap()
                .iter()
                .map(|row| &row.root)
                .collect::<Vec<_>>()
        );
        crate::CoverageCompiler::take_assignment_work();
        let mut plan_pair = PlanSourceAssignmentPairEq::new(&left_endpoint, &right_endpoint);
        for _ in 0..2 {
            for (a, b) in left_endpoint.sources().iter().zip(right_endpoint.sources()) {
                assert!(plan_pair.same_source_content(a, b));
            }
        }
        let plan_pair_work = crate::CoverageCompiler::take_assignment_work();
        assert_eq!(plan_pair_work.exact_pairs, unique);
        assert_eq!(plan_pair_work.hash_calls, 0);
        let left_facts = WorkPackagePlanFactsV2::from_context(&left).unwrap();
        let right_facts = WorkPackagePlanFactsV2::from_context(&right).unwrap();
        let entry = left_facts.entry_value();
        assert_ne!(
            entry["facts"]["source_review_bindings"],
            right_facts.entry_value()["facts"]["source_review_bindings"]
        );

        // Restore complete originals, then derive two WorkPackage selectors. Reusing
        // the first selector must not recheck every source's scope.
        crate::CoverageCompiler::take_assignment_work();
        let probe = WorkPackageRootWorkProbe::start();
        let cold = WorkPackagePlanFactsV2::from_value(
            &entry,
            &left_facts.project_id,
            &left_facts.generation_id,
        )
        .unwrap();
        for work_package in [
            data::work_package_id(0),
            data::work_package_id(0),
            data::work_package_id(4),
        ] {
            WorkPackagePlanSourcesV4::new(Arc::clone(&cold), &work_package).unwrap();
        }
        let cold_work_package_work = probe.responsibility_snapshot();
        drop(probe);
        let cold_assignment_work = crate::CoverageCompiler::take_assignment_work();
        assert_eq!(
            cold_work_package_work.get(&Event::AssignmentDecoded),
            Some(&unique)
        );
        assert_eq!(
            cold_work_package_work.get(&Event::AssignmentValidated),
            Some(&unique)
        );
        assert_eq!(
            cold_work_package_work.get(&Event::AssignmentMembership),
            Some(&(2 * unique))
        );
        assert_eq!(cold_assignment_work.constructed, 0);
        assert_eq!(cold_assignment_work.validated, unique);
        assert_eq!(cold_assignment_work.canonical_calls, unique);
        assert_eq!(cold_assignment_work.hash_calls, unique);
        assert_eq!(cold_assignment_work.canonical_bytes, assignment_bytes);
        assert_eq!(cold_assignment_work.hash_bytes, assignment_bytes);

        let work_package = data::work_package_id(0);
        let selected =
            WorkPackagePlanSourcesV4::new(Arc::clone(&left_facts), &work_package).unwrap();
        let relocated_selected =
            WorkPackagePlanSourcesV4::new(Arc::clone(&right_facts), &work_package).unwrap();
        let expanded = |sources: &WorkPackagePlanSourcesV4| {
            crate::work_package_spec::live_evolution::legacy_expanded_sources(
                &sources.commitment_sources().unwrap(),
            )
            .unwrap()
        };
        // The current emitter must preserve definition identity even when the
        // complete source content is identical in two legal Plan definitions.
        let presented = |sources: &WorkPackagePlanSourcesV4| {
            let rows = sources.commitment_sources().unwrap();
            let mut output =
                crate::work_package_spec::live_basis::WorkPackageFactOutputV2::default();
            output.collect_sources(&rows).unwrap();
            output.seal();
            let value = output.sources(&rows).unwrap();
            output.finish(json!({"sources":value}))
        };
        let left_wire = presented(&selected);
        let right_wire = presented(&relocated_selected);
        let wire_row = |bundle: &Value| {
            bundle["sources"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["key"]["source_key"]["source_ref"] == moved_source)
                .unwrap()
                .clone()
        };
        let left_row = wire_row(&left_wire);
        let right_row = wire_row(&right_wire);
        // Definition identity is namespaced by the original Plan. Derive its
        // finite preimage here, independently of the WorkPackage binding/emitter.
        let expected_keys = |declared_id: &str| {
            let definition_id = j(&json!({
                "algorithm":"keelume-plan-responsibility-definition-id-v1",
                "plan_id":split["id"],"id":declared_id
            }));
            json!([{"kind":"formal","key":{"kind":"review_milestone_binding","definition_id":definition_id}}])
        };
        let expected_left = expected_keys("common-peer");
        let expected_right = expected_keys("common");
        assert_ne!(expected_left, expected_right);
        assert_eq!(left_row["review_keys"], expected_left);
        assert_eq!(right_row["review_keys"], expected_right);
        let original_content = left_wire
            .pointer(left_row["content"]["content"]["$ref"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            original_content,
            right_wire
                .pointer(right_row["content"]["content"]["$ref"].as_str().unwrap())
                .unwrap()
        );
        let mut wrong_definition = left_row.clone();
        wrong_definition["review_keys"] = right_row["review_keys"].clone();
        for field in ["id", "key", "content", "relevant"] {
            assert_eq!(wrong_definition[field], left_row[field]);
        }
        assert_ne!(
            wrong_definition["review_keys"], expected_left,
            "same content bound to the other valid definition must fail the identity comparison"
        );

        let selected = expanded(&selected);
        let relocated_selected = expanded(&relocated_selected);
        let moved_row = |rows: &Value| {
            rows.as_array()
                .unwrap()
                .iter()
                .find(|row| row["key"]["source_key"]["source_ref"] == moved_source)
                .unwrap()
                .clone()
        };
        assert_eq!(
            moved_row(&selected)["content"],
            moved_row(&relocated_selected)["content"]
        );
        assert_ne!(
            moved_row(&selected)["review_keys"],
            moved_row(&relocated_selected)["review_keys"]
        );
        assert_eq!(
            compare(
                &left,
                &right,
                &work_package,
                "same-assignment-definition-reassignment"
            )
            .unwrap()["status"],
            "unchanged"
        );
        let probe = WorkPackageRootWorkProbe::start();
        let mut work_package_pair = WorkPackageFactsPairEq::default();
        for _ in 0..2 {
            for source in left_endpoint.sources() {
                assert!(
                    work_package_pair
                        .same_basis(
                            &WorkPackageBehaviorBasisV1::PlanSource {
                                facts: Arc::clone(&left_facts),
                                source_id: source.id.clone()
                            },
                            &WorkPackageBehaviorBasisV1::PlanSource {
                                facts: Arc::clone(&right_facts),
                                source_id: source.id.clone()
                            },
                        )
                        .unwrap()
                );
            }
        }
        let work_package_pair_work = probe.responsibility_snapshot();
        drop(probe);
        assert_eq!(
            work_package_pair_work.get(&Event::AssignmentExactComparison),
            Some(&unique)
        );

        // Changing only the goal's own literal changes that source, not its
        // same-definition or same-assignment siblings' complete contents.
        let mut sibling_change = split.clone();
        sibling_change["goal"] = json!("A genuinely changed goal original");
        let sibling_context = context(&sibling_change);
        let sibling_facts = WorkPackagePlanFactsV2::from_context(&sibling_context).unwrap();
        assert_eq!(
            left_facts.endpoint().unwrap().assignments(),
            sibling_facts.endpoint().unwrap().assignments()
        );
        let mut pair = WorkPackageFactsPairEq::default();
        let mut changed = 0;
        for source in left_endpoint.sources() {
            let equal = source.key["source_ref"]["kind"] != "goal";
            assert_eq!(
                pair.same_basis(
                    &WorkPackageBehaviorBasisV1::PlanSource {
                        facts: Arc::clone(&left_facts),
                        source_id: source.id.clone()
                    },
                    &WorkPackageBehaviorBasisV1::PlanSource {
                        facts: Arc::clone(&sibling_facts),
                        source_id: source.id.clone()
                    },
                )
                .unwrap(),
                equal
            );
            if !equal {
                changed += 1;
            }
        }
        assert_eq!(changed, 1);
        println!("d2-assignment-work {}", serde_json::to_string(&json!({
            "scope":"one legal small Plan with two nonempty same-assignment definitions; no acquired Approved lifecycle",
            "definitions":definitions.len(),"sources":left_endpoint.sources().len(),"unique_assignments":unique,
            "producer":producer_work,"cold_assignment":cold_assignment_work,"cold_work_package":cold_work_package_work,
            "plan_pairs":plan_pair_work,"work_package_pairs":work_package_pair_work,
            "limitations":["assignment root canonical/hash bytes only, not all Coverage or complete public operation work",
                "lookup counts are actual lookups, not tree comparisons or recursive field visits",
                "WorkPackage events count completed decode, semantic-validation visits, membership searches and exact pair cache misses",
                "two distinct WorkPackage selectors retain necessary per-WorkPackage assignment membership work",
                "no timing, allocation, RSS, IO, universal complexity bound or speedup claim"]
        })).unwrap());
    }

    // Legal sorted-table relocation, using two real pure endpoints and an
    // additional emitted consumer. This is not public lifecycle qualification.
    fn grouped_relocation(plan: &Value) {
        use crate::work_package_spec::live_applicability::WorkPackagePlanBasisV2;
        use crate::work_package_spec::live_basis::{
            WorkPackageBehaviorBasisV1, WorkPackageFactOutputV2,
        };
        use crate::work_package_spec::live_plan_comparison::WorkPackagePlanComparisonV3;
        let work_package = data::work_package_id(0);
        let mut left = plan.clone();
        let mut right = plan.clone();
        for candidate in [&mut left, &mut right] {
            candidate["responsibility_contract"]["version"] = json!(2);
            candidate["responsibility_contract"]["guarantee_uses"] = json!([]);
            candidate["responsibility_contract"]["source_document_roles"] = json!([]);
        }
        left["revision"] = json!(2);
        right["revision"] = json!(3);
        let left = context(&left);
        let right = context(&right);
        let left_basis = WorkPackagePlanBasisV2::from_context(&left, &work_package).unwrap();
        let right_basis = WorkPackagePlanBasisV2::from_context(&right, &work_package).unwrap();
        assert_ne!(left_basis.facts.root(), right_basis.facts.root());
        let (low, high) = if left_basis.facts.root() < right_basis.facts.root() {
            (&left, &right)
        } else {
            (&right, &left)
        };
        let high_basis = WorkPackagePlanBasisV2::from_context(high, &work_package).unwrap();
        let low_basis = WorkPackagePlanBasisV2::from_context(low, &work_package).unwrap();
        let primary =
            WorkPackagePlanComparisonV3::new(high_basis.clone(), high_basis.clone(), &work_package)
                .unwrap();
        let additional =
            WorkPackagePlanComparisonV3::new(low_basis.clone(), low_basis.clone(), &work_package)
                .unwrap();
        let literal = json!({"$ref":"/not-a-transport-target"});
        let opaque = WorkPackageBehaviorBasisV1::from(literal.clone());
        let emit = |with_additional: bool| {
            let mut output = WorkPackageFactOutputV2::default();
            output.collect_plan_basis(&primary.before).unwrap();
            output.collect_plan_basis(&primary.after).unwrap();
            if with_additional {
                output.collect_plan_basis(&additional.before).unwrap();
                output.collect_plan_basis(&additional.after).unwrap();
            }
            output.seal();
            let comparison = output.comparison(&primary).unwrap();
            let extra = if with_additional {
                output.comparison(&additional).unwrap()
            } else {
                Value::Null
            };
            let opaque_basis = output.basis(&opaque).unwrap();
            output.finish(json!({"comparison":comparison,
                "additional_comparison":extra,"opaque_basis":opaque_basis}))
        };
        let original = emit(false);
        let shifted = emit(true);
        assert_eq!(
            original["common"]["plan_facts"].as_array().unwrap().len(),
            1
        );
        assert_eq!(shifted["common"]["plan_facts"].as_array().unwrap().len(), 2);
        assert_ne!(
            original["comparison"]["before_source_documents"]["$ref"],
            shifted["comparison"]["before_source_documents"]["$ref"]
        );
        let indices = |bundle: &Value| {
            bundle
                .pointer(
                    bundle["comparison"]["before"]["work_package"]["$ref"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .map(|index| index.as_u64().unwrap())
                .collect::<Vec<_>>()
        };
        let old_indices = indices(&original);
        let new_indices = indices(&shifted);
        assert!(!old_indices.is_empty());
        let offset = shifted["common"]["responsibility_rows"][0]["rows"]
            .as_array()
            .unwrap()
            .len() as u64;
        assert!(offset > 0);
        assert_ne!(old_indices, new_indices);
        assert_eq!(
            new_indices,
            old_indices
                .iter()
                .map(|index| index + offset)
                .collect::<Vec<_>>()
        );

        let check = |bundle: &Value,
                     field: &str,
                     oracle: &Value,
                     basis: &WorkPackagePlanBasisV2| {
            // This fixture explicitly declares empty uses/purposes. Preserve
            // the legacy local-content oracle only; RC3 keeps the actual direct
            // execution edge and never reconstructs transitive provider closure.
            let expected = |side: &str| {
                json!({"work_package":oracle[side]["work_package"],
                "consumed_guarantees":[],"normative_sources":[],
                "execution_dependencies":[data::work_package_id(1)]})
            };
            let comparison = &bundle[field];
            let expected_root = j(&json!({
                "algorithm":"keelume.work_package.responsibility-comparison.v3",
                "work_package_id":work_package,"before_plan":oracle["before_plan"],"after_plan":oracle["after_plan"],
                "before_facts_ref":basis.facts.root(),"after_facts_ref":basis.facts.root(),
                "before_context_root":oracle["before_context_root"],"after_context_root":oracle["after_context_root"],
                "status":oracle["status"],"reason":oracle["reason"],
                "before":composition(&expected("before")),"after":composition(&expected("after"))
            }));
            assert_eq!(
                comparison["root"], expected_root,
                "{field}: independent RC3 root"
            );
            for field in [
                "work_package_id",
                "status",
                "reason",
                "before_plan",
                "after_plan",
                "before_context_root",
                "after_context_root",
            ] {
                assert_eq!(comparison[field], oracle[field]);
            }
            for side in ["before", "after"] {
                assert_eq!(responsibility(&comparison[side], bundle), expected(side));
            }
            for field in ["before_source_documents", "after_source_documents"] {
                assert_eq!(
                    original_leaf(&comparison[field], bundle, &["source_documents"]),
                    oracle[field]
                );
            }
        };
        let oracle = legacy_compare(high, high, &work_package).unwrap();
        for bundle in [&original, &shifted] {
            check(bundle, "comparison", &oracle, &high_basis);
            let path = bundle["opaque_basis"]["$ref"].as_str().unwrap();
            assert_eq!(bundle.pointer(path).unwrap(), &literal);
            assert!(bundle.pointer(literal["$ref"].as_str().unwrap()).is_none());
        }
        let additional_oracle = legacy_compare(low, low, &work_package).unwrap();
        check(
            &shifted,
            "additional_comparison",
            &additional_oracle,
            &low_basis,
        );
        assert_ne!(
            keelume_model::canonicalize_json_value_v1(&original).unwrap(),
            keelume_model::canonicalize_json_value_v1(&shifted).unwrap()
        );
    }

    fn legal_behavior_pairs(
        context: &WorkPackageSpecPlanContextV1,
        plan_original: &Value,
        build_context: fn(&Value) -> WorkPackageSpecPlanContextV1,
    ) {
        use crate::work_package_spec::live::WorkPackageCandidateContentV2;
        use crate::work_package_spec::live_basis::{
            WorkPackageBehaviorBasisV1, WorkPackageFactsPairEq,
        };
        use crate::work_package_spec::{
            MilestoneVerificationBindingDraftV1, WorkPackageSpecRiskFlagV1, live_evolution,
            live_policy,
        };
        use std::collections::{BTreeMap, BTreeSet};
        let work_package = data::work_package_id(2); // The existing fixture's actual current frontier.
        let sources = live_policy::required_sources(context, &work_package).unwrap();
        let plan_basis = sources
            .iter()
            .map(|source| json!({"kind":"plan_source","source_id":source.id}))
            .collect::<Vec<_>>();
        assert!(plan_basis.len() > 1);
        let mut candidate = json!(super::candidate(2, DeclarationState::Frozen));
        candidate["work_package_id"] = json!(work_package);
        candidate["owned_requirements"] = json!([data::requirement_id(2)]);
        candidate["acceptance"][0]["requirement_ids"] = json!([data::requirement_id(2)]);
        candidate
            .as_object_mut()
            .unwrap()
            .remove("semantic_inventory");
        let excerpt = "Exact external original\r\ncontains the literal $ref — exactly";
        let mut basis = plan_basis.clone();
        basis.push(json!({"kind":"external","basis_id":"E1"}));
        candidate["behavior_contract"] = json!({"version":1,
            "scenarios":[{"id":"S1","preconditions":["Original inputs present","Local owner checked"],
                "action":"Apply scoped change","outcome":"Preserve declared result","basis":basis,
                "acceptance_ids":["AC-1"],"verification_ids":["V-1"],"effects":["mutation","error","receipt"]}],
            "sources":sources.iter().map(|source|json!({"source_id":source.id,
                "applicability":{"kind":"applicable","scenario_ids":["S1"]}})).collect::<Vec<_>>(),
            "decisions":{"kind":"applicable","decisions":[{"id":"D1","statement":"Preserve outcome",
                "partitions":[{"id":"P1","statement":"Original result","scenario_ids":["S1"]},
                    {"id":"P2","statement":"Second retained partition","scenario_ids":["S1"]}]}]},
            "interactions":{"kind":"applicable","selection_rationale":"One explicit decision",
                "interactions":[{"id":"I1","statement":"Preserve shared result","participant_partition_ids":["P1"],
                    "scenario_ids":["S1"],"verification_ids":["V-1"]}]},
            "external_bases":[{"id":"E1","url":"https://example.invalid/original","observed_on":"2026-10-20",
                "applicable_version":"v1","excerpt":excerpt,"excerpt_digest":crate::compile::sha256(excerpt.as_bytes()),
                "full_document_digest":null}],"existing_behavior_bases":[],
            "method_limits":[{"out_of_scope":candidate["out_of_scope"][0],"basis":plan_basis}],
            "unfinished_capabilities":[{"statement":"Preserve unfinished boundary",
                "source_ids":[sources[0].id],"stop_conditions":candidate["stop_conditions"],"acceptance_ids":["AC-1"]}]});
        let mut risk = super::risk();
        risk.flags = vec![WorkPackageSpecRiskFlagV1::FalseGreen];
        let compile_in = |source_context: &WorkPackageSpecPlanContextV1, value: &Value| {
            let candidate = keelume_model::WorkPackageSpecRevision::from_live_json_v1(
                &keelume_model::canonicalize_json_value_v1(value).unwrap(),
            )
            .unwrap();
            let bindings = source_context
                .coverage
                .responsibility_definitions
                .iter()
                .flatten()
                .filter(|definition| definition.scope.contains(&candidate.work_package_id))
                .map(|definition| MilestoneVerificationBindingDraftV1 {
                    definition_id: definition.id.clone(),
                    verification_ids: vec![candidate.verifications[0].id.clone()],
                })
                .collect::<Vec<_>>();
            let coverage =
                live_policy::compile(source_context, &candidate, &risk, &bindings, None, None)
                    .unwrap();
            let content = WorkPackageCandidateContentV2 {
                candidate: &candidate,
                risk: &risk,
                milestone_bindings: &bindings,
                markdown_body: "Complete pure candidate original",
                evolution: None,
            };
            let rows = live_evolution::sources_facts(source_context, content, &coverage).unwrap();
            (coverage, rows)
        };
        let compile = |value: &Value| compile_in(context, value);
        let candidate_for = |source_context: &WorkPackageSpecPlanContextV1,
                             work_package_index: usize| {
            let work_package = data::work_package_id(work_package_index);
            let required = live_policy::required_sources(source_context, &work_package).unwrap();
            assert!(!required.is_empty());
            let plan_basis = required
                .iter()
                .map(|row| json!({"kind":"plan_source","source_id":row.id}))
                .collect::<Vec<_>>();
            let mut value = candidate.clone();
            value["work_package_id"] = json!(work_package);
            value["owned_requirements"] = json!([data::requirement_id(work_package_index)]);
            value["acceptance"][0]["requirement_ids"] =
                json!([data::requirement_id(work_package_index)]);
            let contract = &mut value["behavior_contract"];
            contract["sources"] = json!(
                required
                    .iter()
                    .map(|row| json!({"source_id":row.id,
                "applicability":{"kind":"applicable","scenario_ids":["S1"]}}))
                    .collect::<Vec<_>>()
            );
            let mut scenario_basis = plan_basis.clone();
            scenario_basis.push(json!({"kind":"external","basis_id":"E1"}));
            contract["scenarios"][0]["basis"] = json!(scenario_basis);
            contract["method_limits"][0]["basis"] = json!(plan_basis);
            contract["unfinished_capabilities"][0]["source_ids"] = json!([required[0].id]);
            value
        };
        fn rename(value: &mut Value, old: &str, new: &str) {
            match value {
                Value::String(text) if text == old => *text = new.to_owned(),
                Value::Array(rows) => rows.iter_mut().for_each(|row| rename(row, old, new)),
                Value::Object(fields) => fields.values_mut().for_each(|row| rename(row, old, new)),
                _ => {}
            }
        }
        let mut cases = Vec::new();
        for pointer in [
            "/behavior_contract/scenarios/0/preconditions/0",
            "/behavior_contract/scenarios/0/action",
            "/behavior_contract/scenarios/0/outcome",
            "/acceptance/0/statement",
            "/verifications/0/procedure",
            "/behavior_contract/decisions/decisions/0/statement",
            "/behavior_contract/decisions/decisions/0/partitions/0/statement",
            "/behavior_contract/interactions/interactions/0/statement",
            "/behavior_contract/interactions/selection_rationale",
            "/behavior_contract/external_bases/0/applicable_version",
            "/behavior_contract/unfinished_capabilities/0/statement",
            "/in_scope/0",
        ] {
            let mut changed = candidate.clone();
            *changed.pointer_mut(pointer).unwrap() = json!(format!("Changed original {pointer}"));
            cases.push((pointer.to_owned(), changed));
        }
        for pointer in [
            "/behavior_contract/scenarios/0/preconditions",
            "/behavior_contract/scenarios/0/basis",
            "/behavior_contract/scenarios/0/effects",
            "/behavior_contract/decisions/decisions/0/partitions",
            "/behavior_contract/method_limits/0/basis",
        ] {
            let mut changed = candidate.clone();
            changed
                .pointer_mut(pointer)
                .unwrap()
                .as_array_mut()
                .unwrap()
                .reverse();
            cases.push((format!("legal original order {pointer}"), changed));
        }
        for (old, new) in [
            ("S1", "S2"),
            ("D1", "D2"),
            ("P1", "P3"),
            ("I1", "I2"),
            ("AC-1", "AC-2"),
            ("V-1", "V-2"),
            ("E1", "E2"),
        ] {
            let mut changed = candidate.clone();
            rename(&mut changed, old, new);
            cases.push((format!("linked identifier {old}"), changed));
        }
        let mut optional = candidate.clone();
        optional["behavior_contract"]["external_bases"][0]["full_document_digest"] =
            json!(data::digest('9'));
        cases.push(("optional None/Some".to_owned(), optional.clone()));
        let some_nine_candidate = optional.clone();
        optional["behavior_contract"]["external_bases"][0]["full_document_digest"] =
            json!(data::digest('a'));
        cases.push(("optional alternate Some".to_owned(), optional.clone()));
        cases.push(("optional Some/Some".to_owned(), optional));
        for (pointer, value) in [
            (
                "/behavior_contract/external_bases/0/url",
                json!("https://example.invalid/revised"),
            ),
            (
                "/behavior_contract/external_bases/0/observed_on",
                json!("2026-10-21"),
            ),
            (
                "/allowed_paths/0",
                json!("src/another_work_package_path.rs"),
            ),
            ("/acceptance/0/scenario", json!("failure")),
            ("/verifications/0/tier", json!("regression")),
            (
                "/behavior_contract/unfinished_capabilities/0/source_ids/0",
                json!(sources[1].id),
            ),
        ] {
            let mut changed = candidate.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            cases.push((format!("legal independent value {pointer}"), changed));
        }
        let mut changed_limit = candidate.clone();
        let limit = json!("Do not extend the newly excluded behavior");
        changed_limit["out_of_scope"][0] = limit.clone();
        changed_limit["behavior_contract"]["method_limits"][0]["out_of_scope"] = limit;
        cases.push((
            "linked method limit/formal out_of_scope".to_owned(),
            changed_limit,
        ));
        let mut changed_stop = candidate.clone();
        let stop = json!("Stop if the revised invariant cannot be preserved");
        changed_stop["stop_conditions"][0] = stop.clone();
        changed_stop["behavior_contract"]["unfinished_capabilities"][0]["stop_conditions"][0] =
            stop;
        cases.push(("linked unfinished/formal stop".to_owned(), changed_stop));
        let mut existing_candidate = candidate.clone();
        let existing_text = "Retained existing behavior original\r\nwith literal $ref";
        existing_candidate["behavior_contract"]["existing_behavior_bases"] = json!([{
            "id":"B1","source_reference":"src/old_behavior.rs:17",
            "statement":"Preserve the existing observable result","original_text":existing_text,
            "original_digest":crate::compile::sha256(existing_text.as_bytes())
        }]);
        existing_candidate["behavior_contract"]["scenarios"][0]["basis"]
            .as_array_mut()
            .unwrap()
            .push(json!({"kind":"existing_behavior","basis_id":"B1"}));
        cases.push((
            "linked existing basis variant".to_owned(),
            existing_candidate.clone(),
        ));
        for pointer in [
            "/behavior_contract/existing_behavior_bases/0/source_reference",
            "/behavior_contract/existing_behavior_bases/0/statement",
        ] {
            let mut changed = existing_candidate.clone();
            *changed.pointer_mut(pointer).unwrap() =
                json!(format!("Changed retained original {pointer}"));
            cases.push((format!("existing original {pointer}"), changed));
        }
        let mut existing_id = existing_candidate.clone();
        rename(&mut existing_id, "B1", "B2");
        cases.push(("existing linked identifier B1".to_owned(), existing_id));
        let mut existing_text_changed = existing_candidate.clone();
        let text = "Different exact existing behavior original\r\n";
        existing_text_changed["behavior_contract"]["existing_behavior_bases"][0]["original_text"] =
            json!(text);
        existing_text_changed["behavior_contract"]["existing_behavior_bases"][0]["original_digest"] =
            json!(crate::compile::sha256(text.as_bytes()));
        cases.push((
            "existing linked original/digest".to_owned(),
            existing_text_changed,
        ));
        let mut changed_excerpt = candidate.clone();
        let text = "Different exact external original\r\n";
        changed_excerpt["behavior_contract"]["external_bases"][0]["excerpt"] = json!(text);
        changed_excerpt["behavior_contract"]["external_bases"][0]["excerpt_digest"] =
            json!(crate::compile::sha256(text.as_bytes()));
        cases.push(("linked excerpt/digest".to_owned(), changed_excerpt));
        let na = json!({"kind":"not_applicable","justification":{"rationale":"Explicit bounded N/A",
            "basis":plan_basis,"witness_scenario_ids":["S1"]}});
        let mut no_interaction = candidate.clone();
        no_interaction["behavior_contract"]["interactions"] = na.clone();
        cases.push((
            "interaction variant and witnesses".to_owned(),
            no_interaction.clone(),
        ));
        no_interaction["behavior_contract"]["decisions"] = na.clone();
        cases.push((
            "decision variant and dependent interaction".to_owned(),
            no_interaction,
        ));
        let mut no_source = candidate.clone();
        no_source["behavior_contract"]["scenarios"][0]["basis"]
            .as_array_mut()
            .unwrap()
            .retain(|row| row != &plan_basis[0]);
        let mut source_na = na;
        source_na["justification"]["basis"] = json!([plan_basis[1]]);
        no_source["behavior_contract"]["sources"][0]["applicability"] = source_na;
        cases.push((
            "source variant with reciprocal scenario basis".to_owned(),
            no_source,
        ));
        // An unreferenced formal leaf changes the candidate, not every behavior.
        let mut unrelated = candidate.clone();
        unrelated["goal"] = json!("Changed formal goal only");
        cases.push(("unrelated formal goal".to_owned(), unrelated));
        fn leaves(value: &Value, path: &str, result: &mut BTreeMap<String, Value>) {
            match value {
                Value::Object(fields) if !fields.is_empty() => {
                    for (key, value) in fields {
                        leaves(
                            value,
                            &format!("{path}/{}", key.replace('~', "~0").replace('/', "~1")),
                            result,
                        );
                    }
                }
                Value::Array(values) if !values.is_empty() => {
                    for (index, value) in values.iter().enumerate() {
                        leaves(value, &format!("{path}/{index}"), result);
                    }
                }
                _ => {
                    result.insert(path.to_owned(), value.clone());
                }
            }
        }
        let leaf_kind = |value: &Value| match value {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "empty_array",
            Value::Object(_) => "empty_object",
        };
        let mut encountered = BTreeMap::new();
        let mut perturbed = BTreeSet::new();
        let mut case_inventory = Vec::new();
        // Candidate adaptation already consumed the setup context's sources.
        // Rebuild the same originals so this calibration observes cold facts.
        let cold_context = build_context(plan_original);
        assert_eq!(&cold_context, context);
        assert!(cold_context.facts.get().is_none());
        let probe = live_policy::WorkPackageRootWorkProbe::start();
        assert!(probe.snapshot().is_empty());
        let original_pair = compile_in(&cold_context, &candidate);
        let compile_work = probe.snapshot();
        drop(probe);
        // Counter wiring/calibration on the already-needed legal baseline;
        // not a public acquisition, S/T matrix, or a latency measurement.
        {
            use crate::work_package_spec::live_basis::WorkPackageComposedRootsV2;
            use crate::work_package_spec::live_policy::{
                WorkPackageRootWorkCount, WorkPackageRootWorkKind as Kind, WorkPackageRootWorkProbe,
            };
            let encoded = |value: &Value| keelume_model::canonicalize_json_value_v1(value).unwrap();
            let count = |work: &BTreeMap<Kind, WorkPackageRootWorkCount>, kind| {
                work.get(&kind).cloned().unwrap_or_default()
            };
            let (coverage, rows) = &original_pair;
            let plan = coverage.facts.plan_sources.plan();
            let facts_bytes = encoded(&plan.entry_value()["facts"]);
            let root_bytes = encoded(&json!(plan.root()));
            assert_eq!(
                count(&compile_work, Kind::PlanFacts),
                WorkPackageRootWorkCount {
                    canonical_calls: 2,
                    canonical_bytes: (facts_bytes.len() + root_bytes.len()) as u64,
                    hash_starts: 1,
                    hash_completions: 1,
                    hash_bytes: facts_bytes.len() as u64,
                }
            );
            for family in [
                Kind::Behavior,
                Kind::PlanSharedSources,
                Kind::PlanWorkPackageSources,
            ] {
                let work = count(&compile_work, family);
                assert!(work.canonical_calls > 0 && work.hash_completions > 0);
                assert_eq!(work.hash_starts, work.hash_completions);
            }

            let probe = WorkPackageRootWorkProbe::start();
            let reused_pair = compile_in(&cold_context, &candidate);
            let reused_work = probe.snapshot();
            drop(probe);
            assert!(std::sync::Arc::ptr_eq(
                plan,
                reused_pair.0.facts.plan_sources.plan()
            ));
            assert_eq!(coverage.root(), reused_pair.0.root());
            for family in [
                Kind::PlanFacts,
                Kind::PlanSharedSources,
                Kind::PlanWorkPackageSources,
            ] {
                assert_eq!(
                    count(&reused_work, family),
                    WorkPackageRootWorkCount::default()
                );
            }
            assert!(count(&reused_work, Kind::Behavior).hash_completions > 0);

            let probe = WorkPackageRootWorkProbe::start();
            assert!(probe.snapshot().is_empty());
            let source_set_root = WorkPackageComposedRootsV2::default()
                .source_set(rows)
                .unwrap();
            let source_set_work = probe.snapshot();
            drop(probe);
            let mut expected_content = WorkPackageComposedRootsV2::default();
            let source_preimages = rows
                .iter()
                .map(|row| {
                    encoded(&json!({
                        "algorithm":"keelume.work_package.commitment-source.v2","id":row.id,"key":row.key,
                        "content_root":expected_content.content(&row.content).unwrap(),
                        "relevant":row.relevant,"review_keys":row.review_keys
                    }))
                })
                .collect::<Vec<_>>();
            let set_preimage = encoded(
                &json!({"algorithm":"keelume.work_package.commitment-source-set.v2",
                "sources":source_preimages.iter().map(|bytes|crate::compile::sha256(bytes)).collect::<Vec<_>>() }),
            );
            assert_eq!(source_set_root, crate::compile::sha256(&set_preimage));
            assert_eq!(
                count(&source_set_work, Kind::CommitmentSource),
                WorkPackageRootWorkCount {
                    canonical_calls: rows.len() as u64,
                    canonical_bytes: source_preimages
                        .iter()
                        .map(|bytes| bytes.len() as u64)
                        .sum(),
                    hash_starts: rows.len() as u64,
                    hash_completions: rows.len() as u64,
                    hash_bytes: source_preimages
                        .iter()
                        .map(|bytes| bytes.len() as u64)
                        .sum(),
                }
            );
            assert_eq!(
                count(&source_set_work, Kind::SourceSet),
                WorkPackageRootWorkCount {
                    canonical_calls: 1,
                    canonical_bytes: set_preimage.len() as u64,
                    hash_starts: 1,
                    hash_completions: 1,
                    hash_bytes: set_preimage.len() as u64,
                }
            );
            assert!(!source_set_work.contains_key(&Kind::PlanFacts));

            let bindings = coverage
                .milestone_bindings
                .iter()
                .map(|row| MilestoneVerificationBindingDraftV1 {
                    definition_id: row.definition_id.clone(),
                    verification_ids: row.verification_ids.clone(),
                })
                .collect::<Vec<_>>();
            let content = WorkPackageCandidateContentV2 {
                candidate: &coverage.facts.candidate,
                risk: &risk,
                milestone_bindings: &bindings,
                markdown_body: "Complete pure candidate original",
                evolution: None,
            };
            let generation = &context.provenance.artifact_ref.generation_id;
            let candidate_root = crate::work_package_spec::live_wire::content_root(
                generation,
                &context.project.id,
                context.plan_ref(),
                content,
            )
            .unwrap();
            // Empty participant facts are a pure packet input, never proof of
            // an admitted preparer, review, Approved Plan or current selection.
            let participants = crate::identity::DeclaredParticipantBasisV1::extend(
                generation.clone(),
                None,
                candidate_root.clone(),
                Vec::new(),
            )
            .unwrap();
            let subject = crate::work_package_spec::live_review::WorkPackageReviewSubjectV2 {
                generation_id: generation,
                project_id: &context.project.id,
                content,
                candidate_root: &candidate_root,
                participants: &participants,
                coverage,
                evolution: None,
            };
            let probe = WorkPackageRootWorkProbe::start();
            assert!(probe.snapshot().is_empty());
            let packets =
                crate::work_package_spec::live_review::test_shared_packet_roots(&subject).unwrap();
            let packet_work = probe.snapshot();
            drop(probe);
            let assignments = live_evolution::assignments(coverage);
            let original_assignment =
                |row: &live_evolution::WorkPackageReviewAssignmentV2<'_>| match row.formal_basis {
                    Some(basis) => {
                        json!({"key":row.key,"basis":basis,"obligation_root":row.obligation_root})
                    }
                    None => json!({"key":row.key,"obligation_root":row.obligation_root}),
                };
            let mut canonical_fragments = vec![
                json!(content.reference()),
                json!(candidate_root),
                json!(coverage.root()),
                json!(generation),
                json!(participants.root()),
                json!(context.project.id),
            ];
            canonical_fragments.extend(assignments.iter().map(original_assignment));
            let mut packet_hash_bytes = 0;
            for (slot, root) in &packets {
                canonical_fragments.push(json!(slot));
                let assigned = assignments
                    .iter()
                    .filter(|row| row.required_slots.contains(slot))
                    .map(original_assignment)
                    .collect::<Vec<_>>();
                let original = encoded(
                    &json!({"algorithm":"keelume.work_package.review-packet.v2",
                    "assigned":assigned,"candidate_ref":content.reference(),"candidate_root":candidate_root,
                    "coverage_root":coverage.root(),"generation_id":generation,
                    "participant_basis_root":participants.root(),"project_id":context.project.id,"slot":slot}),
                );
                assert_eq!(*root, crate::compile::sha256(&original));
                packet_hash_bytes += original.len() as u64;
            }
            assert!(!packets.is_empty());
            assert_eq!(
                count(&packet_work, Kind::Packet),
                WorkPackageRootWorkCount {
                    canonical_calls: canonical_fragments.len() as u64,
                    canonical_bytes: canonical_fragments
                        .iter()
                        .map(|value| encoded(value).len() as u64)
                        .sum(),
                    hash_starts: packets.len() as u64,
                    hash_completions: packets.len() as u64,
                    hash_bytes: packet_hash_bytes,
                }
            );
            assert_eq!(
                packet_work.len(),
                1,
                "packet scope does not retain another probe's work"
            );
            println!("task5-root-work-calibration {}",serde_json::to_string(&json!({
                "scope":"same legal pure candidate; primitive wiring and independent byte-length calibration only",
                "plan_source_count":plan.sources().unwrap().len(),
                "plan_work_package_count":plan.work_package_ids.len(),
                "work_package_required_source_count":coverage.facts.plan_sources.iter().count(),
                "commitment_rows":rows.len(),"compile":compile_work,"reused_compile":reused_work,"source_set":source_set_work,"packet":packet_work,
                "limitations":["not an S/T growth matrix or App latency","Planning direct canonical/hash and formal owner work are not a total here",
                    "lineage and track are instrumented but not sampled by this calibration","no acquired approval/selection or carry lifecycle"]
            })).unwrap());
        }
        let some_nine_pair = compile(&some_nine_candidate);
        let existing_pair = compile(&existing_candidate);
        // The same public producer must retain two unequal, legally compiled
        // WorkPackage source selectors while deduplicating their identical Plan facts.
        {
            use crate::work_package_spec::live_basis::WorkPackageFactOutputV2;
            let sibling_value = candidate_for(context, 3);
            let (sibling, _) = compile(&sibling_value);
            let expected_sibling =
                live_policy::required_sources(context, &data::work_package_id(3)).unwrap();
            assert_ne!(json!(sources), json!(expected_sibling));
            let mut output = WorkPackageFactOutputV2::default();
            output.collect_coverage(&original_pair.0).unwrap();
            output.collect_coverage(&sibling).unwrap();
            output.seal();
            let left = live_policy::coverage_presentation(&original_pair.0, &mut output).unwrap();
            let right = live_policy::coverage_presentation(&sibling, &mut output).unwrap();
            let bundle = output.finish(json!({"left":left,"right":right}));
            assert_eq!(bundle["common"]["plan_facts"].as_array().unwrap().len(), 1);
            assert_eq!(
                bundle["common"]["work_package_facts"]
                    .as_array()
                    .unwrap()
                    .len(),
                2
            );
            let universe = &bundle["common"]["plan_facts"][0]["facts"]["commitment_sources"];
            for (work_package, expected) in [
                (data::work_package_id(2), &sources),
                (data::work_package_id(3), &expected_sibling),
            ] {
                let originals = &bundle["common"]["work_package_facts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| {
                        row["originals"]["candidate"]["work_package_id"] == json!(work_package)
                    })
                    .unwrap()["originals"];
                let selectors = originals["plan_sources"].as_array().unwrap();
                assert_eq!(selectors.len(), expected.len());
                assert!(selectors.len() < universe.as_array().unwrap().len());
                for (selector, original) in selectors.iter().zip(expected) {
                    let index = universe
                        .as_array()
                        .unwrap()
                        .iter()
                        .position(|row| row["id"] == json!(original.id))
                        .unwrap();
                    let path = format!("/common/plan_facts/0/facts/commitment_sources/{index}");
                    assert_eq!(selector, &json!({"$ref":path}));
                    assert_eq!(bundle.pointer(&path).unwrap(), &json!(original));
                }
            }
        }
        // Extra common and unrelated originals let the T axis fix both the
        // complete universe S and this one consumer's required subset R.
        fn axis_plan(work_packages: usize, extra_common: usize, extra_filler: usize) -> Value {
            let mut value = json!(data::plan_with_work_packages(
                work_packages,
                None,
                Vec::new()
            ));
            value["execution_dependencies"] = json!([]);
            value["selected_frontier"] = json!(
                (0..work_packages)
                    .map(data::work_package_id)
                    .collect::<Vec<_>>()
            );
            let text_root = |text: &Value| {
                crate::compile::sha256(&keelume_model::canonicalize_json_value_v1(text).unwrap())
            };
            let mut common = vec![
                json!({"kind":"goal"}),
                json!({"kind":"milestone_outcome","milestone_id":"M1"}),
            ];
            for section in [
                "observable_success",
                "non_goals",
                "constraints",
                "assumptions",
                "unacceptable_failures",
            ] {
                for text in value[section].as_array().unwrap() {
                    common.push(
                        json!({"kind":"text","section":section,"text_digest":text_root(text)}),
                    );
                }
            }
            for text in value["milestones"][0]["exit_conditions"]
                .as_array()
                .unwrap()
            {
                common.push(json!({"kind":"milestone_exit","milestone_id":"M1","text_digest":text_root(text)}));
            }
            for index in 0..extra_common {
                let text = json!(format!("Diagnostic common exclusion {index}"));
                common.push(
                    json!({"kind":"text","section":"non_goals","text_digest":text_root(&text)}),
                );
                value["non_goals"].as_array_mut().unwrap().push(text);
            }
            let mut filler = Vec::new();
            for index in 0..extra_filler {
                let text = json!(format!("Diagnostic unrelated exclusion {index}"));
                filler.push(
                    json!({"kind":"text","section":"non_goals","text_digest":text_root(&text)}),
                );
                value["non_goals"].as_array_mut().unwrap().push(text);
            }
            let mut definitions = vec![json!({"id":"axis-common","source_refs":common,
                "owner_work_package_id":data::work_package_id(0),"required_support":{"kind":"work_packages",
                    "work_package_ids":(1..work_packages).map(data::work_package_id).collect::<Vec<_>>()}})];
            if !filler.is_empty() {
                definitions.push(json!({"id":"axis-filler","source_refs":filler,
                    "owner_work_package_id":data::work_package_id(1),"required_support":{"kind":"work_packages","work_package_ids":[]}}));
            }
            definitions.extend((0..work_packages).map(|index|json!({"id":format!("axis-requirement-{index}"),
                "source_refs":[{"kind":"requirement","requirement_id":data::requirement_id(index)}],
                "owner_work_package_id":data::work_package_id(index),"required_support":{"kind":"work_packages","work_package_ids":[]}})));
            value["responsibility_contract"] = json!({"version":1,"definitions":definitions});
            value
        }
        {
            use crate::work_package_spec::live_basis::WorkPackageComposedRootsV2;
            use crate::work_package_spec::live_plan_facts::WorkPackagePlanFactsV2;
            use crate::work_package_spec::live_policy::{
                WorkPackageRootWorkKind as Kind, WorkPackageRootWorkProbe,
            };
            // Setup is outside observed work. No facts Arc or operation-local
            // memo crosses groups; every cell processes only WorkPackage0 once.
            let base_counts = [21usize, 42, 84].map(|work_packages| {
                let context = build_context(&axis_plan(work_packages, 0, 0));
                if work_packages == 21 {
                    compare(
                        &context,
                        &context,
                        &data::work_package_id(0),
                        "dense-source-scope-small",
                    )
                    .unwrap();
                }
                let facts = WorkPackagePlanFactsV2::from_context(&context).unwrap();
                let required = live_policy::required_sources(&context, &data::work_package_id(0))
                    .unwrap()
                    .len();
                (work_packages, facts.sources().unwrap().len(), required)
            });
            let max_base_sources = base_counts
                .iter()
                .map(|(_, sources, _)| *sources)
                .max()
                .unwrap();
            let low = 2 * max_base_sources;
            let low_required = base_counts
                .iter()
                .map(|(_, _, required)| *required)
                .max()
                .unwrap()
                + max_base_sources / 2;
            let mut observed_coordinates = BTreeSet::new();
            let mut groups = Vec::new();
            let mut group_counts = Vec::new();
            for expected_sources in [low, 2 * low] {
                let expected_required = if expected_sources == low {
                    low_required
                } else {
                    2 * low_required
                };
                for (expected_work_packages, base_sources, base_required) in base_counts {
                    if expected_sources != low && expected_work_packages == 84 {
                        continue;
                    }
                    let common_extra = expected_required
                        .checked_sub(base_required)
                        .expect("target R must contain the legal base subset");
                    let extra_total = expected_sources
                        .checked_sub(base_sources)
                        .expect("target S must contain the legal base universe");
                    let filler_extra = extra_total
                        .checked_sub(common_extra)
                        .expect("target S must contain the chosen R plus unrelated sources");
                    let plan_original =
                        axis_plan(expected_work_packages, common_extra, filler_extra);
                    let setup_context = build_context(&plan_original);
                    let values = [candidate_for(&setup_context, 0)];
                    let context = build_context(&plan_original);
                    assert_eq!(context, setup_context);
                    assert!(context.facts.get().is_none());
                    drop(setup_context);
                    let probe = WorkPackageRootWorkProbe::start();
                    assert!(probe.snapshot().is_empty());
                    let mut actual_sources = None;
                    let mut actual_work_packages = None;
                    let mut selected_source_counts = Vec::new();
                    let mut commitment_row_counts = Vec::new();
                    let mut packet_counts = Vec::new();
                    let mut responsibility_source_count = 0;
                    let mut scope_membership_count = 0;
                    for value in &values {
                        // No known table and no setup facts enter this cold
                        // WorkPackage compile; this is not an App acquisition.
                        let (coverage, rows) = compile_in(&context, value);
                        let facts = coverage.facts.plan_sources.plan();
                        let sources = facts.sources().unwrap().len();
                        let work_packages = facts.work_package_ids.len();
                        let responsibilities = facts
                            .sources()
                            .unwrap()
                            .iter()
                            .filter(|row| row.key["kind"] == "responsibility_source")
                            .collect::<Vec<_>>();
                        responsibility_source_count = responsibilities.len();
                        scope_membership_count = responsibilities
                            .iter()
                            .map(|row| {
                                facts
                                    .endpoint()
                                    .unwrap()
                                    .assignment(row)
                                    .expect("checked responsibility scope")
                                    .scope
                                    .len()
                            })
                            .sum::<usize>();
                        if let Some(previous) = actual_sources {
                            assert_eq!(previous, sources);
                        }
                        if let Some(previous) = actual_work_packages {
                            assert_eq!(previous, work_packages);
                        }
                        actual_sources = Some(sources);
                        actual_work_packages = Some(work_packages);
                        selected_source_counts.push(coverage.facts.plan_sources.iter().count());
                        commitment_row_counts.push(rows.len());
                        WorkPackageComposedRootsV2::default()
                            .source_set(&rows)
                            .unwrap();
                        let bindings = coverage
                            .milestone_bindings
                            .iter()
                            .map(|row| MilestoneVerificationBindingDraftV1 {
                                definition_id: row.definition_id.clone(),
                                verification_ids: row.verification_ids.clone(),
                            })
                            .collect::<Vec<_>>();
                        let content = WorkPackageCandidateContentV2 {
                            candidate: &coverage.facts.candidate,
                            risk: &risk,
                            milestone_bindings: &bindings,
                            markdown_body: "Complete pure candidate original",
                            evolution: None,
                        };
                        let generation = &context.provenance.artifact_ref.generation_id;
                        let candidate_root = crate::work_package_spec::live_wire::content_root(
                            generation,
                            &context.project.id,
                            context.plan_ref(),
                            content,
                        )
                        .unwrap();
                        let participants = crate::identity::DeclaredParticipantBasisV1::extend(
                            generation.clone(),
                            None,
                            candidate_root.clone(),
                            Vec::new(),
                        )
                        .unwrap();
                        let subject =
                            crate::work_package_spec::live_review::WorkPackageReviewSubjectV2 {
                                generation_id: generation,
                                project_id: &context.project.id,
                                content,
                                candidate_root: &candidate_root,
                                participants: &participants,
                                coverage: &coverage,
                                evolution: None,
                            };
                        packet_counts.push(
                            crate::work_package_spec::live_review::test_shared_packet_roots(
                                &subject,
                            )
                            .unwrap()
                            .len(),
                        );
                    }
                    let work = probe.snapshot();
                    drop(probe);
                    let sources = actual_sources.unwrap();
                    let work_packages = actual_work_packages.unwrap();
                    assert_eq!(
                        (sources, work_packages),
                        (expected_sources, expected_work_packages)
                    );
                    assert!(sources >= work_packages);
                    assert_eq!(values.len(), 1);
                    assert!(observed_coordinates.insert((sources, work_packages)));
                    for family in [
                        Kind::Behavior,
                        Kind::RetainedLiteral,
                        Kind::CommitmentSource,
                        Kind::SourceSet,
                        Kind::PlanFacts,
                        Kind::PlanSharedSources,
                        Kind::PlanWorkPackageSources,
                        Kind::Packet,
                    ] {
                        let count = work
                            .get(&family)
                            .expect("each real group reaches every observed root family");
                        assert!(count.canonical_bytes > 0 && count.hash_bytes > 0);
                        assert_eq!(count.hash_starts, count.hash_completions);
                    }
                    let row_count = commitment_row_counts.iter().sum::<usize>() as u64;
                    let envelopes = work.get(&Kind::CommitmentSource).unwrap();
                    assert_eq!(
                        (
                            envelopes.canonical_calls,
                            envelopes.hash_starts,
                            envelopes.hash_completions
                        ),
                        (row_count, row_count, row_count),
                        "one actual envelope encode/hash per commitment row"
                    );
                    let set = work.get(&Kind::SourceSet).unwrap();
                    assert_eq!(
                        (set.canonical_calls, set.hash_starts, set.hash_completions),
                        (1, 1, 1),
                        "one source-set preimage for the one consumer operation"
                    );
                    let required_sources = selected_source_counts[0];
                    assert_eq!(
                        required_sources, expected_required,
                        "S/T axes must not drift the fixed required subset size R"
                    );
                    group_counts.push((sources, work_packages, required_sources, work.clone()));
                    groups.push(json!({"plan_source_count":sources,"plan_work_package_count":work_packages,
                        "consumer_work_package":data::work_package_id(0),"required_source_count":required_sources,
                        "responsibility_source_count":responsibility_source_count,"scope_membership_count":scope_membership_count,
                        "common_extra":common_extra,"filler_extra":filler_extra,
                        "candidate_count":values.len(),"work_package_required_source_counts":selected_source_counts,
                        "commitment_row_counts":commitment_row_counts,"packet_counts":packet_counts,"work":work}));
                }
            }
            assert_eq!(
                observed_coordinates,
                [
                    (low, 21),
                    (low, 42),
                    (low, 84),
                    (2 * low, 21),
                    (2 * low, 42)
                ]
                .into_iter()
                .collect()
            );
            let mut relative = Vec::new();
            for (axis, before, after) in [
                ("source", (low, 21), (2 * low, 21)),
                ("source", (low, 42), (2 * low, 42)),
                ("work_package", (low, 21), (low, 42)),
                ("work_package", (low, 42), (low, 84)),
                ("work_package", (2 * low, 21), (2 * low, 42)),
            ] {
                let a = group_counts
                    .iter()
                    .find(|row| (row.0, row.1) == before)
                    .unwrap();
                let b = group_counts
                    .iter()
                    .find(|row| (row.0, row.1) == after)
                    .unwrap();
                if axis == "work_package" {
                    assert_eq!(
                        (a.0, a.2),
                        (b.0, b.2),
                        "T-axis comparison fixes actual S and R"
                    );
                    // Identifiers, text originals, revision and fixed-width
                    // digest/header lengths are the same in these cells.
                    // Finite roots and packet selection must not re-encode
                    // the growing scope memberships.
                    for family in [Kind::Behavior, Kind::SourceSet, Kind::Packet] {
                        assert_eq!(
                            a.3.get(&family),
                            b.3.get(&family),
                            "fixed S/R finite preimage work changed with T: {family:?} {before:?} -> {after:?}"
                        );
                    }
                }
                let families =
                    a.3.keys()
                        .chain(b.3.keys())
                        .copied()
                        .collect::<BTreeSet<_>>();
                let ratio = |after: u64, before: u64| {
                    if before == 0 {
                        None
                    } else {
                        Some(after as f64 / before as f64)
                    }
                };
                let work = families
                    .into_iter()
                    .map(|family| {
                        let old = a.3.get(&family).cloned().unwrap_or_default();
                        let new = b.3.get(&family).cloned().unwrap_or_default();
                        json!({"family":family,"before":old,"after":new,
                        "canonical_calls_ratio":ratio(new.canonical_calls,old.canonical_calls),
                        "canonical_bytes_ratio":ratio(new.canonical_bytes,old.canonical_bytes),
                        "hash_completions_ratio":ratio(new.hash_completions,old.hash_completions),
                        "hash_bytes_ratio":ratio(new.hash_bytes,old.hash_bytes)})
                    })
                    .collect::<Vec<_>>();
                relative.push(json!({"axis":axis,"before":{"S":a.0,"T":a.1,"R":a.2},
                    "after":{"S":b.0,"T":b.1,"R":b.2},"work":work}));
            }
            println!("task5-root-work-source-work_package-axes {}",serde_json::to_string(&json!({
                "scope":"five legal pure WorkPackage-owner cold compile/source-set/shared-packet operations; each processes only the same consumer WorkPackage0",
                "groups":groups,"relative_counts":relative,
                "retained_literal_cost":"complete serialized formal responsibility definitions remain in ReviewVerification and ReviewMilestoneBinding source inputs; this family is reported, not included in the finite-root T-independence assertion",
                "limitations":["Plan construction and fixture adaptation are outside probes","no App timing, Store IO or public lifecycle",
                    "no exact ratio or universal growth/performance threshold","lineage/carry/track remain unobserved here; fixed-facts consumer C is reported separately",
                    "the source axis doubles S and R together; the WorkPackage axis fixes both S and R, with actual scope memberships reported separately",
                    "WorkPackage live_codec/digest and named direct hashes do not include every Planning/formal/raw canonical or hash path"]
            })).unwrap());
        }
        for (name, value) in cases {
            let (before_value, (original, original_sources)) = if name == "optional Some/Some" {
                (&some_nine_candidate, &some_nine_pair)
            } else if name.starts_with("existing ") {
                (&existing_candidate, &existing_pair)
            } else {
                (&candidate, &original_pair)
            };
            let (changed, changed_sources) = compile(&value);
            // Only successful production parse+compile values enter this inventory.
            // An array index denotes an original position, not a semantic ID.
            let mut left_leaves = BTreeMap::new();
            let mut right_leaves = BTreeMap::new();
            leaves(before_value, "", &mut left_leaves);
            leaves(&value, "", &mut right_leaves);
            let paths = left_leaves
                .keys()
                .chain(right_leaves.keys())
                .cloned()
                .collect::<BTreeSet<_>>();
            let mut changes = Vec::new();
            for path in paths {
                let left = left_leaves.get(&path);
                let right = right_leaves.get(&path);
                let kinds = encountered
                    .entry(path.clone())
                    .or_insert_with(BTreeSet::new);
                for value in left.into_iter().chain(right) {
                    kinds.insert(leaf_kind(value));
                }
                if left != right {
                    perturbed.insert(path.clone());
                    changes.push(json!({"path":path,"change":match (left,right) {
                        (None,Some(_))=>"added",(Some(_),None)=>"removed",_=>"changed"},
                        "before_kind":left.map(leaf_kind),"after_kind":right.map(leaf_kind)}));
                }
            }
            assert!(
                !changes.is_empty(),
                "legal mutation must change an actual original leaf: {name}"
            );
            let category = if name.contains("linked identifier") {
                "linked_identifier"
            } else if name.starts_with("legal original order") {
                "ordered_originals"
            } else if name.starts_with("optional") {
                "optional_transition_or_value"
            } else if name.contains("variant") {
                "enum_with_required_dependencies"
            } else if name == "linked excerpt/digest" || name == "existing linked original/digest" {
                "original_bytes_and_matching_digest"
            } else if name.starts_with("linked ") {
                "original_and_required_formal_reference"
            } else {
                "declared_scalar_change"
            };
            case_inventory.push(json!({"case":name,"category":category,"changed_paths":changes}));
            for (a, b) in [(original, &changed), (&changed, original)] {
                let mut pair = WorkPackageFactsPairEq::default();
                let a_rows = a
                    .behavior_obligations
                    .iter()
                    .map(|row| (serde_json::to_string(&row.key).unwrap(), row))
                    .collect::<BTreeMap<_, _>>();
                let b_rows = b
                    .behavior_obligations
                    .iter()
                    .map(|row| (serde_json::to_string(&row.key).unwrap(), row))
                    .collect::<BTreeMap<_, _>>();
                let keys = a_rows
                    .keys()
                    .chain(b_rows.keys())
                    .cloned()
                    .collect::<BTreeSet<_>>();
                let mut old_impacts = Vec::new();
                let mut exact_impacts = Vec::new();
                for key in keys {
                    let (old_equal, exact_equal) = match (a_rows.get(&key), b_rows.get(&key)) {
                        (Some(a), Some(b)) => (
                            a.basis.legacy_expanded().unwrap()
                                == b.basis.legacy_expanded().unwrap(),
                            pair.same_basis(&a.basis, &b.basis).unwrap(),
                        ),
                        _ => (false, false),
                    };
                    if !old_equal {
                        old_impacts.push(key.clone());
                    }
                    if !exact_equal {
                        exact_impacts.push(key);
                    }
                }
                assert_eq!(
                    exact_impacts, old_impacts,
                    "complete behavior impact set: {name}"
                );
                for row in &a.behavior_obligations {
                    let literal: WorkPackageBehaviorBasisV1 =
                        row.basis.legacy_expanded().unwrap().into();
                    assert!(
                        pair.same_basis(&row.basis, &literal).unwrap(),
                        "reachable representation: {name}"
                    );
                    assert!(
                        pair.same_basis(&literal, &row.basis).unwrap(),
                        "reverse representation: {name}"
                    );
                }
                for old in &a.interactions {
                    if let Some(new) = b
                        .interactions
                        .iter()
                        .find(|row| row.interaction_id == old.interaction_id)
                    {
                        for (kind, left, right) in [
                            ("guarantee", &old.guarantee, &new.guarantee),
                            ("full_basis", &old.full_basis, &new.full_basis),
                        ] {
                            assert_eq!(
                                pair.same_basis(left, right).unwrap(),
                                left.legacy_expanded().unwrap() == right.legacy_expanded().unwrap(),
                                "{name}: {kind}"
                            );
                        }
                    }
                }
                if name == "/behavior_contract/scenarios/0/outcome" {
                    assert!(
                        pair.same_basis(&a.interactions[0].guarantee, &b.interactions[0].guarantee)
                            .unwrap()
                    );
                    assert!(
                        !pair
                            .same_basis(
                                &a.interactions[0].full_basis,
                                &b.interactions[0].full_basis
                            )
                            .unwrap()
                    );
                }
                if name == "unrelated formal goal" {
                    assert!(exact_impacts.is_empty());
                }
            }
            live_evolution::assert_test_source_pair_matches_complete_originals(
                original_sources,
                &changed_sources,
            );
            live_evolution::assert_test_source_pair_matches_complete_originals(
                &changed_sources,
                original_sources,
            );
        }
        let coverage = encountered.iter().map(|(path,kinds)|json!({"path":path,"observed_kinds":kinds,
            "classification":if perturbed.contains(path) {"changed_in_at_least_one_legal_case"}
                else if kinds.contains("empty_array") || kinds.contains("empty_object") {"unexpanded_empty_collection"}
                else if kinds.contains("null") {"present_null_not_perturbed"}
                else {"present_leaf_not_perturbed"}})).collect::<Vec<_>>();
        println!("task5-legal-leaf-inventory {}",serde_json::to_string(&json!({
            "scope":"actual terminal paths of this finite set of production-parsed and compiled candidate values",
            "cases":case_inventory,"leaves":coverage,
            "fixed_or_endpoint_bound":[
                {"paths":["/schema_version","/behavior_contract/version"],"reason":"fixed supported wire versions; arbitrary changes are parser negatives, not legal equality pairs"},
                {"paths":["/work_package_id","/owned_requirements","/acceptance/0/requirement_ids","/integration_outcome"],"reason":"bound to this requirement-owned current Plan WorkPackage; legal changed identity or integration shape requires a corresponding different Plan endpoint"},
                {"paths":["/behavior_contract/sources/*/source_id","/behavior_contract/scenarios/*/basis/*/source_id","/behavior_contract/method_limits/*/basis/*/source_id"],"reason":"owner-derived Plan source identities; existing same-test Plan endpoint changes exercise source/responsibility originals, while linked scenario/AC/Verification/external/existing IDs are exercised in this matrix"},
                {"paths":["/revision","/state"],"reason":"candidate/lifecycle coordinates; representative public successor witness covers actual Frozen predecessor/current transitions, not arbitrary state mutation here"}
            ],
            "limitations":["changed in a legal linked case does not prove an isolated natural-language meaning",
                "array positions are reported mechanically; no sorted-set rejection is counted as a legal case",
                "absent schema fields, uninstantiated enum variants and members of empty collections are not enumerated",
                "carry reviewer/provenance/Finding policy remains covered by representative public flows, not this inventory",
                "this is not exhaustive schema or behavioral completeness"]})).unwrap());
    }

    let mut base = json!(data::plan_with_work_packages(6, None, Vec::new()));
    base["selected_frontier"] = json!([data::work_package_id(2), data::work_package_id(3)]);
    base["execution_dependencies"] = json!([
        {"upstream_work_package_id":data::work_package_id(1),"downstream_work_package_id":data::work_package_id(0),"intent":"Direct provider"},
        {"upstream_work_package_id":data::work_package_id(2),"downstream_work_package_id":data::work_package_id(1),"intent":"Transitive provider"}
    ]);
    let text_digest = |value: &Value| {
        crate::compile::sha256(&keelume_model::canonicalize_json_value_v1(value).unwrap())
    };
    let mut common = vec![
        json!({"kind":"goal"}),
        json!({
            "kind":"milestone_outcome","milestone_id":"M1"
        }),
    ];
    for section in [
        "observable_success",
        "non_goals",
        "constraints",
        "assumptions",
        "unacceptable_failures",
    ] {
        for text in base[section].as_array().unwrap() {
            common.push(json!({"kind":"text","section":section,"text_digest":text_digest(text)}));
        }
    }
    for text in base["milestones"][0]["exit_conditions"].as_array().unwrap() {
        common.push(
            json!({"kind":"milestone_exit","milestone_id":"M1","text_digest":text_digest(text)}),
        );
    }
    let mut definitions = vec![json!({
        "id":"common","source_refs":common,"owner_work_package_id":data::work_package_id(4),
        "required_support":{"kind":"work_packages","work_package_ids":[data::work_package_id(0)]}
    })];
    for index in 0..6 {
        let support = if index == 0 {
            vec![data::work_package_id(4)]
        } else {
            Vec::new()
        };
        definitions.push(json!({
            "id":format!("requirement-{index}"),
            "source_refs":[{"kind":"requirement","requirement_id":data::requirement_id(index)}],
            "owner_work_package_id":data::work_package_id(index),
            "required_support":{"kind":"work_packages","work_package_ids":support}
        }));
    }
    for (upstream, downstream) in [(1, 0), (2, 1)] {
        definitions.push(json!({
            "id":format!("provider-{upstream}-{downstream}"),
            "source_refs":[{"kind":"dependency","upstream_work_package_id":data::work_package_id(upstream),
                "downstream_work_package_id":data::work_package_id(downstream)}],
            "owner_work_package_id":data::work_package_id(downstream),
            "required_support":{"kind":"work_packages","work_package_ids":[data::work_package_id(upstream)]}
        }));
    }
    base["responsibility_contract"] = json!({"version":1,"definitions":definitions});
    let before = context(&base);
    assignment_work_and_definition_reassignment(&base);
    grouped_relocation(&base);
    legal_behavior_pairs(&before, &base, context);
    // The historical LP2 provider-closure C-axis measurement is retired with
    // that policy, not relabelled as a new performance result. The complete
    // source/behavior oracles above remain active; the RC3 fixture below owns
    // precise-use status, original-subset and bounded-sharing expectations.
    let original = context_value(&before);
    assert_eq!(
        compare(&before, &before, &data::work_package_id(0), "identity").unwrap()["status"],
        "unchanged"
    );
    {
        let mut variant = base.clone();
        variant["requirements"][1]["owner_work_package_id"] = json!(data::work_package_id(0));
        for definition in variant["responsibility_contract"]["definitions"]
            .as_array_mut()
            .unwrap()
        {
            match definition["id"].as_str().unwrap() {
                "requirement-1" => {
                    definition["owner_work_package_id"] = json!(data::work_package_id(0))
                }
                "provider-1-0" => definition["required_support"]["work_package_ids"] = json!([]),
                _ => {}
            }
        }
        let variant = context(&variant);
        compare(
            &variant,
            &variant,
            &data::work_package_id(1),
            "dependency-endpoint-integration-small",
        )
        .unwrap();
    }

    for (name, changes, expected, own_sources_equal) in [
        (
            "owner_support_reassignment",
            vec![
                (
                    "/responsibility_contract/definitions/0/owner_work_package_id",
                    json!(data::work_package_id(0)),
                ),
                (
                    "/responsibility_contract/definitions/0/required_support/work_package_ids",
                    json!([data::work_package_id(4)]),
                ),
            ],
            "changed",
            false,
        ),
        (
            "own_scope_removal",
            vec![(
                "/responsibility_contract/definitions/0/required_support/work_package_ids",
                json!([]),
            )],
            "changed",
            false,
        ),
        (
            "owner_required_provider_removal",
            vec![(
                "/responsibility_contract/definitions/1/required_support/work_package_ids",
                json!([]),
            )],
            "changed",
            false,
        ),
        (
            "direct_provider_commitment",
            vec![(
                "/requirements/1/title",
                json!("Changed direct provider commitment"),
            )],
            "changed",
            true,
        ),
        (
            "transitive_provider_commitment",
            vec![(
                "/requirements/2/title",
                json!("Changed transitive provider commitment"),
            )],
            "changed",
            true,
        ),
        (
            "unrelated_work_package_commitment",
            vec![(
                "/requirements/3/title",
                json!("Changed unrelated commitment"),
            )],
            "unchanged",
            true,
        ),
    ] {
        let mut changed = base.clone();
        for (pointer, value) in changes {
            *changed.pointer_mut(pointer).unwrap() = value;
        }
        let after = context(&changed);
        let result = compare(
            &before,
            &after,
            &data::work_package_id(0),
            &format!("{name}/forward"),
        )
        .unwrap();
        assert_eq!(result["status"], expected, "{name}");
        assert_eq!(
            compare(
                &after,
                &before,
                &data::work_package_id(0),
                &format!("{name}/reverse"),
            )
            .unwrap()["status"],
            expected,
            "reverse: {name}"
        );
        assert_eq!(
            result["before"]["work_package"] == result["after"]["work_package"],
            own_sources_equal,
            "local: {name}"
        );
        assert_eq!(
            result["before"] == result["after"],
            expected == "unchanged",
            "complete: {name}"
        );
        // T0005 shares membership, but neither owns nor requires these sources.
        assert_eq!(
            compare(
                &before,
                &after,
                &data::work_package_id(5),
                &format!("{name}/unrelated"),
            )
            .unwrap()["status"],
            "unchanged",
            "unrelated control: {name}"
        );
    }
    // Legal optional transitions and original-order changes are semantic
    // cases, not malformed digest or sorted-table rejection witnesses.
    let observed = json!({"kind":"other","locator":"fixture://observed",
        "observed_digest":data::digest('8')});
    let mut unobserved = observed.clone();
    unobserved["observed_digest"] = Value::Null;
    let mut other = observed.clone();
    other["locator"] = json!("fixture://other");
    for (name, left, right, status, reason) in [
        (
            "unobserved",
            json!([unobserved.clone()]),
            json!([unobserved.clone()]),
            "unknown",
            "source_document_content_not_observed",
        ),
        (
            "none_to_some",
            json!([unobserved]),
            json!([observed.clone()]),
            "unknown",
            "unscoped_source_document_change",
        ),
        (
            "observed_equal",
            json!([observed.clone()]),
            json!([observed.clone()]),
            "unchanged",
            "complete_relevant_responsibilities_equal",
        ),
        (
            "ordered_originals",
            json!([observed.clone(), other.clone()]),
            json!([other, observed]),
            "unknown",
            "unscoped_source_document_change",
        ),
    ] {
        let mut a = base.clone();
        let mut b = base.clone();
        a["sources"] = left;
        b["sources"] = right;
        let a = context(&a);
        let b = context(&b);
        for (direction, a, b) in [("forward", &a, &b), ("reverse", &b, &a)] {
            let actual = compare(
                a,
                b,
                &data::work_package_id(0),
                &format!("{name}/{direction}"),
            )
            .unwrap();
            assert_eq!(actual["status"], status, "{name}");
            assert_eq!(actual["reason"], reason, "{name}");
        }
    }
    let absent = keelume_model::WorkPackageId::new("ABSENT").unwrap();
    let missing = compare(&before, &before, &absent, "absent").unwrap();
    assert_eq!(missing["status"], "changed");
    assert_eq!(missing["reason"], "work_package_membership_changed");
    assert!(missing["before"].is_null() && missing["after"].is_null());
    let mut unclassified = base.clone();
    unclassified
        .as_object_mut()
        .unwrap()
        .remove("responsibility_contract");
    let unclassified = context(&unclassified);
    for (name, a, b) in [
        ("unclassified_right", &before, &unclassified),
        ("unclassified_left", &unclassified, &before),
    ] {
        let unknown = compare(a, b, &data::work_package_id(0), name).unwrap();
        assert_eq!(unknown["reason"], "unclassified_responsibility_basis");
        assert!(unknown["before"].is_null() && unknown["after"].is_null());
    }
    assert_eq!(context_value(&before), original);
}

#[test]
fn finite_guarantee_qualification_keeps_exact_subsets_and_original_purposes() {
    use crate::review::pure_test_support as data;
    use crate::work_package_spec::live_applicability::{
        WorkPackagePlanBasisV2, WorkPackageResponsibilityWorkV2,
    };
    use crate::work_package_spec::live_plan_facts::{
        WorkPackagePlanFactsV2, WorkPackagePlanSourcesV4,
    };
    use crate::work_package_spec::{ApprovedPlanProvenanceV1, WorkPackageSpecPlanContextV1};
    use serde_json::{Value, json};
    use std::sync::Arc;
    fn hash(value: &Value) -> keelume_model::Sha256Digest {
        crate::compile::sha256(&keelume_model::canonicalize_json_value_v1(value).unwrap())
    }
    fn context(value: &Value) -> WorkPackageSpecPlanContextV1 {
        let plan = keelume_model::PlanRevision::from_json_v1(
            &keelume_model::canonicalize_json_value_v1(value).unwrap(),
        )
        .unwrap();
        let project = data::project();
        let coverage = crate::CoverageCompiler::compile(crate::CoverageInputV1 {
            project: project.clone(),
            candidate: plan.clone(),
        })
        .unwrap();
        let plan_ref = PlanRef {
            plan_id: plan.id.clone(),
            revision: plan.revision,
        };
        let artifact_ref = keelume_model::artifact::ArtifactRef {
            protocol: keelume_model::NG_PROTOCOL.into(),
            generation_id: keelume_model::GenerationId::new(data::digest('7').as_str()).unwrap(),
            path: format!(
                ".keelume/plans/{}/revisions/{}.md",
                plan.id,
                plan.revision.get()
            ),
            raw_digest: hash(value),
            content_digest: hash(value),
            semantic_digest: coverage.plan_semantic_digest.clone(),
        };
        // Pure original identity only; this does not manufacture Approved membership.
        let provenance = ApprovedPlanProvenanceV1 {
            root: roots::plan_provenance_root(
                &plan_ref,
                &artifact_ref,
                &coverage.plan_semantic_digest,
            )
            .unwrap(),
            plan_ref,
            artifact_ref,
            plan_semantic_digest: coverage.plan_semantic_digest.clone(),
        };
        WorkPackageSpecPlanContextV1 {
            project,
            plan,
            provenance,
            coverage: std::sync::Arc::new(coverage),
            computation: None,
            facts: std::sync::OnceLock::new(),
        }
    }
    let mut plan = json!(data::plan_with_work_packages(4, None, Vec::new()));
    plan["execution_dependencies"] = json!([]);
    let source = |i| json!({"kind":"requirement","requirement_id":data::requirement_id(i)});
    let mut common = vec![
        json!({"kind":"goal"}),
        json!({"kind":"milestone_outcome","milestone_id":"M1"}),
    ];
    for section in [
        "observable_success",
        "non_goals",
        "constraints",
        "assumptions",
        "unacceptable_failures",
    ] {
        for original in plan[section].as_array().unwrap() {
            common.push(json!({"kind":"text","section":section,"text_digest":hash(original)}));
        }
    }
    for original in plan["milestones"][0]["exit_conditions"].as_array().unwrap() {
        common.push(
            json!({"kind":"milestone_exit","milestone_id":"M1","text_digest":hash(original)}),
        );
    }
    let background = json!({"kind":"other","locator":"fixture://background","observed_digest":data::digest('8')});
    let normative =
        json!({"kind":"other","locator":"fixture://normative","observed_digest":data::digest('9')});
    plan["sources"] = json!([background, normative]);
    plan["responsibility_contract"] = json!({"version":2,"definitions":[
        {"id":"common","source_refs":common,"owner_work_package_id":data::work_package_id(2),"required_support":{"kind":"work_packages","work_package_ids":[]}},
        {"id":"consumer-0","source_refs":[source(0)],"owner_work_package_id":data::work_package_id(0),"required_support":{"kind":"work_packages","work_package_ids":[]}},
        {"id":"consumer-3","source_refs":[source(3)],"owner_work_package_id":data::work_package_id(3),"required_support":{"kind":"work_packages","work_package_ids":[]}},
        {"id":"provider","source_refs":[source(1),source(2)],"owner_work_package_id":data::work_package_id(1),"required_support":{"kind":"work_packages","work_package_ids":[data::work_package_id(2)]}}
    ],"guarantee_uses":[
        {"consumer_work_package_id":data::work_package_id(0),"consumer_definition":"consumer-0","provider_work_package_id":data::work_package_id(1),"provider_definition":"provider","source_refs":[source(1)]},
        {"consumer_work_package_id":data::work_package_id(3),"consumer_definition":"consumer-3","provider_work_package_id":data::work_package_id(1),"provider_definition":"provider","source_refs":[source(2)]}
    ],"source_document_roles":[
        {"source":background,"purpose":"background","source_refs":[]},
        {"source":normative,"purpose":"normative","source_refs":[source(1)]}
    ]});
    // Declaration collections retain canonical source-key order, without hiding malformed inputs.
    plan["responsibility_contract"]["guarantee_uses"]
        .as_array_mut()
        .unwrap()
        .sort_by_key(|row| keelume_model::canonicalize_json_value_v1(row).unwrap());
    plan["responsibility_contract"]["source_document_roles"]
        .as_array_mut()
        .unwrap()
        .sort_by_key(|row| keelume_model::canonicalize_json_value_v1(&row["source"]).unwrap());
    let before = context(&plan);
    let a = WorkPackagePlanFactsV2::from_context(&before).unwrap();
    {
        use crate::work_package_spec::live_plan_facts::WorkPackagePlanFactsTableV4;
        use crate::work_package_spec::live_policy::{
            WorkPackageRootWorkKind, WorkPackageRootWorkProbe,
        };
        let decoded =
            WorkPackagePlanFactsV2::from_value(&a.entry_value(), &a.project_id, &a.generation_id)
                .unwrap();
        let mut table = WorkPackagePlanFactsTableV4::default();
        table.intern(Arc::clone(&decoded)).unwrap();
        let cold_context = context(&plan);
        let work = WorkPackageRootWorkProbe::start();
        let reused = table.from_context(&cold_context).unwrap();
        assert!(Arc::ptr_eq(&decoded, &reused));
        let consumed = table
            .share(WorkPackagePlanFactsV2::from_context(&cold_context).unwrap())
            .unwrap();
        assert!(Arc::ptr_eq(&reused, &consumed));
        assert!(
            !work
                .snapshot()
                .contains_key(&WorkPackageRootWorkKind::PlanFacts),
            "cold known facts are checked before any replacement facts seal"
        );
        drop(work);
        let mut wrong = a.entry_value();
        wrong["facts"]["context_root"] = json!(data::digest('e'));
        wrong["facts_root"] = json!(hash(&wrong["facts"]));
        let wrong =
            WorkPackagePlanFactsV2::from_value(&wrong, &a.project_id, &a.generation_id).unwrap();
        let mut wrong_table = WorkPackagePlanFactsTableV4::default();
        wrong_table.intern(wrong).unwrap();
        let rejected_context = context(&plan);
        let rejected = wrong_table.from_context(&rejected_context);
        let expected_error = rejected.as_ref().unwrap_err().clone();
        assert!(rejected_context.facts.set(rejected).is_ok());
        let work = WorkPackageRootWorkProbe::start();
        assert_eq!(
            WorkPackagePlanFactsV2::from_context(&rejected_context).unwrap_err(),
            expected_error,
            "deferring facts consumption preserves the exact original mismatch error"
        );
        assert!(
            !work
                .snapshot()
                .contains_key(&WorkPackageRootWorkKind::PlanFacts),
            "a rejected retained original cannot be replaced by newly sealed facts"
        );
    }
    let mut work = WorkPackageResponsibilityWorkV2::default();
    let compare = |work: &mut WorkPackageResponsibilityWorkV2,
                   b: &Arc<WorkPackagePlanFactsV2>,
                   work_package| {
        let left = WorkPackagePlanBasisV2::from_facts(
            Arc::clone(&a),
            &data::work_package_id(work_package),
        );
        let right =
            WorkPackagePlanBasisV2::from_facts(Arc::clone(b), &data::work_package_id(work_package));
        let result = work
            .compare(&left, &right, &data::work_package_id(work_package))
            .unwrap();
        let mut preimage = result.clone();
        preimage.as_object_mut().unwrap().remove("root");
        assert_eq!(
            preimage["algorithm"],
            "keelume.work_package.responsibility-comparison.v3"
        );
        assert_eq!(result["root"], json!(hash(&preimage)));
        result
    };
    let unchanged = compare(&mut work, &a, 0);
    assert_eq!(unchanged["status"], "unchanged");
    assert_eq!(
        unchanged["before"]["consumed_guarantees"][0]["source_refs"],
        json!([source(1)])
    );
    assert_eq!(unchanged["before"]["execution_dependencies"], json!([]));
    assert!(unchanged["before"].get("required_providers").is_none());
    let required =
        WorkPackagePlanSourcesV4::new(Arc::clone(&a), &data::work_package_id(0)).unwrap();
    let kinds = required
        .iter()
        .map(|row| row.key["kind"].as_str().unwrap())
        .collect::<std::collections::BTreeSet<_>>();
    assert!(kinds.contains("guarantee_use") && kinds.contains("source_purpose"));
    assert!(
        !required
            .iter()
            .any(|row| row.key["source_ref"] == source(2))
    );
    let roles = plan["responsibility_contract"]["source_document_roles"]
        .as_array()
        .unwrap();
    let norm = roles
        .iter()
        .position(|row| row["purpose"] == "normative")
        .unwrap();
    let bg = roles
        .iter()
        .position(|row| row["purpose"] == "background")
        .unwrap();
    let mut variants: Vec<(&str, Value, &str, &str)> = Vec::new();
    let mut changed = plan.clone();
    changed["requirements"][2]["title"] = json!("Unused sibling changed");
    variants.push(("distinct subsets", changed, "unchanged", "changed"));
    let mut changed = plan.clone();
    changed["requirements"][1]["title"] = json!("Used guarantee G1");
    variants.push(("used original", changed, "changed", "unchanged"));
    let mut changed = plan.clone();
    changed["sources"][0]["observed_digest"] = json!(data::digest('a'));
    changed["responsibility_contract"]["source_document_roles"][bg]["source"] =
        changed["sources"][0].clone();
    changed["responsibility_contract"]["source_document_roles"]
        .as_array_mut()
        .unwrap()
        .sort_by_key(|row| keelume_model::canonicalize_json_value_v1(&row["source"]).unwrap());
    variants.push(("background original", changed, "unchanged", "unchanged"));
    let mut changed = plan.clone();
    changed["responsibility_contract"]["source_document_roles"][norm]["purpose"] =
        json!("background");
    changed["responsibility_contract"]["source_document_roles"][norm]["source_refs"] = json!([]);
    variants.push((
        "normative cannot be washed away",
        changed,
        "changed",
        "unchanged",
    ));
    let mut changed = plan.clone();
    changed["responsibility_contract"]["definitions"][3]["owner_work_package_id"] =
        json!(data::work_package_id(2));
    changed["responsibility_contract"]["definitions"][3]["required_support"]["work_package_ids"] =
        json!([data::work_package_id(1)]);
    for row in changed["responsibility_contract"]["guarantee_uses"]
        .as_array_mut()
        .unwrap()
    {
        row["provider_work_package_id"] = json!(data::work_package_id(2));
    }
    variants.push(("provider binding", changed, "changed", "changed"));
    let mut changed = plan.clone();
    changed["responsibility_contract"]["definitions"][0]["required_support"]["work_package_ids"] =
        json!([data::work_package_id(0)]);
    variants.push(("actual support obligation", changed, "changed", "unchanged"));
    let mut changed = plan.clone();
    changed["execution_dependencies"] = json!([{"upstream_work_package_id":data::work_package_id(1),"downstream_work_package_id":data::work_package_id(0),"intent":"Required execution"}]);
    changed["responsibility_contract"]["definitions"][1]["source_refs"].as_array_mut().unwrap().push(json!({"kind":"dependency","upstream_work_package_id":data::work_package_id(1),"downstream_work_package_id":data::work_package_id(0)}));
    variants.push(("execution dependency", changed, "changed", "unchanged"));
    for (name, changed, expected0, expected3) in variants {
        let after = context(&changed);
        let b = WorkPackagePlanFactsV2::from_context(&after).unwrap();
        // One work object shares a provider pair while keeping both consumers' actual subsets separate.
        for (work_package, expected) in [(0, expected0), (3, expected3)] {
            assert_eq!(
                compare(&mut work, &b, work_package)["status"],
                expected,
                "{name}: WorkPackage {work_package}"
            );
        }
        let cold =
            WorkPackagePlanFactsV2::from_value(&b.entry_value(), &b.project_id, &b.generation_id)
                .unwrap();
        assert_eq!(
            compare(&mut WorkPackageResponsibilityWorkV2::default(), &cold, 0),
            compare(&mut work, &b, 0),
            "cold originals: {name}"
        );
    }
    for (name, mut unknown, expected_reason) in [
        (
            "missing purpose",
            plan.clone(),
            "unclassified_source_purpose:fixture://background",
        ),
        (
            "unobserved normative",
            plan.clone(),
            "normative_source_content_not_observed:fixture://normative",
        ),
        (
            "legacy classification",
            plan.clone(),
            "unclassified_responsibility_basis",
        ),
    ] {
        match name {
            "missing purpose" => {
                unknown["responsibility_contract"]["source_document_roles"]
                    .as_array_mut()
                    .unwrap()
                    .remove(bg);
            }
            "unobserved normative" => {
                unknown["sources"][1]["observed_digest"] = Value::Null;
                unknown["responsibility_contract"]["source_document_roles"][norm]["source"] =
                    unknown["sources"][1].clone();
                unknown["responsibility_contract"]["source_document_roles"]
                    .as_array_mut()
                    .unwrap()
                    .sort_by_key(|row| {
                        keelume_model::canonicalize_json_value_v1(&row["source"]).unwrap()
                    });
            }
            _ => {
                let contract = unknown["responsibility_contract"].as_object_mut().unwrap();
                contract.insert("version".into(), json!(1));
                contract.remove("guarantee_uses");
                contract.remove("source_document_roles");
            }
        }
        let unknown = WorkPackagePlanFactsV2::from_context(&context(&unknown)).unwrap();
        let left =
            WorkPackagePlanBasisV2::from_facts(Arc::clone(&unknown), &data::work_package_id(0));
        let result = WorkPackageResponsibilityWorkV2::default()
            .compare(&left, &left, &data::work_package_id(0))
            .unwrap();
        assert_eq!(result["status"], "unknown", "{name}");
        assert_eq!(result["reason"], expected_reason, "{name}");
        for side in ["before", "after"] {
            assert_eq!(
                result[side].is_null(),
                name == "legacy classification",
                "{name}/{side}"
            );
        }
    }
    let mut corrupt = a.entry_value();
    corrupt["facts"]["responsibility_contract"]["guarantee_uses"][0]["source_refs"] =
        json!([source(2)]);
    assert!(WorkPackagePlanFactsV2::from_value(&corrupt, &a.project_id, &a.generation_id).is_err());
}
