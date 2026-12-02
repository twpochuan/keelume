use keelume_model::{FindingId, PlanRef, Sha256Digest};

#[test]
fn ng006_public_finding_close_reopen_preserves_full_chain_and_exact_requests() {
    use crate::evidence::controlled_run_contract::{
        journey_app, journey_observe, journey_scenario,
    };
    use crate::finding::api::{FindingActionV1, FindingRequestV1};
    use crate::work_package_spec::live_candidate_contract::{Fixture, prepared_evidence_fixture};
    use keelume_engine::finding::live::{FindingChangeRequestV1, FindingCurrentV1};
    use serde_json::{Value, json};
    use std::fs;

    let fixture = prepared_evidence_fixture(&[], 1);
    journey_scenario(
        fixture.root.path(),
        "Finding-decisions",
        json!({"work_package_count":1,"declared_origins":2}),
    );
    let work_package_id = crate::test_support::review::work_package_id(0);
    let id = FindingId::new("F-OWNER-DECISIONS").unwrap();
    let blocker = FindingId::new("F-OWNER-BLOCKER").unwrap();
    let generation = fixture.cut().store.generation_id().clone();
    for (finding_id, category, acceptance) in [
        (&id, "optimization", json!([])),
        (&blocker, "current_ac_blocker", json!(["AC-1"])),
    ] {
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let qualified = owners
            .work_package
            .qualified_approval(&owners.planning, &work_package_id)
            .unwrap()
            .unwrap();
        let record = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "generation_id":generation,"project_id":"PROJECT","operation_id":fixture.operation(),
            "operation_epoch":owners.bootstrap.operation_epoch(),"actor_reference":"human-observer",
            "work_package_id":work_package_id,"finding_id":finding_id,"expected_planning_root":owners.planning.root(),
            "expected_work_package_root":owners.work_package.root(),"expected_attempt_root":owners.attempt.root(),
            "expected_finding_root":owners.finding.root(),"work_package_qualification_root":qualified.qualification_root(),
            "origin":null,"origin_role":"human","category":category,"acceptance_ids":acceptance,
            "source_reference":"fixture://true-record","source_excerpt":"The exact original concern.",
            "source_digest":null,"summary":"Preserve the original classification and decision history"});
        drop(cut);
        crate::finding::api::record_current_json(fixture.roots(), &Fixture::bytes(&record))
            .unwrap();
    }
    let request = |finding_id: &FindingId, kind: &str, route: &str| {
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let version = owners.finding.version_root(finding_id).unwrap();
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "generation_id":generation,"project_id":"PROJECT","operation_id":fixture.operation(),
            "operation_epoch":owners.bootstrap.operation_epoch(),"actor_reference":"human-courier",
            "work_package_id":work_package_id,"finding_id":finding_id,"expected_planning_root":owners.planning.root(),
            "expected_work_package_root":owners.work_package.root(),"expected_attempt_root":owners.attempt.root(),
            "expected_finding_root":owners.finding.root(),"expected_record_root":version,"work_package_qualification_root":null,
            "action":{"kind":kind},"note":format!("Reason for {kind}"),
            "confirmation":{"project_id":"PROJECT","generation_id":generation,"finding_id":finding_id,
                "human_reference":"human-owner","finding_record_root":version,"action":route,"target_plan_ref":null,
                "statement":format!("Authorize exact {kind}"),"source_reference":format!("fixture://decision/{kind}"),
                "original_text":format!("Human original for {kind} on this exact Finding version.")}})
    };
    // Public actions consume the same owner transition used by the hot/cold
    // and tail witnesses below; no second App decision policy is involved.
    let public_change = |wire: &Value| {
        let action = match wire["action"]["kind"].as_str().unwrap() {
            "close_by_human" => FindingActionV1::CloseByHuman,
            "reopen_by_human" => FindingActionV1::ReopenByHuman,
            "invalidate" => FindingActionV1::Disposition,
            _ => unreachable!("fixture action"),
        };
        journey_app(fixture.root.path(), "finding.change", Some(wire), |bytes| {
            let typed = FindingRequestV1::from_json_v1(action, bytes)?;
            crate::finding::api::execute(fixture.roots(), typed)
        })
        .map(|output| output.as_json().clone())
    };
    let query_operation = |wire: &Value| {
        journey_app(
            fixture.root.path(),
            "operation.query.finding",
            Some(wire),
            |bytes| crate::planning::api::query_operation_json(fixture.roots(), bytes),
        )
        .map(|output| output.as_json().clone())
    };
    let blocked = request(&blocker, "close_by_human", "finding_close_by_human");
    let unchanged = fixture.cut().view.source.cut().clone();
    assert!(
        public_change(&blocked).is_err(),
        "nonblocking decisions cannot close a blocking obligation"
    );
    assert_eq!(fixture.cut().view.source.cut(), &unchanged);
    let query = |input: &Value| {
        journey_app(fixture.root.path(), "finding.fresh", Some(input), |bytes| {
            crate::finding::api::query_current_json(fixture.roots(), bytes)
        })
        .map(|output| output.as_json().clone())
    };
    let list_request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "kind":"finding_read","generation_id":generation,"project_id":"PROJECT",
        "selection":{"mode":"list","limit":1,"continuation":null}});

    // Ordinary entry points discover the inventory without a remembered ID.
    let status = crate::project::status(fixture.roots()).unwrap();
    assert_eq!(
        status.as_json()["finding_summary"]["complete_project_index"],
        false
    );
    assert_eq!(
        status.as_json()["finding_summary"]["proof_status"]["status"],
        "not_evaluated"
    );
    assert_eq!(
        status.as_json()["finding_summary"]["records"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        status.as_json()["finding_summary"]["read_prefix"],
        status.as_json()["read_prefix"]
    );
    let navigation = status.as_json()["finding_read_request"].clone();
    let discovered = query(&navigation).unwrap();
    assert_eq!(discovered["records"].as_array().unwrap().len(), 2);
    let active = crate::query::QuerySessionV1::open_active(fixture.roots())
        .unwrap()
        .execute(crate::query::QueryRequestV1::read(
            crate::query::ReadQueryV1::Active,
        ))
        .unwrap();
    assert_eq!(active.as_json()["attempts"], json!([]));
    assert_eq!(active.as_json()["finding_read_request"], navigation);

    let first_page = query(&list_request).unwrap();
    assert_eq!(first_page["records"][0]["finding_id"], json!(blocker));
    assert_eq!(first_page["has_more"], true);
    let mut next_page = list_request.clone();
    next_page["selection"]["continuation"] = first_page["next_cursor"].clone();
    let next_page = query(&next_page).unwrap();
    assert_eq!(next_page["records"][0]["finding_id"], json!(id));
    assert_eq!(next_page["has_more"], false);
    let bound_current = next_page["records"][0]["current_request"].clone();
    let mut held = journey_observe(
        fixture.root.path(),
        "finding.initial-acquisition",
        Some(&bound_current),
        |bytes| crate::finding::api::read_current_json(fixture.roots(), bytes),
        |_| None,
    )
    .unwrap();
    let held_output = journey_app(
        fixture.root.path(),
        "finding.held.output.initial",
        None,
        |_| held.output(),
    )
    .unwrap()
    .as_json()
    .clone();
    assert_eq!(held_output["proof_status"]["status"], "not_evaluated");
    assert!(held_output["change_index"].as_array().unwrap().is_empty());
    for bad in [
        json!({"mode":"current","finding_id":id,"expected_reading":null}),
        json!({"mode":"list","limit":0,"continuation":null}),
        json!({"mode":"change","finding_id":id,"change_record_root":held_output["current_original"]["record_root"],
            "expected_reading":null}),
    ] {
        let mut input = list_request.clone();
        input["selection"] = bad;
        assert!(query(&input).is_err());
    }
    let pointer = fixture.root.path().join(".keelume/current-v3/pointer.json");
    let original = fixture
        .cut()
        .view
        .initialized()
        .unwrap()
        .finding
        .record(&id)
        .unwrap()
        .as_json();
    let mut decisions: Vec<(Value, Value, Value, &str)> = Vec::new();
    for (kind, route, state) in [
        (
            "close_by_human",
            "finding_close_by_human",
            "decision_closed",
        ),
        ("reopen_by_human", "finding_reopen_by_human", "open"),
    ] {
        let mut wire = request(&id, kind, route);
        let action = if kind == "close_by_human" {
            FindingActionV1::CloseByHuman
        } else {
            FindingActionV1::ReopenByHuman
        };
        let mut agent_note = wire.clone();
        agent_note["confirmation"] = Value::Null;
        assert!(FindingRequestV1::from_json_v1(action, &Fixture::bytes(&agent_note)).is_err());
        let other_action = if kind == "close_by_human" {
            FindingActionV1::ReopenByHuman
        } else {
            FindingActionV1::CloseByHuman
        };
        assert!(FindingRequestV1::from_json_v1(other_action, &Fixture::bytes(&wire)).is_err());
        assert_eq!(query_operation(&wire).unwrap()["outcome"], "missing");
        if let Some((_, prior, _, _)) = decisions.last() {
            let mut stale_confirmation = wire.clone();
            stale_confirmation["confirmation"] = prior["confirmation"].clone();
            assert!(
                FindingChangeRequestV1::from_value(stale_confirmation).is_err(),
                "the earlier close confirmation cannot authorize reopen"
            );
        }
        for field in ["source_reference", "original_text"] {
            let mut incomplete = wire.clone();
            incomplete["confirmation"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(FindingChangeRequestV1::from_value(incomplete).is_err());
        }
        assert!(
            FindingRequestV1::from_json_v1(FindingActionV1::Disposition, &Fixture::bytes(&wire))
                .is_err()
        );
        let unsupported = crate::planning::api::query_operation_json(
            fixture.roots(),
            &Fixture::bytes(&json!({"route":route})),
        )
        .unwrap_err();
        assert_eq!(unsupported.code(), "not_yet_migrated");
        let mut intent_read = list_request.clone();
        intent_read["selection"] = json!({"mode":"current","finding_id":id,
            "expected_reading":null,"change_intent":{
                "operation_id":wire["operation_id"],"actor_reference":wire["actor_reference"],
                "action":wire["action"],"note":wire["note"],"confirmation":null}});
        let need_human = query(&intent_read).unwrap();
        assert_eq!(
            need_human["proposal_status"]["status"],
            "human_confirmation_required"
        );
        assert!(need_human["change_proposal"].is_null());
        assert_eq!(
            need_human["human_subject"]["finding_record_root"],
            wire["expected_record_root"]
        );
        assert_eq!(need_human["human_subject"]["action"], route);
        if decisions.is_empty() {
            // A real independent owner update removes the origin WorkPackage from the
            // selected Plan. The human subject did not change and needs no new
            // decision; only a fresh, not-yet-submitted proposal is prepared.
            let mut plan =
                crate::test_support::review::plan_with_work_packages(1, None, Vec::new());
            let replacement = crate::test_support::review::work_package_id(1);
            plan.requirements[0].owner_work_package_id = replacement.clone();
            plan.milestones[0].work_package_ids = vec![replacement.clone()];
            plan.selected_frontier = vec![replacement];
            plan = crate::test_support::planning::with_responsibilities(plan);
            plan.id = keelume_model::PlanId::new("PLAN-FINDING-READ").unwrap();
            fixture.publish_distinct_plan(&plan);
            fixture.decide_named_plan("PLAN-FINDING-READ", 3, true);
            let fresh_subject = query(&intent_read).unwrap();
            assert_eq!(fresh_subject["human_subject"], need_human["human_subject"]);
            assert_eq!(fresh_subject["proof_status"]["status"], "not_evaluated");
            assert_eq!(
                query(&bound_current).unwrap_err().code(),
                "read_source_changed"
            );
            assert!(
                held.refresh(fixture.roots(), &Fixture::bytes(&bound_current))
                    .is_err()
            );
            assert_eq!(held.output().unwrap().as_json(), &held_output);
        }
        intent_read["selection"]["change_intent"]["confirmation"] = wire["confirmation"].clone();
        let proposal = query(&intent_read).unwrap();
        assert_eq!(proposal["proposal_status"]["status"], "prepared");
        let prepared_wire = proposal["change_proposal"].clone();
        assert_eq!(prepared_wire["confirmation"], wire["confirmation"]);
        wire = prepared_wire;
        assert!(wire["work_package_qualification_root"].is_null());
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        assert_eq!(
            json!(owners.planning.selection().unwrap().selected_plan()),
            json!({"plan_id":"PLAN-FINDING-READ","revision":3})
        );
        assert!(
            owners
                .work_package
                .qualified_approval(&owners.planning, &work_package_id)
                .unwrap()
                .is_none()
        );
        let typed = FindingChangeRequestV1::from_value(wire.clone()).unwrap();
        let prepared = owners
            .finding
            .prepare_change(
                cut.view.source.profile(),
                &owners.roots(),
                &typed,
                &owners.planning,
                &owners.work_package,
                None,
                None,
                &owners.attempt,
                cut.view.source.cut().last_sequence + 1,
            )
            .unwrap();
        let expected = prepared.next().owner_state().unwrap();
        let expected_change = serde_json::to_value(prepared.change()).unwrap();
        let before = fs::read(&pointer).unwrap();
        drop(cut);
        let completed = public_change(&wire).unwrap();
        assert_eq!(completed["receipt"]["route"], route);
        // A caller that did not receive the mutation response uses these exact
        // original bytes. Reading an outcome never starts another decision.
        let recovered = query_operation(&wire).unwrap();
        assert_eq!(recovered["outcome"], "exact");
        assert_eq!(recovered["receipt"], completed["receipt"]);
        let after = fs::read(&pointer).unwrap();
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        assert_eq!(
            owners.finding.owner_state().unwrap(),
            expected,
            "prepared and completed hot states differ"
        );
        assert_eq!(owners.finding.record(&id).unwrap().as_json(), original);
        assert_eq!(
            owners.finding.current_finding_json(&id).unwrap()["state"],
            state
        );
        let restored = FindingCurrentV1::from_owner_state(
            cut.view.source.profile(),
            owners.bootstrap.project(),
            cut.store.generation_id(),
            cut.view.source.cut().last_sequence,
            &expected,
        )
        .unwrap();
        assert_eq!(
            restored.owner_state().unwrap(),
            expected,
            "cold must preserve every original change"
        );
        let chain = expected.payload.as_value()["changes"].as_array().unwrap();
        assert_eq!(chain.len(), decisions.len() + 1);
        assert_eq!(chain.last().unwrap(), &expected_change);
        for (old, _, _, _) in &decisions {
            assert!(chain.iter().any(|row| row == old));
        }
        let stable_cut = cut.view.source.cut().clone();
        drop(cut);
        fs::write(&pointer, &before).unwrap();
        assert_eq!(
            fixture
                .cut()
                .view
                .initialized()
                .unwrap()
                .finding
                .owner_state()
                .unwrap(),
            expected,
            "the named App tail route must delegate the same complete owner transition"
        );
        fs::write(&pointer, &after).unwrap();
        assert_eq!(
            public_change(&wire).unwrap()["receipt"],
            completed["receipt"]
        );
        let mut conflict = wire.clone();
        conflict["note"] = json!("Different decision reason");
        assert_eq!(
            public_change(&conflict).unwrap_err().code(),
            "operation_conflict"
        );
        assert_eq!(fixture.cut().view.source.cut(), &stable_cut);
        let mut read = bound_current.clone();
        read["selection"]["expected_reading"] = Value::Null;
        let current_reading = query(&read).unwrap();
        assert_eq!(current_reading["current_original"]["state"], state);
        assert_ne!(current_reading["current_original"]["state"], "resolved");
        assert_eq!(
            current_reading["change_index"].as_array().unwrap().len(),
            decisions.len() + 1
        );
        for indexed in current_reading["change_index"].as_array().unwrap() {
            let change = query(&indexed["change_request"]).unwrap();
            assert_eq!(
                change["change"]["record_root"],
                indexed["change_record_root"]
            );
            assert!(!change["change"]["request"]["confirmation"]["original_text"].is_null());
        }
        assert_eq!(held.output().unwrap().as_json(), &held_output);
        decisions.push((expected_change, wire, completed["receipt"].clone(), route));
    }
    let before_reads = fixture.cut().view.source.cut().clone();
    let original_close = &decisions[0].1;
    assert_eq!(
        query_operation(original_close).unwrap()["receipt"],
        decisions[0].2
    );
    assert_eq!(
        public_change(original_close).unwrap()["receipt"],
        decisions[0].2
    );
    assert_eq!(
        fixture
            .cut()
            .view
            .initialized()
            .unwrap()
            .finding
            .current_finding_json(&id)
            .unwrap()["state"],
        "open",
        "Exact close must not replay its old effect after a same-ID reopen"
    );
    let mut stale_close = request(&id, "close_by_human", "finding_close_by_human");
    stale_close["confirmation"] = original_close["confirmation"].clone();
    assert!(
        public_change(&stale_close).is_err(),
        "same action still needs the current version"
    );
    assert_eq!(fixture.cut().view.source.cut(), &before_reads);
    let runtime_paths = crate::runtime::runtime_paths(fixture.root.path());
    let runtime = (
        fs::read(&runtime_paths.0).ok(),
        fs::read(&runtime_paths.1).ok(),
    );
    let history = crate::query::owner_history_json(
        fixture.roots(),
        "finding",
        &Fixture::bytes(&json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"generation_id":generation,
        "project_id":"PROJECT","kind":"finding","limit":100,"continuation":null})),
    )
    .unwrap();
    for (change, wire, receipt, route) in &decisions {
        let row = history.as_json()["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["conclusion"]["operation_id"] == wire["operation_id"])
            .unwrap();
        assert_eq!(row["route"], *route);
        assert_eq!(row["judgment"]["finding"], *change);
        assert_eq!(row["event"], receipt["event"]);
    }
    assert_eq!(fixture.cut().view.source.cut(), &before_reads);
    assert_eq!(
        (
            fs::read(&runtime_paths.0).ok(),
            fs::read(&runtime_paths.1).ok()
        ),
        runtime
    );

    // Same legal decision fixture, now with a successful explicit refresh and
    // held exact originals. The earlier unqualified/failed refresh assertions
    // above remain in place; no new provider or synthetic state is introduced.
    let mut fresh_current = bound_current.clone();
    fresh_current["selection"]["expected_reading"] = Value::Null;
    journey_observe(
        fixture.root.path(),
        "finding.refresh-acquisition",
        Some(&fresh_current),
        |bytes| held.refresh(fixture.roots(), bytes),
        |_| None,
    )
    .unwrap();
    let both = journey_app(
        fixture.root.path(),
        "finding.held.output.refreshed",
        None,
        |_| held.output(),
    )
    .unwrap()
    .as_json()
    .clone();
    assert_eq!(both["current_original"]["state"], "open");
    assert_eq!(both["change_index"].as_array().unwrap().len(), 2);
    let originals = both["change_index"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            let root = Sha256Digest::new(row["change_record_root"].as_str().unwrap()).unwrap();
            let held_change = journey_app(
                fixture.root.path(),
                &format!("finding.held.change.{}", root.as_str()),
                None,
                |_| held.change_output(&root),
            )
            .unwrap()
            .as_json()
            .clone();
            let fresh_change = query(&row["change_request"]).unwrap();
            assert_eq!(held_change, fresh_change);
            (root, held_change["change"].clone())
        })
        .collect::<Vec<_>>();
    assert!(held.change_output(&fixture.operation()).is_err());
    crate::work_package_spec::live_candidate_contract::retire_current_attempt_segment(
        fixture.roots(),
        fixture.operation(),
        None,
    );
    let clone =
        crate::evidence::controlled_run_contract::journey_clone_retired(fixture.root.path());
    let clone_roots = crate::OpenRequest {
        canonical_root: clone.path().to_owned(),
        implementation_root: clone.path().to_owned(),
    };
    let status = crate::project::status(clone_roots.clone()).unwrap();
    let list = crate::finding::api::query_current_json(
        clone_roots.clone(),
        &Fixture::bytes(&status.as_json()["finding_read_request"]),
    )
    .unwrap();
    let current_request = list.as_json()["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["finding_id"] == json!(id))
        .unwrap()["current_request"]
        .clone();
    let current = journey_observe(
        clone.path(),
        "finding.clone.initial-acquisition",
        Some(&current_request),
        |bytes| crate::finding::api::read_current_json(clone_roots.clone(), bytes),
        |_| None,
    )
    .unwrap();
    let cloned = journey_app(clone.path(), "finding.clone.held.output", None, |_| {
        current.output()
    })
    .unwrap()
    .as_json()
    .clone();
    assert_eq!(cloned["current_original"], both["current_original"]);
    assert_eq!(cloned["change_index"].as_array().unwrap().len(), 2);
    for (root, original) in &originals {
        assert_eq!(
            current.change_output(root).unwrap().as_json()["change"],
            *original
        );
        let request = &cloned["change_index"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["change_record_root"] == json!(root))
            .unwrap()["change_request"];
        let fresh = journey_app(
            clone.path(),
            "finding.clone.fresh.change",
            Some(request),
            |bytes| crate::finding::api::query_current_json(clone_roots.clone(), bytes),
        )
        .unwrap();
        assert_eq!(fresh.as_json()["change"], *original);
        assert_eq!(
            fresh.as_json()["change"]["request"]["confirmation"]["source_reference"],
            original["request"]["confirmation"]["source_reference"]
        );
    }
    let retired = journey_app(
        clone.path(),
        "operation.query.retired-close",
        Some(original_close),
        |bytes| crate::planning::api::query_operation_json(clone_roots.clone(), bytes),
    )
    .unwrap();
    assert_eq!(retired.as_json()["outcome"], "operation_retired");
    assert!(retired.as_json()["receipt"].is_null());
    assert!(
        crate::finding::api::execute(
            clone_roots.clone(),
            FindingRequestV1::from_json_v1(
                FindingActionV1::CloseByHuman,
                &Fixture::bytes(original_close)
            )
            .unwrap(),
        )
        .is_err(),
        "a retired close cannot replay against the reopened Finding"
    );

    // F4 keeps both original decisions in its required owner content. A
    // missing whole owner chunk is corruption, never an empty decision index.
    let (store, view) = crate::read_view::acquisition::open_current_source(clone.path()).unwrap();
    let owner = view
        .source
        .owner_states()
        .iter()
        .find(|owner| owner.owner == keelume_model::current::profile::CurrentOwner::Finding)
        .unwrap();
    let bytes =
        keelume_model::canonicalize_json_value_v1(&serde_json::to_value(owner).unwrap()).unwrap();
    use sha2::{Digest, Sha256};
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let chunk = clone
        .path()
        .join(".keelume/content-v1")
        .join(digest)
        .join("00000000000000000000.raw");
    let before_chunk = fs::read(&chunk).unwrap();
    assert_eq!(before_chunk, bytes);
    drop(view);
    drop(store);
    fs::remove_file(&chunk).unwrap();
    assert!(
        crate::finding::api::query_current_json(
            clone_roots.clone(),
            &Fixture::bytes(&current_request)
        )
        .is_err()
    );
    assert!(
        held.refresh(clone_roots.clone(), &Fixture::bytes(&current_request))
            .is_err()
    );
    assert_eq!(held.output().unwrap().as_json(), &both);
    for (root, original) in &originals {
        assert_eq!(
            held.change_output(root).unwrap().as_json()["change"],
            *original
        );
    }
    fs::write(&chunk, before_chunk).unwrap();
    held.refresh(clone_roots.clone(), &Fixture::bytes(&current_request))
        .unwrap();
    assert_eq!(held.output().unwrap().as_json(), &cloned);

    let invalidation = request(&id, "invalidate", "finding_invalidate");
    public_change(&invalidation).unwrap();
    let invalidated_cut = fixture.cut().view.source.cut().clone();
    assert!(public_change(&request(&id, "reopen_by_human", "finding_reopen_by_human")).is_err());
    assert_eq!(fixture.cut().view.source.cut(), &invalidated_cut);
}

#[test]
fn ng006_declared_finding_plan_proof_human_and_historical_exact_contract() {
    use crate::finding::api::{FindingActionV1, FindingRequestV1};
    use serde_json::{Value, json};

    // Reuse a public Approved WorkPackage fixture; this branch needs no native Evidence.
    let (fixture, _) =
        crate::work_package_spec::live_candidate_contract::submitted_evidence_fixture(&[]);
    let finding_id = FindingId::new("F-PLAN-EXACT").unwrap();
    let work_package_id = crate::test_support::review::work_package_id(0);
    let invoke = |action: FindingActionV1, request: &Value| {
        let request =
            FindingRequestV1::from_json_v1(action, &serde_json::to_vec(request).unwrap())?;
        crate::finding::api::execute(fixture.roots(), request)
            .map(|output| output.as_json().clone())
    };
    let initial = fixture.cut();
    let owners = initial.view.initialized().unwrap();
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, &work_package_id)
        .unwrap()
        .unwrap();
    let selected = owners.planning.selected_approved().unwrap();
    let origin_plan = selected.selection().selected_plan().clone();
    let mut correction = crate::test_support::review::plan_with_work_packages(1, None, Vec::new());
    let replacement_work_package = crate::test_support::review::work_package_id(1);
    correction.requirements[0].owner_work_package_id = replacement_work_package.clone();
    correction.milestones[0].work_package_ids = vec![replacement_work_package.clone()];
    correction.selected_frontier = vec![replacement_work_package];
    correction = crate::test_support::planning::with_responsibilities(correction);
    correction.id = keelume_model::PlanId::new("PLAN-CORRECTION").unwrap();
    let record = json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "generation_id":initial.store.generation_id(),"project_id":"PROJECT",
        "operation_id":fixture.operation(),"operation_epoch":owners.bootstrap.operation_epoch(),
        "actor_reference":"human-plan-observer","work_package_id":work_package_id,"finding_id":finding_id,
        "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
        "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
        "work_package_qualification_root":qualified.qualification_root(),"origin":null,
        "origin_role":"human","category":"plan_error","acceptance_ids":[],
        "source_reference":"fixture://plan-error-original",
        "source_excerpt":"The approved Plan needs an explicit corrective Plan decision.",
        "source_digest":null,"summary":"Require a genuine Approved Plan correction and exact human decision."
    });
    let recorded = invoke(FindingActionV1::Record, &record).unwrap();
    assert_eq!(recorded["receipt"]["route"], "finding_record");
    assert!(recorded["receipt"]["record_root"].is_string());
    drop(initial);
    // The same fixture also carries a separate unresolved WorkPackage obligation.
    // Switching to a different Plan must not silently erase its history.
    let work_package_finding_id = FindingId::new("F-TASK-MEMBERSHIP").unwrap();
    let mut work_package_record = record.clone();
    let current = fixture.cut();
    let owners = current.view.initialized().unwrap();
    work_package_record["operation_id"] = json!(fixture.operation());
    work_package_record["finding_id"] = json!(work_package_finding_id);
    work_package_record["category"] = json!("current_ac_blocker");
    work_package_record["acceptance_ids"] = json!(["AC-1"]);
    work_package_record["expected_planning_root"] = json!(owners.planning.root());
    work_package_record["expected_work_package_root"] = json!(owners.work_package.root());
    work_package_record["expected_attempt_root"] = json!(owners.attempt.root());
    work_package_record["expected_finding_root"] = json!(owners.finding.root());
    work_package_record["summary"] =
        json!("Retain this WorkPackage obligation through Plan selection.");
    drop(current);
    invoke(FindingActionV1::Record, &work_package_record).unwrap();
    let release_facts = || {
        let current = fixture.cut();
        let owners = current.view.initialized().unwrap();
        owners
            .finding
            .release_facts(
                current.view.source.profile(),
                &owners.planning,
                &owners.work_package,
                &[],
                &owners.attempt,
            )
            .unwrap()
    };
    let initial_facts = release_facts();
    assert!(!initial_facts.release_allowed());
    assert_eq!(initial_facts.findings().len(), 2);
    fixture.publish_distinct_plan(&correction);
    let target = PlanRef {
        plan_id: correction.id.clone(),
        revision: keelume_model::Revision::new(3).unwrap(),
    };
    let request = |kind: &str, target: &PlanRef| {
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let version = owners.finding.version_root(&finding_id).unwrap();
        let route = if kind == "link_plan" {
            "finding_link_corrective"
        } else {
            "finding_resolve"
        };
        json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "generation_id":cut.store.generation_id(),"project_id":"PROJECT",
            "operation_id":fixture.operation(),"operation_epoch":owners.bootstrap.operation_epoch(),
            "actor_reference":"human-plan-courier","work_package_id":work_package_id,"finding_id":finding_id,
            "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
            "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
            "expected_record_root":version,"work_package_qualification_root":null,
            "action":{"kind":kind,"plan_ref":target},"note":"Apply this exact corrective Plan decision.",
            "confirmation":{"project_id":"PROJECT","generation_id":cut.store.generation_id(),"finding_id":finding_id,"human_reference":"human-plan-owner","finding_record_root":version,
                "action":route,"target_plan_ref":target,"statement":"Authorize this exact Plan correction.",
                "source_reference":"fixture://human-plan-correction",
                "original_text":"I authorize this exact Finding version and corrective Plan for this stated action."}
        })
    };
    // Keep hand-built requests as independent expected values and negative inputs;
    // normal writes consume the public subject and prepared proposal.
    let prepare_change = |expected: &Value| {
        let before = fixture.cut().view.source.cut().clone();
        let mut intent_read = json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"finding_read",
            "generation_id":expected["generation_id"],"project_id":expected["project_id"],
            "selection":{"mode":"current","finding_id":expected["finding_id"],
                "expected_reading":null,"change_intent":{
                    "operation_id":expected["operation_id"],"actor_reference":expected["actor_reference"],
                    "action":expected["action"],"note":expected["note"],"confirmation":null}}
        });
        let need_human = crate::finding::api::query_current_json(
            fixture.roots(),
            &serde_json::to_vec(&intent_read).unwrap(),
        )
        .unwrap();
        let need_human = need_human.as_json();
        assert_eq!(need_human["write_authorized"], false);
        assert_eq!(
            need_human["proposal_status"]["status"],
            "human_confirmation_required"
        );
        assert!(need_human["change_proposal"].is_null());
        let mut confirmation = need_human["human_subject"].clone();
        for field in [
            "human_reference",
            "statement",
            "source_reference",
            "original_text",
        ] {
            confirmation[field] = expected["confirmation"][field].clone();
        }
        assert_eq!(confirmation, expected["confirmation"]);
        intent_read["selection"]["change_intent"]["confirmation"] = confirmation;
        let prepared = crate::finding::api::query_current_json(
            fixture.roots(),
            &serde_json::to_vec(&intent_read).unwrap(),
        )
        .unwrap();
        let prepared = prepared.as_json();
        assert_eq!(prepared["write_authorized"], false);
        assert_eq!(prepared["proposal_status"]["status"], "prepared");
        assert_eq!(prepared["change_proposal"], *expected);
        assert_eq!(fixture.cut().view.source.cut(), &before);
        prepared["change_proposal"].clone()
    };
    let before = fixture.cut().view.source.cut().clone();
    let merely_approved = request("link_plan", &target);
    assert!(invoke(FindingActionV1::LinkCorrective, &merely_approved).is_err());
    assert_eq!(fixture.cut().view.source.cut(), &before);
    fixture.decide_named_plan(target.plan_id.as_str(), target.revision.get(), true);
    use keelume_engine::finding::live::{FindingReleaseReasonV1, FindingReleaseStatusV1};
    let facts = release_facts();
    assert!(!facts.release_allowed());
    let work_package_row = facts
        .findings()
        .iter()
        .find(|row| row.finding_id() == &work_package_finding_id)
        .unwrap();
    assert_eq!(work_package_row.status(), FindingReleaseStatusV1::Unknown);
    assert_eq!(
        work_package_row.reason(),
        FindingReleaseReasonV1::HistoricalSelectedWorkPackageMembershipUnavailable
    );
    assert_eq!(
        work_package_row.record_root(),
        fixture
            .cut()
            .view
            .initialized()
            .unwrap()
            .finding
            .version_root(&work_package_finding_id)
            .unwrap()
    );
    assert_eq!(
        facts
            .findings()
            .iter()
            .find(|row| row.finding_id() == &finding_id)
            .unwrap()
            .status(),
        FindingReleaseStatusV1::Applicable
    );

    // Correct approval alone is insufficient: resolution needs the exact link.
    let before = fixture.cut().view.source.cut().clone();
    let unlinked_resolve = request("resolve_plan", &target);
    assert!(invoke(FindingActionV1::Resolve, &unlinked_resolve).is_err());
    assert_eq!(fixture.cut().view.source.cut(), &before);
    let mut wrong_human = request("link_plan", &target);
    wrong_human["confirmation"]["target_plan_ref"] = json!(origin_plan);
    assert!(invoke(FindingActionV1::LinkCorrective, &wrong_human).is_err());
    assert_eq!(fixture.cut().view.source.cut(), &before);
    let mut missing_human = request("link_plan", &target);
    missing_human["confirmation"] = Value::Null;
    assert!(invoke(FindingActionV1::LinkCorrective, &missing_human).is_err());
    assert_eq!(fixture.cut().view.source.cut(), &before);
    let link_expected = request("link_plan", &target);
    let link = prepare_change(&link_expected);
    let linked = invoke(FindingActionV1::LinkCorrective, &link).unwrap();
    assert_eq!(linked["receipt"]["state"], "open");
    let cut = fixture.cut();
    let current = cut
        .view
        .initialized()
        .unwrap()
        .finding
        .current_finding_json(&finding_id)
        .unwrap();
    assert_eq!(current["corrective_plan_ref"], json!(target));
    assert_eq!(current["state"], "open");
    drop(cut);
    let resolve_expected = request("resolve_plan", &target);
    let resolve = prepare_change(&resolve_expected);
    let resolved = invoke(FindingActionV1::Resolve, &resolve).unwrap();
    assert_eq!(resolved["receipt"]["state"], "resolved");
    assert!(
        resolved["receipt"]["event"]["sequence"].as_u64().unwrap()
            > linked["receipt"]["event"]["sequence"].as_u64().unwrap()
    );

    let facts = release_facts();
    assert!(
        !facts.release_allowed(),
        "Plan Resolve does not clear the separate unknown WorkPackage Finding"
    );
    assert_eq!(
        facts
            .findings()
            .iter()
            .find(|row| row.finding_id() == &finding_id)
            .unwrap()
            .status(),
        FindingReleaseStatusV1::FormallyResolved
    );
    assert_eq!(
        facts
            .findings()
            .iter()
            .find(|row| row.finding_id() == &work_package_finding_id)
            .unwrap()
            .status(),
        FindingReleaseStatusV1::Unknown
    );
    let current = fixture.cut();
    let owners = current.view.initialized().unwrap();
    let version = owners
        .finding
        .version_root(&work_package_finding_id)
        .unwrap();
    let invalidate_expected = json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "generation_id":current.store.generation_id(),"project_id":"PROJECT",
        "operation_id":fixture.operation(),"operation_epoch":owners.bootstrap.operation_epoch(),
        "actor_reference":"human-work_package-courier","work_package_id":work_package_id,"finding_id":work_package_finding_id,
        "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
        "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
        "expected_record_root":version,"work_package_qualification_root":null,
        "action":{"kind":"invalidate"},"note":"Explicit synthetic human disposition of the removed WorkPackage concern.",
        "confirmation":{"project_id":"PROJECT","generation_id":current.store.generation_id(),"finding_id":work_package_finding_id,"human_reference":"human-work_package-owner","finding_record_root":version,
            "action":"finding_invalidate","target_plan_ref":null,
            "statement":"Invalidate this exact removed WorkPackage Finding.",
            "source_reference":"fixture://removed-work_package-human-original",
            "original_text":"I invalidate this exact Finding after reviewing the removed WorkPackage concern; changing Plan alone did not close it."}
    });
    drop(current);
    let invalidate = prepare_change(&invalidate_expected);
    let invalidated = invoke(FindingActionV1::Disposition, &invalidate).unwrap();
    assert_eq!(invalidated["receipt"]["state"], "invalidated");
    let clear = release_facts();
    assert!(clear.release_allowed());
    assert_eq!(
        clear
            .findings()
            .iter()
            .find(|row| row.finding_id() == &work_package_finding_id)
            .unwrap()
            .status(),
        FindingReleaseStatusV1::FormallyInvalidated
    );

    // Historical restoration and Exact preserve the old decision even when
    // today's selected Plan differs. Neither re-admits against current policy.
    fixture.decide_named_plan(
        origin_plan.plan_id.as_str(),
        origin_plan.revision.get(),
        true,
    );
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    assert_eq!(
        owners
            .planning
            .selected_approved()
            .unwrap()
            .selection()
            .selected_plan(),
        &origin_plan
    );
    let current = owners.finding.current_finding_json(&finding_id).unwrap();
    assert_eq!(current["state"], "resolved");
    let owner_state = owners.finding.owner_state().unwrap();
    let restored = keelume_engine::finding::live::FindingCurrentV1::from_owner_state(
        cut.view.source.profile(),
        owners.bootstrap.project(),
        cut.store.generation_id(),
        cut.view.source.cut().last_sequence,
        &owner_state,
    )
    .unwrap();
    assert_eq!(restored.owner_state().unwrap(), owner_state);
    assert_eq!(restored.current_finding_json(&finding_id).unwrap(), current);
    let generation = cut.store.generation_id().clone();
    let before = cut.view.source.cut().clone();
    drop(cut);
    let exact = invoke(FindingActionV1::Resolve, &resolve).unwrap();
    assert_eq!(exact["receipt"], resolved["receipt"]);
    assert_eq!(fixture.cut().view.source.cut(), &before);
    let history = crate::query::owner_history_json(
        fixture.roots(),
        "finding",
        &serde_json::to_vec(&json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"generation_id":generation,
            "project_id":"PROJECT","kind":"finding","limit":100,"continuation":null
        }))
        .unwrap(),
    )
    .unwrap();
    let row = history.as_json()["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["conclusion"]["operation_id"] == resolve["operation_id"])
        .unwrap();
    assert_eq!(row["route"], "finding_resolve");
    assert_eq!(row["conclusion"]["state"], "resolved");
    assert_eq!(
        row["conclusion"]["record_root"],
        resolved["receipt"]["record_root"]
    );
    assert_eq!(row["event"], resolved["receipt"]["event"]);
    assert_eq!(fixture.cut().view.source.cut(), &before);
    assert!(release_facts().release_allowed());
}

#[test]
fn ng006_public_human_decisions_preserve_only_the_actual_valid_unrelated_lease() {
    use crate::evidence::controlled_run_contract::{
        journey_app, journey_human_change, journey_scenario,
    };
    use crate::work_package_spec::live_candidate_contract::{Fixture, prepared_evidence_fixture};
    use keelume_engine::attempt::live::AttemptCurrentCutV1;
    use serde_json::json;
    use std::fs;
    let fixture = prepared_evidence_fixture(&[], 2);
    journey_scenario(
        fixture.root.path(),
        "Finding-unrelated-lease-publication",
        json!({"work_package_count":2}),
    );
    let work_package_a = crate::test_support::review::work_package_id(0);
    let work_package_b = crate::test_support::review::work_package_id(1);
    let id = "F-UNRELATED-DECISION";
    let generation = fixture.cut().store.generation_id().clone();
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, &work_package_a)
        .unwrap()
        .unwrap();
    let record = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "generation_id":generation,"project_id":"PROJECT","operation_id":fixture.operation(),
        "operation_epoch":owners.bootstrap.operation_epoch(),"actor_reference":"human-observer",
        "work_package_id":work_package_a,"finding_id":id,"expected_planning_root":owners.planning.root(),
        "expected_work_package_root":owners.work_package.root(),"expected_attempt_root":owners.attempt.root(),
        "expected_finding_root":owners.finding.root(),"work_package_qualification_root":qualified.qualification_root(),
        "origin":null,"origin_role":"human","category":"optimization","acceptance_ids":[],
        "source_reference":"fixture://independent-work_package-decision","source_excerpt":"A nonblocking concern on the other WorkPackage.",
        "source_digest":null,"summary":"A human decision on A must not issue or widen B's writing rights"});
    drop(cut);
    crate::finding::api::record_current_json(fixture.roots(), &Fixture::bytes(&record)).unwrap();
    for action in ["close_by_human", "reopen_by_human"] {
        journey_human_change(&fixture, id, action);
        assert!(
            crate::runtime::acquire_snapshot(&fixture.roots())
                .unwrap()
                .lease
                .is_none()
        );
    }
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, &work_package_b)
        .unwrap()
        .unwrap();
    let start = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"action":"start",
        "project_id":"PROJECT","generation_id":generation,"operation_epoch":owners.bootstrap.operation_epoch(),
        "operation_id":fixture.operation(),"attempt_id":"LEASE-B","actor_reference":"worker-b","implementer_reference":"worker-b",
        "work_package_spec_ref":qualified.approved_ref(),"expected":AttemptCurrentCutV1::from_roots(
            cut.view.source.profile(),cut.view.source.cut().last_sequence,
            cut.view.source.cut().last_digest.clone().unwrap(),&owners.roots()).unwrap(),
        "workspace_binding":cut.authority.binding(),"expected_delivery_base":cut.authority.binding().base_commit,
        "continue_from":null,"implementation_successor_from":null,"statement":"Execute the actual independent WorkPackage B"});
    drop(cut);
    crate::attempt::mutation::execute_current_json(
        fixture.roots(),
        "start",
        &Fixture::bytes(&start),
    )
    .unwrap();
    let original = crate::runtime::acquire_snapshot(&fixture.roots())
        .unwrap()
        .lease
        .unwrap();
    assert_eq!(original.actor().as_str(), "worker-b");
    assert_eq!(original.attempt_id().as_str(), "LEASE-B");
    for action in ["close_by_human", "reopen_by_human"] {
        journey_human_change(&fixture, id, action);
        let lease = crate::runtime::acquire_snapshot(&fixture.roots())
            .unwrap()
            .lease
            .unwrap();
        assert_eq!(lease.actor(), original.actor());
        assert_eq!(lease.attempt_id(), original.attempt_id());
        assert_eq!(lease.allowed_rules(), original.allowed_rules());
        assert_eq!(lease.protected_rules(), original.protected_rules());
        assert_eq!(lease.issued_at_ms(), original.issued_at_ms());
        assert_eq!(lease.expires_at_ms(), original.expires_at_ms());
    }
    let publish = |ttl_ms| {
        crate::workspace_edit::issue_lease(fixture.roots(), &Fixture::bytes(&json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"project_id":"PROJECT","generation_id":generation,
        "actor_reference":"worker-b","attempt_id":"LEASE-B","ttl_ms":ttl_ms
    }))).unwrap()
    };
    publish(5_000);
    let expiry = crate::runtime::acquire_snapshot(&fixture.roots())
        .unwrap()
        .lease
        .unwrap()
        .expires_at_ms();
    while std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        <= expiry as u128
    {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    journey_human_change(&fixture, id, "close_by_human");
    assert!(
        crate::runtime::acquire_snapshot(&fixture.roots())
            .unwrap()
            .lease
            .is_none(),
        "Automatic cannot turn an expired lease into a fresh one"
    );
    publish(300_000);
    let cut = fixture.cut();
    let (writer, _) = cut
        .store
        .acquire_current_writer_with_source_v2(cut.view.source.profile(), Some(&cut.view.source))
        .unwrap();
    crate::runtime::revoke_before_owner(&cut.store, &cut.authority).unwrap();
    drop(writer);
    drop(cut);
    journey_human_change(&fixture, id, "reopen_by_human");
    assert!(
        crate::runtime::acquire_snapshot(&fixture.roots())
            .unwrap()
            .lease
            .is_none(),
        "a revoked barrier with an old bundle cannot resurrect its old lease"
    );

    // A durable decision with failed publication is still a decision. Recover
    // its original operation; Exact cannot repair a bundle or issue a lease.
    publish(300_000);
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let finding_id = FindingId::new(id).unwrap();
    let version = owners.finding.version_root(&finding_id).unwrap();
    let wire = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "generation_id":generation,"project_id":"PROJECT","operation_id":fixture.operation(),
        "operation_epoch":owners.bootstrap.operation_epoch(),"actor_reference":"human-courier",
        "work_package_id":work_package_a,"finding_id":id,"expected_planning_root":owners.planning.root(),
        "expected_work_package_root":owners.work_package.root(),"expected_attempt_root":owners.attempt.root(),
        "expected_finding_root":owners.finding.root(),"expected_record_root":version,"work_package_qualification_root":null,
        "action":{"kind":"close_by_human"},"note":"Preserve this decision even if publication loses its response.",
        "confirmation":{"project_id":"PROJECT","generation_id":generation,"finding_id":id,
            "human_reference":"fixture-human","finding_record_root":version,"action":"finding_close_by_human",
            "target_plan_ref":null,"statement":"Close this exact nonblocking Finding",
            "source_reference":"fixture://publication-decision","original_text":"Close this exact nonblocking Finding without a repair claim."}});
    drop(cut);
    let change = || {
        journey_app(
            fixture.root.path(),
            "finding.close.publication-recovery",
            Some(&wire),
            |bytes| {
                let typed = crate::finding::api::FindingRequestV1::from_json_v1(
                    crate::finding::api::FindingActionV1::CloseByHuman,
                    bytes,
                )?;
                crate::finding::api::execute(fixture.roots(), typed)
            },
        )
    };
    crate::runtime::fail_next_at("runtime_before_bundle_staging");
    let failure = json!(change().unwrap_err());
    assert_eq!(failure["committed"]["publication"], "recovery_required");
    let after = fixture.cut().view.source.cut().clone();
    let paths = crate::runtime::runtime_paths(fixture.root.path());
    let runtime = (fs::read(&paths.0).ok(), fs::read(&paths.1).ok());
    let query = journey_app(
        fixture.root.path(),
        "operation.query.publication-recovery",
        Some(&wire),
        |bytes| crate::planning::api::query_operation_json(fixture.roots(), bytes),
    )
    .unwrap();
    assert_eq!(query.as_json()["receipt"], failure["committed"]["receipt"]);
    assert_eq!(
        change().unwrap().as_json()["receipt"],
        failure["committed"]["receipt"]
    );
    assert_eq!(fixture.cut().view.source.cut(), &after);
    assert_eq!((fs::read(&paths.0).ok(), fs::read(&paths.1).ok()), runtime);
    assert_eq!(
        fixture
            .cut()
            .view
            .initialized()
            .unwrap()
            .finding
            .current_finding_json(&finding_id)
            .unwrap()["state"],
        "decision_closed"
    );
}

#[test]
fn ng006_retired_rust_reopen_preserves_request_validation_before_refusal() {
    use crate::finding::api::{FindingActionV1, FindingRequestV1, execute};
    use serde_json::json;

    let input = json!({
        "schema_version": 1, "operation_id": "legacy-operation", "actor": {},
        "expected_root": "legacy-root", "finding_id": "F-1"
    });
    let parse = |value: &serde_json::Value| {
        FindingRequestV1::from_json_v1(FindingActionV1::Reopen, &serde_json::to_vec(value).unwrap())
    };
    let fixture = tempfile::tempdir().unwrap();
    let missing = fixture.path().join("unopened");
    let roots = crate::OpenRequest {
        canonical_root: missing.clone(),
        implementation_root: missing.clone(),
    };
    let error = execute(roots, parse(&input).unwrap()).unwrap_err();
    assert_eq!(error.code(), "not_yet_migrated");
    assert_eq!(error.stage(), Some("contract_admission"));
    assert_eq!(
        error.write_observation(),
        Some(crate::error::WriteObservation::NotStarted)
    );
    assert!(!missing.exists());

    for (field, value) in [
        ("schema_version", json!(3)),
        ("review_source", json!(null)),
        ("extra", json!(true)),
    ] {
        let mut invalid = input.clone();
        invalid[field] = value;
        assert_eq!(parse(&invalid).err().unwrap().code(), "invalid_request");
    }
}
