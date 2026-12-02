use super::*;
use crate::test_support::{planning, review};
use crate::{
    OpenRequest,
};
use keelume_engine::ExecutionRoleV1;
use keelume_model::AttemptState;
use serde_json::json;

fn read_execution_section(
    roots: OpenRequest,
    request: &Value,
) -> Result<crate::AppOutput, crate::error::AppError> {
    crate::context::execute(
        roots,
        crate::context::ContextRequestV1::from_json_v1(
            crate::context::ContextActionV1::Section,
            &serde_json::to_vec(request).unwrap(),
        )?,
    )
}

/// Reuse a genuinely started Attempt; compare originals, not fixture summaries.
fn assert_execution_sections(
    roots: OpenRequest,
    capsule: &Value,
    handoff: &Value,
) -> (Value, Value) {
    use sha2::Digest as _;
    let mut selector = capsule["execution_handoff_request"].clone();
    selector["projection"] = json!("overview");
    selector
        .as_object_mut()
        .unwrap()
        .remove("expected_context_digest");
    let overview = read_execution_section(roots.clone(), &selector).unwrap();
    let overview = overview.as_json();
    assert_eq!(overview["context_digest"], capsule["context_digest"]);
    // Follow the App's fresh project navigation before comparing the complete
    // digest-bound execution root.
    let finding_navigation = &handoff["finding_navigation"];
    assert_eq!(
        finding_navigation,
        &json!({
            "command":"finding query","scope":"project_retained_findings",
            "reading":"fresh_on_follow","reference_base":"separate_finding_read",
            "included_in_execution_context":false,
            "request":{
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"finding_read",
                "project_id":capsule["capsule"]["project_id"],
                "generation_id":capsule["capsule"]["generation_id"],
                "selection":{"mode":"list","limit":64,"continuation":null}
            }
        })
    );
    assert_eq!(&overview["finding_navigation"], finding_navigation);
    let project_findings = crate::finding::api::query_current_json(
        roots.clone(),
        &serde_json::to_vec(&finding_navigation["request"]).unwrap(),
    )
    .unwrap();
    let project_findings = project_findings.as_json();
    assert_eq!(project_findings["kind"], "finding_read");
    assert_eq!(project_findings["mode"], "list");
    assert_eq!(project_findings["scope"], "project_retained_findings");
    for key in ["project_id", "generation_id"] {
        assert_eq!(project_findings[key], capsule["capsule"][key]);
    }
    assert!(project_findings["records"].is_array());
    assert_eq!(project_findings["write_authorized"], false);
    let issue_navigation = &handoff["issue_navigation"];
    assert_eq!(
        issue_navigation,
        &json!({
            "command":"issue list","scope":"project_issues",
            "reading":"fresh_on_follow","reference_base":"separate_issue_read",
            "included_in_execution_context":false,
            "read_request":{
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"issue_read",
                "project_id":capsule["capsule"]["project_id"],
                "generation_id":capsule["capsule"]["generation_id"],
                "expected_planning_root":null,
                "selection":{"mode":"list","limit":64,"after":null}
            }
        })
    );
    assert_eq!(&overview["issue_navigation"], issue_navigation);
    let issue_request = crate::planning::api::PlanningRequestV1::from_json_v1(
        crate::planning::api::PlanningActionV1::IssueList,
        &serde_json::to_vec(&issue_navigation["read_request"]).unwrap(),
    )
    .unwrap();
    let project_issues = crate::planning::api::execute(roots.clone(), issue_request).unwrap();
    let project_issues = project_issues.as_json();
    assert_eq!(project_issues["kind"], "issue_read");
    assert_eq!(project_issues["facts"]["result"]["mode"], "list");
    for key in ["project_id", "generation_id"] {
        assert_eq!(project_issues[key], capsule["capsule"][key]);
    }
    assert!(project_issues["facts"]["result"]["items"].is_array());
    assert_eq!(project_issues["write_authorized"], false);
    let mut execution_handoff = handoff.clone();
    assert_eq!(
        execution_handoff
            .as_object_mut()
            .unwrap()
            .remove("finding_navigation")
            .as_ref(),
        Some(finding_navigation)
    );
    assert_eq!(
        execution_handoff
            .as_object_mut()
            .unwrap()
            .remove("issue_navigation")
            .as_ref(),
        Some(issue_navigation)
    );
    assert!(execution_handoff.get("implementer_preferences").is_none());
    assert!(overview.get("implementer_preferences").is_none());
    for key in [
        "plan_goal",
        "plan_non_goals",
        "work_package_outcome",
        "work_package_out_of_scope",
        "stop_conditions",
        "allowed_paths",
        "workset_policy",
        "rights",
        "write_authorized",
    ] {
        assert_eq!(overview["startup"][key], capsule["startup"][key], "{key}");
    }
    assert!(overview["startup"].get("plan_constraints").is_none());
    assert!(overview["startup"].get("work_package_in_scope").is_none());
    for key in ["delivery_base", "baseline_root", "lineage_attempt_ids"] {
        assert_eq!(
            overview["continuation"][key], handoff["attempt"][key],
            "{key}"
        );
    }
    assert_eq!(
        overview["continuation"]["checkpoint"],
        handoff["capsule"]["checkpoint"]
    );
    let navigation = overview["navigation"].as_array().unwrap();
    for pointer in navigation {
        assert!(
            execution_handoff
                .pointer(pointer.as_str().unwrap())
                .is_some(),
            "{pointer}"
        );
    }
    for key in execution_handoff.as_object().unwrap().keys() {
        let pointer = format!("/{}", key.replace('~', "~0").replace('/', "~1"));
        assert!(
            navigation.contains(&json!(pointer)),
            "undiscoverable original: {key}"
        );
    }
    let mut bound = overview["sections_request"].clone();
    let sections = read_execution_section(roots.clone(), &bound).unwrap();
    assert_eq!(
        sections.as_json()["context_digest"],
        handoff["context_digest"]
    );
    let default_section_bytes = serde_json::to_vec(sections.as_json()).unwrap().len();
    for entry in sections.as_json()["sections"].as_array().unwrap() {
        assert_eq!(
            &entry["value"],
            execution_handoff
                .pointer(entry["pointer"].as_str().unwrap())
                .unwrap()
        );
    }
    // A single exact batch reaches full declarations, Markdown, provenance,
    // cumulative state and genuine nulls, including the public digest field.
    bound["selectors"] = json!([
        "/selected_plan",
        "/approved_work_package",
        "/attempt",
        "/findings",
        "/capsule/checkpoint",
        "/context_digest"
    ]);
    let sections = read_execution_section(roots, &bound).unwrap();
    for entry in sections.as_json()["sections"].as_array().unwrap() {
        assert_eq!(
            &entry["value"],
            execution_handoff
                .pointer(entry["pointer"].as_str().unwrap())
                .unwrap()
        );
    }
    assert_eq!(sections.as_json()["write_authorized"], false);
    assert_eq!(sections.as_json()["publication"], "not_attempted");
    eprintln!(
        "NG-004 section payload bytes: overview={} default={} selected={} full={}",
        serde_json::to_vec(overview).unwrap().len(),
        default_section_bytes,
        serde_json::to_vec(sections.as_json()).unwrap().len(),
        serde_json::to_vec(handoff).unwrap().len()
    );
    // The historical reading preimage excludes the response-only digest.
    let mut original_handoff = execution_handoff.clone();
    original_handoff
        .as_object_mut()
        .unwrap()
        .remove("context_digest");
    let preimage = json!({
        "domain":"keelume.execution-reading.v1",
        "startup":capsule["startup"],"handoff":original_handoff
    });
    assert_eq!(
        handoff["context_digest"],
        json!(format!(
            "sha256:{:x}",
            sha2::Sha256::digest(keelume_model::canonicalize_json_value_v1(&preimage).unwrap())
        ))
    );
    (bound, execution_handoff)
}

/// Public NG prerequisites and mutations, not the retained RF fixture above.
/// This single lifecycle exercises Start issuance, explicit recovery, automatic
/// deadline preservation, progress, terminal revocation and historical Exact.
#[test]
fn new_generation_public_attempt_issuance_progress_and_recovery() {
    use crate::work_package_spec::live_candidate_contract::Fixture;
    use keelume_engine::attempt::live::AttemptCurrentCutV1;
    let fixture = Fixture::with_plan(planning::with_responsibilities(
        review::plan_with_work_packages(1, None, Vec::new()),
    ));
    // This fixture does not retire operations; retain its public epoch observation.
    let operation_epoch =
        crate::project::status(fixture.roots()).unwrap().as_json()["operation_epoch"]
            .as_u64()
            .unwrap();
    let mut draft = fixture.next_work_package(false);
    draft["candidate"]["workset_policy"] = json!({
        "version":1,"profile":"none","effective_rules":[],
        "canonical_projection":"verified-authority-v1"
    });
    fixture.work_package("save", &draft).unwrap();
    fixture
        .work_package("freeze", &fixture.next_work_package(true))
        .unwrap();
    fixture.pass_work_package_reviews_for(&review::work_package_id(0));
    let approval = fixture.work_package_approval(
        "human",
        fixture.human_work_package_decision("human", "direct", json!([])),
    );
    fixture.work_package("approve", &approval).unwrap();
    let root = fixture.root.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/work_package-0.rs"), b"// original\n").unwrap();
    planning::git(root, &["add", "--", ".keelume", "src/work_package-0.rs"]);
    planning::git(
        root,
        &["commit", "-qm", "Save actual Approved prerequisite"],
    );
    let expected = |cut: &crate::planning::service::CurrentPlanSourceV2| {
        AttemptCurrentCutV1::from_roots(
            cut.view.source.profile(),
            cut.view.source.cut().last_sequence,
            cut.view.source.cut().last_digest.clone().unwrap(),
            &cut.view.initialized().unwrap().roots(),
        )
        .unwrap()
    };
    let command_application = crate::application::Application::open(
        fixture.roots(),
        crate::read_view::CurrentReadDemand::Active,
    )
    .unwrap();
    let mutate = |action: &str, request: &Value| {
        use crate::attempt::mutation::AttemptMutationV1 as Action;
        let action = match action {
            "start" => Action::Start,
            "checkpoint" => Action::Checkpoint,
            "submit" => Action::Submit,
            "abort" => Action::Abort,
            _ => panic!("unexpected fixture route"),
        };
        command_application.execute(crate::application::ApplicationCommand::from_json_v1(
            crate::application::ApplicationCommandKind::Attempt(action),
            &Fixture::bytes(request),
        )?)
    };
    let cut = fixture.cut();
    let start = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"operation_epoch":operation_epoch,"action":"start",
        "project_id":"PROJECT","generation_id":cut.store.generation_id(),"operation_id":fixture.operation(),
        "attempt_id":"A1","work_package_spec_ref":cut.view.initialized().unwrap().work_package.latest(&review::work_package_id(0)).unwrap().reference(),
        "actor_reference":"worker-a","implementer_reference":"worker-a","expected":expected(&cut),
        "workspace_binding":cut.authority.binding(),"expected_delivery_base":cut.authority.binding().base_commit,
        "continue_from":null,"statement":"Implement the approved synthetic WorkPackage","implementation_successor_from":null});
    drop(cut);
    let start_intent = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "kind":"attempt_operation_preparation","operation_id":start["operation_id"],"actor_reference":"worker-a",
        "intent":{"action":"start","attempt_id":"A1","work_package_spec_ref":start["work_package_spec_ref"],
            "implementer_reference":"worker-a","predecessor":null,"statement":start["statement"]}});
    let before_prepare = fixture.cut().view.source.cut().clone();
    let prepared = crate::attempt::mutation::operation_prepare(
        fixture.roots(),
        "start",
        &Fixture::bytes(&start_intent),
    )
    .unwrap();
    assert_eq!(prepared.as_json()["request"], start);
    assert_eq!(prepared.as_json()["write_authorized"], false);
    assert_eq!(fixture.cut().view.source.cut(), &before_prepare);
    let start = prepared.as_json()["request"].clone();
    for variant in ["missing_epoch", "retired_schema"] {
        let mut invalid = start.clone();
        if variant == "missing_epoch" {
            invalid.as_object_mut().unwrap().remove("operation_epoch");
        } else {
            invalid["schema_version"] = json!(1);
        }
        assert!(
            crate::application::ApplicationCommand::from_json_v1(
                crate::application::ApplicationCommandKind::Attempt(
                    crate::attempt::mutation::AttemptMutationV1::Start,
                ),
                &Fixture::bytes(&invalid),
            )
            .is_err(),
            "Start accepted {variant}"
        );
    }
    // A tracked edit after clean preparation must be refused by both public
    // entry points without changing canonical or runtime entries.
    {
        let tracked_source = root.join("src/work_package-0.rs");
        let original_source = fs::read(&tracked_source).unwrap();
        let before_dirty_start = fixture.authority_bytes();
        fs::write(&tracked_source, b"// dirty tracked source before Start\n").unwrap();
        assert_eq!(
            planning::git_text(
                root,
                &["diff", "--name-only", "--", "src/work_package-0.rs"]
            ),
            "src/work_package-0.rs"
        );
        assert!(
            crate::attempt::mutation::operation_prepare(
                fixture.roots(),
                "start",
                &Fixture::bytes(&start_intent)
            )
            .is_err(),
            "Start preparation accepted dirty tracked source"
        );
        assert_eq!(
            fixture.authority_bytes(),
            before_dirty_start,
            "refused Start preparation changed canonical/runtime entries"
        );
        assert!(
            mutate("start", &start).is_err(),
            "the original prepared Start request accepted dirty tracked source"
        );
        assert_eq!(
            fixture.authority_bytes(),
            before_dirty_start,
            "refused Start writer changed canonical/runtime entries"
        );
        fs::write(&tracked_source, original_source).unwrap();
    }
    let started = mutate("start", &start).unwrap();
    assert_eq!(started.as_json()["commit"], "committed");
    assert_eq!(started.as_json()["publication"]["status"], "complete");
    let read_current = |kind: &str, id: &str| {
        let mut request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "generation_id":start["generation_id"],"project_id":"PROJECT"});
        request[format!("{kind}_id")] = json!(id);
        let output = crate::query::current_owner_json(
            OpenRequest {
                canonical_root: root.to_owned(),
                implementation_root: root.join("absent-implementation"),
            },
            kind,
            &Fixture::bytes(&request),
        )
        .unwrap();
        assert_eq!(output.as_json()["write_authorized"], false);
        assert_eq!(
            output.as_json()["facts"]["authority"],
            "retained_current_state"
        );
        output
    };
    let observed = read_current("attempt", "A1");
    assert_eq!(
        observed.as_json()["facts"]["record"]["state"],
        "in_progress"
    );
    assert_eq!(observed.as_json()["facts"]["eligibility"], "not_evaluated");
    let mut application = crate::application::Application::open(
        fixture.roots(),
        crate::read_view::CurrentReadDemand::Active,
    )
    .unwrap();
    let held = application.read_view();
    let active_query = || crate::query::QueryRequestV1::read(crate::query::ReadQueryV1::Active);
    let held_output = application.query(&held, active_query()).unwrap();
    assert!(
        command_application.query(&held, active_query()).is_err(),
        "foreign snapshot origin was accepted"
    );
    assert_eq!(
        held_output.as_json()["attempts"][0]["eligibility"],
        "eligible"
    );
    assert_eq!(
        held_output.as_json()["attempts"][0]["record"]["binding"],
        observed.as_json()["facts"]["record"]["binding"]
    );
    assert_eq!(held_output.as_json()["write_authorized"], false);
    assert!(held.current().unwrap().active().is_some());
    let fresh = crate::query::QuerySessionV1::open_active(fixture.roots())
        .unwrap()
        .execute(active_query())
        .unwrap();
    assert_eq!(fresh.as_json(), held_output.as_json());
    let initial = acquire_snapshot(&fixture.roots()).unwrap().lease.unwrap();
    assert_eq!(initial.actor().as_str(), "worker-a");
    let runtime_bytes = || {
        let (barrier, bundle) = runtime_paths(root);
        (fs::read(barrier).unwrap(), fs::read(bundle).unwrap())
    };
    let mut issue = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "generation_id":start["generation_id"],"project_id":"PROJECT","actor_reference":"worker-a",
        "attempt_id":"A1","ttl_ms":60_000});
    let old_runtime = runtime_bytes();
    issue["actor_reference"] = json!("wrong-worker");
    assert!(crate::workspace_edit::issue_lease(fixture.roots(), &Fixture::bytes(&issue)).is_err());
    assert_eq!(
        runtime_bytes(),
        old_runtime,
        "wrong actor revoked another context"
    );
    issue["actor_reference"] = json!("worker-a");
    issue["ttl_ms"] = json!(300_001);
    assert!(crate::workspace_edit::issue_lease(fixture.roots(), &Fixture::bytes(&issue)).is_err());
    assert_eq!(
        runtime_bytes(),
        old_runtime,
        "invalid TTL revoked another context"
    );
    issue["ttl_ms"] = json!(60_000);
    let capsule_request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "generation_id":start["generation_id"],"project_id":"PROJECT","actor_reference":"worker-a",
        "attempt_id":"A1","mode":"active","role":"implementer"});
    let read_capsule = || {
        crate::context::execute(
            fixture.roots(),
            crate::context::ContextRequestV1::from_json_v1(
                crate::context::ContextActionV1::Capsule,
                &Fixture::bytes(&capsule_request),
            )
            .unwrap(),
        )
    };
    // Failure after revocation leaves no active lease. The canonical operation
    // is not retried to recover publication; explicit issuance rechecks it.
    fail_next_at("runtime_before_bundle_staging");
    let failure = crate::workspace_edit::issue_lease(fixture.roots(), &Fixture::bytes(&issue)).unwrap_err();
    assert_eq!(
        failure.stage(),
        Some("runtime_before_bundle_staging"),
        "{failure:?}"
    );
    assert_eq!(
        acquire_snapshot(&fixture.roots())
            .err()
            .expect("barrier must deny stale bundle")
            .code(),
        "context_revoked"
    );
    let revoked_bytes = runtime_bytes();
    let capsule = read_capsule().unwrap();
    assert_eq!(capsule.as_json()["write_authorized"], false);
    assert_eq!(capsule.as_json()["publication"], "not_attempted");
    assert_eq!(capsule.as_json()["capsule"]["attempt_id"], "A1");
    let read_handoff = |request: &serde_json::Value| {
        crate::context::execute(
            fixture.roots(),
            crate::context::ContextRequestV1::from_json_v1(
                crate::context::ContextActionV1::ExecutionHandoff,
                &Fixture::bytes(request),
            )
            .unwrap(),
        )
    };
    let bound_handoff_request = capsule.as_json()["execution_handoff_request"].clone();
    let handoff = read_handoff(&bound_handoff_request).unwrap();
    let handoff = handoff.as_json().clone();
    assert_eq!(
        handoff["context_digest"],
        capsule.as_json()["context_digest"]
    );
    assert_eq!(handoff["capsule"], capsule.as_json()["capsule"]);
    let current_cut = fixture.cut();
    let current_owners = current_cut.view.initialized().unwrap();
    let selected = current_owners.planning.selected_approved().unwrap();
    let original_work_package = current_owners
        .work_package
        .latest(&review::work_package_id(0))
        .unwrap();
    assert_eq!(
        handoff["selected_plan"]["declaration"],
        json!(selected.approval().candidate().unwrap())
    );
    assert_eq!(
        handoff["approved_work_package"]["declaration"],
        json!(original_work_package.candidate())
    );
    assert_eq!(
        handoff["approved_work_package"]["markdown_body"],
        original_work_package.artifact().markdown_body
    );
    assert_eq!(
        handoff["attempt"]["binding"],
        observed.as_json()["facts"]["record"]["binding"]
    );
    assert_eq!(
        capsule.as_json()["startup"]["stop_conditions"],
        json!(original_work_package.candidate().stop_conditions)
    );
    drop(current_cut);
    let (bound_sections_request, execution_handoff) =
        assert_execution_sections(fixture.roots(), capsule.as_json(), &handoff);
    assert!(handoff["capsule"]["checkpoint"].is_null());
    for variant in [
        "missing_digest",
        "null_digest",
        "null_selectors",
        "empty_selectors",
        "non_string_selector",
        "wrong_projection",
        "epoch",
    ] {
        let mut invalid = bound_sections_request.clone();
        match variant {
            "missing_digest" => {
                invalid
                    .as_object_mut()
                    .unwrap()
                    .remove("expected_context_digest");
            }
            "null_digest" => invalid["expected_context_digest"] = Value::Null,
            "null_selectors" => invalid["selectors"] = Value::Null,
            "empty_selectors" => invalid["selectors"] = json!([]),
            "non_string_selector" => invalid["selectors"] = json!([1]),
            "wrong_projection" => invalid["projection"] = json!("summary"),
            "epoch" => invalid["operation_epoch"] = json!(1),
            _ => unreachable!(),
        }
        assert!(
            crate::context::ContextRequestV1::from_json_v1(
                crate::context::ContextActionV1::Section,
                &Fixture::bytes(&invalid),
            )
            .is_err(),
            "accepted malformed section request: {variant}"
        );
    }
    let duplicate = String::from_utf8(Fixture::bytes(&bound_sections_request))
        .unwrap()
        .replacen(
            "\"projection\":",
            "\"projection\":\"overview\",\"projection\":",
            1,
        );
    assert!(
        crate::context::ContextRequestV1::from_json_v1(
            crate::context::ContextActionV1::Section,
            duplicate.as_bytes(),
        )
        .is_err()
    );
    let execution_demand = crate::context::ContextRequestV1::from_json_v1(
        crate::context::ContextActionV1::Section,
        &Fixture::bytes(&bound_sections_request),
    )
    .unwrap()
    .read_demand()
    .unwrap();
    let mut execution_app =
        crate::application::Application::open(fixture.roots(), execution_demand).unwrap();
    let held_execution = execution_app.read_view();
    assert_eq!(
        held_execution
            .batch()
            .execution_context()
            .unwrap()
            .handoff_output(),
        handoff
    );
    assert!(
        held_execution.current().unwrap().active().is_none(),
        "context read also loaded all active Attempts"
    );
    let held_context = held_execution.batch().execution_context().unwrap();
    let digest = held_context.context_digest().clone();
    assert!(
        held_context.overview_output()["finding_index"]["records"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        held_context
            .finding_sections_output(&digest, &[String::new()])
            .unwrap()["sections"][0]["value"],
        json!({"records":[]}),
    );
    assert_eq!(
        held_context
            .sections_output(&digest, &[String::new()])
            .unwrap()["sections"][0]["value"],
        execution_handoff
    );
    for pointer in [
        "/not_present",
        "capsule",
        "/capsule/~2",
        "/capsule/~",
        "/selected_plan/declaration/constraints/-",
        "/selected_plan/declaration/constraints/01",
        "/selected_plan/declaration/constraints/*",
    ] {
        assert_eq!(
            held_context
                .sections_output(&digest, &["/context_digest".to_owned(), pointer.to_owned()]),
            Err(keelume_engine::capsule::current::CurrentExecutionSectionErrorV1::InvalidSelector),
            "invalid batch succeeded: {pointer}"
        );
    }
    let mut unknown = bound_sections_request.clone();
    unknown["selectors"] = json!(["/context_digest", "/not_present"]);
    assert_eq!(
        read_execution_section(fixture.roots(), &unknown)
            .unwrap_err()
            .code(),
        "invalid_section_reference"
    );
    assert_eq!(held_context.capsule_output(), *capsule.as_json());
    assert_eq!(held_context.handoff_output(), handoff);
    assert_eq!(
        runtime_bytes(),
        revoked_bytes,
        "Capsule read repaired revoked runtime"
    );
    let recovered = crate::workspace_edit::issue_lease(fixture.roots(), &Fixture::bytes(&issue)).unwrap();
    let issued = acquire_snapshot(&fixture.roots()).unwrap().lease.unwrap();
    assert_eq!(
        recovered.as_json()["lease"]["lease_root"],
        json!(issued.lease_root())
    );
    // Automatic publication preserves a live lease without renewing it. This
    // long read/progress journey may cross the real deadline; observe each
    // writer's public result and raw pair instead of imposing a 60s test limit.
    let check_automatic = |label: &str,
                           before: &(Vec<u8>, Vec<u8>),
                           started_at: i64,
                           finished_at: i64,
                           output: &Value| {
        let after = runtime_bytes();
        let previous = decode_bundle(&before.1).unwrap();
        let next = decode_bundle(&after.1).unwrap();
        let wire: BundleWire = serde_json::from_slice(&after.1).unwrap();
        let barrier = read_barrier(root).unwrap();
        eprintln!(
            "NG-004 Automatic {label}: started={started_at} finished={finished_at} issued={} expires={} before_lease={} after_lease={} publication={}",
            issued.issued_at_ms(),
            issued.expires_at_ms(),
            previous.lease.is_some(),
            next.lease.is_some(),
            output["publication"],
        );
        assert!(
            started_at <= finished_at,
            "{label}: wall clock moved backwards"
        );
        assert_eq!(output["commit"], "committed", "{label}");
        assert_eq!(next.source, previous.source, "{label}");
        assert_eq!(next.token, barrier.token, "{label}");
        validate_bundle_workspace(&next, &barrier).unwrap();
        assert_eq!(
            json!(wire.not_needed),
            output["publication"]["reason"],
            "{label}: raw bundle and public publication disagree",
        );
        for lease in previous.lease.iter().chain(next.lease.iter()) {
            assert_eq!(lease.project_id(), issued.project_id(), "{label}");
            assert_eq!(lease.generation_id(), issued.generation_id(), "{label}");
            assert_eq!(lease.attempt_id(), issued.attempt_id(), "{label}");
            assert_eq!(lease.actor(), issued.actor(), "{label}");
            assert_eq!(lease.issued_at_ms(), issued.issued_at_ms(), "{label}");
            assert_eq!(lease.expires_at_ms(), issued.expires_at_ms(), "{label}");
        }
        match (&previous.lease, &next.lease) {
            (Some(lease), Some(_)) => {
                assert_eq!(
                    output["publication"],
                    json!({"status":"complete"}),
                    "{label}"
                );
                assert!(
                    started_at < lease.expires_at_ms() && finished_at >= lease.issued_at_ms(),
                    "{label}: Complete has no valid instant in the observed interval",
                );
            }
            (Some(lease), None) => {
                assert_eq!(
                    output["publication"],
                    json!({"status":"not_needed","reason":"lease_unavailable"}),
                    "{label}",
                );
                assert!(
                    started_at < lease.issued_at_ms() || finished_at >= lease.expires_at_ms(),
                    "{label}: a lease valid throughout the writer interval disappeared",
                );
            }
            (None, None) => assert_eq!(
                output["publication"],
                json!({"status":"not_needed","reason":"no_active_attempt"}),
                "{label}: an already observed absent lease must remain absent",
            ),
            (None, Some(_)) => panic!("{label}: Automatic issued a missing lease"),
        }
        assert_eq!(
            runtime_bytes(),
            after,
            "{label}: observation changed runtime"
        );
        after
    };
    let before_exact = runtime_bytes();
    let exact = mutate("start", &start).unwrap();
    assert_eq!(exact.as_json()["receipt"], started.as_json()["receipt"]);
    assert_eq!(runtime_bytes(), before_exact, "Exact refreshed runtime");
    let queried =
        crate::planning::api::query_operation_json(fixture.roots(), &Fixture::bytes(&start))
            .unwrap();
    assert_eq!(queried.as_json()["outcome"], "exact");
    let finding_request = |id: &str, actor: &str, role: &str| {
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let record = owners
            .attempt
            .record(&keelume_model::AttemptId::new("A1").unwrap())
            .unwrap();
        let qualified = owners
            .work_package
            .qualified_approval(&owners.planning, record.work_package_id())
            .unwrap()
            .unwrap();
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"operation_epoch":operation_epoch,
            "project_id":"PROJECT","generation_id":cut.store.generation_id(),
            "operation_id":fixture.operation(),"actor_reference":actor,
            "work_package_id":record.work_package_id(),"finding_id":id,
            "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
            "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
            "work_package_qualification_root":qualified.qualification_root(),
            "origin":{"attempt_id":"A1","attempt_record_root":record.root(),
                "binding_root":record.binding_root(),"candidate_root":record.candidate_root()},
            "origin_role":role,"category":"optimization","acceptance_ids":[],
            "source_reference":"synthetic-public-lifecycle","source_excerpt":"Retain a nonblocking observation",
            "source_digest":null,"summary":"A deferred optimization does not grant or block ordinary execution"})
    };
    let mut finding = finding_request("F-IMPLEMENTER", "worker-a", "implementer");
    finding["summary"] = json!(format!("{}😀 exact suffix", "▣".repeat(80)));
    for variant in ["missing_epoch", "retired_schema"] {
        let mut invalid = finding.clone();
        if variant == "missing_epoch" {
            invalid.as_object_mut().unwrap().remove("operation_epoch");
        } else {
            invalid["schema_version"] = json!(1);
        }
        assert!(
            crate::application::ApplicationCommand::from_json_v1(
                crate::application::ApplicationCommandKind::Finding(
                    crate::finding::api::FindingActionV1::Record,
                ),
                &Fixture::bytes(&invalid),
            )
            .is_err(),
            "Finding accepted {variant}"
        );
    }
    let finding_intent = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "kind":"finding_record_preparation","operation_id":finding["operation_id"],"actor_reference":finding["actor_reference"],
        "subject":{"mode":"attempt","attempt_id":"A1","record_root":finding["origin"]["attempt_record_root"]},
        "finding_id":finding["finding_id"],"origin_role":finding["origin_role"],"category":finding["category"],
        "acceptance_ids":finding["acceptance_ids"],"source_reference":finding["source_reference"],
        "source_excerpt":finding["source_excerpt"],"source_digest":finding["source_digest"],"summary":finding["summary"]});
    let before_prepare = (runtime_bytes(), fixture.cut().view.source.cut().clone());
    let prepared =
        crate::finding::api::record_prepare_json(fixture.roots(), &Fixture::bytes(&finding_intent))
            .unwrap();
    assert_eq!(prepared.as_json()["request"], finding);
    let finding = prepared.as_json()["request"].clone();
    assert_eq!(
        (runtime_bytes(), fixture.cut().view.source.cut().clone()),
        before_prepare
    );
    let mut wrong_role = finding_intent.clone();
    wrong_role["origin_role"] = json!("reviewer");
    assert!(
        crate::finding::api::record_prepare_json(fixture.roots(), &Fixture::bytes(&wrong_role))
            .is_err()
    );
    let first_finding_before = runtime_bytes();
    assert_eq!(first_finding_before, before_exact);
    let first_finding_started = current_time_ms().unwrap();
    let recorded = application
        .execute(
            crate::application::ApplicationCommand::from_json_v1(
                crate::application::ApplicationCommandKind::Finding(
                    crate::finding::api::FindingActionV1::Record,
                ),
                &Fixture::bytes(&finding),
            )
            .unwrap(),
        )
        .unwrap();
    let after_first_finding = check_automatic(
        "first Finding",
        &first_finding_before,
        first_finding_started,
        current_time_ms().unwrap(),
        recorded.as_json(),
    );
    let before_read = runtime_bytes();
    assert_eq!(
        read_handoff(&bound_handoff_request).err().unwrap().code(),
        "execution_context_stale"
    );
    assert_eq!(
        read_execution_section(fixture.roots(), &bound_sections_request)
            .unwrap_err()
            .code(),
        "execution_context_stale"
    );
    let refreshed_execution = execution_app.refresh(&held_execution).unwrap();
    let refreshed_handoff = refreshed_execution
        .batch()
        .execution_context()
        .unwrap()
        .handoff_output();
    assert_eq!(
        refreshed_handoff["findings"]["applicable"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_ne!(
        refreshed_handoff["context_digest"],
        handoff["context_digest"]
    );
    assert_eq!(
        held_execution
            .batch()
            .execution_context()
            .unwrap()
            .handoff_output(),
        handoff
    );
    assert!(execution_app.refresh(&held_execution).is_err());
    let read_view_refreshed = held_execution.current().unwrap().refresh().unwrap();
    assert_eq!(
        read_view_refreshed
            .execution_context()
            .unwrap()
            .handoff_output(),
        refreshed_handoff
    );
    assert_eq!(
        refreshed_execution
            .batch()
            .execution_context()
            .unwrap()
            .sections_output(&digest, &["/context_digest".to_owned()]),
        Err(keelume_engine::capsule::current::CurrentExecutionSectionErrorV1::ContextStale)
    );
    assert!(matches!(
        held.batch().version().observe_freshness(),
        crate::read_view::FreshnessObservation::NewSuffix { .. }
    ));
    assert_eq!(
        application.query(&held, active_query()).unwrap().as_json(),
        held_output.as_json()
    );
    let refreshed = application.refresh(&held).unwrap();
    let refreshed_output = application.query(&refreshed, active_query()).unwrap();
    assert_eq!(
        refreshed_output.as_json()["attempts"][0]["findings"]["applicable"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(
        refreshed.batch().version().prefix().last_sequence()
            > held.batch().version().prefix().last_sequence()
    );
    assert_eq!(
        application.query(&held, active_query()).unwrap().as_json(),
        held_output.as_json()
    );
    assert!(
        application.refresh(&held).is_err(),
        "an old view must not replace the current snapshot"
    );
    assert_eq!(
        runtime_bytes(),
        before_read,
        "read/refresh must not issue or repair a lease"
    );
    assert_eq!(
        json!(acquire_snapshot(&fixture.roots()).unwrap().lease),
        json!(decode_bundle(&after_first_finding.1).unwrap().lease),
        "read/refresh changed the observed optional lease",
    );

    // A reader may remember one Finding, but membership is supplied by the owner.
    let first_finding_context = refreshed_execution.batch().execution_context().unwrap();
    let first_finding_request =
        first_finding_context.overview_output()["finding_index"]["sections_request"].clone();
    let first_finding_originals = first_finding_context
        .finding_sections_output(first_finding_context.context_digest(), &[String::new()])
        .unwrap();
    let mut prior_cut = fixture.cut();
    let prior_owners = prior_cut.view.initialized().unwrap().clone();
    let prior_facts = crate::attempt::current::qualified_facts(
        &prior_cut.store,
        &mut prior_cut.view,
        &prior_owners,
        &review::work_package_id(0),
        Some(&keelume_model::AttemptId::new("A1").unwrap()),
    )
    .unwrap()
    .findings;
    drop(prior_cut);
    let second_finding = finding_request("F-SECOND", "worker-a", "implementer");
    let second_finding_before = runtime_bytes();
    assert_eq!(second_finding_before, after_first_finding);
    let second_finding_started = current_time_ms().unwrap();
    let second_recorded =
        crate::finding::api::record_current_json(fixture.roots(), &Fixture::bytes(&second_finding))
            .unwrap();
    let after_second_finding = check_automatic(
        "second Finding",
        &second_finding_before,
        second_finding_started,
        current_time_ms().unwrap(),
        second_recorded.as_json(),
    );
    let current_cut = fixture.cut();
    assert!(
        current_cut
            .view
            .initialized()
            .unwrap()
            .finding
            .execution_originals(&prior_facts)
            .is_err(),
        "another cut with the same retained Finding ID admitted old facts"
    );
    drop(current_cut);
    assert_eq!(
        read_execution_section(fixture.roots(), &first_finding_request)
            .unwrap_err()
            .code(),
        "execution_context_stale",
    );
    assert_eq!(
        first_finding_context
            .finding_sections_output(first_finding_context.context_digest(), &[String::new()])
            .unwrap(),
        first_finding_originals,
    );
    let refreshed_execution = execution_app.refresh(&refreshed_execution).unwrap();
    let complete_finding_context = refreshed_execution.batch().execution_context().unwrap();
    assert_eq!(
        complete_finding_context.finding_sections_output(&digest, &["/records/0".to_owned()]),
        Err(keelume_engine::capsule::current::CurrentExecutionSectionErrorV1::ContextStale),
    );
    assert_eq!(
        complete_finding_context
            .finding_sections_output(complete_finding_context.context_digest(), &[],),
        Err(keelume_engine::capsule::current::CurrentExecutionSectionErrorV1::InvalidSelector),
    );
    let finding_overview = complete_finding_context.overview_output();
    let index = &finding_overview["finding_index"];
    let rows = index["records"].as_array().unwrap();
    assert_eq!(index["reference_base"], "execution_finding_originals");
    assert_eq!(finding_overview["reference_base"], "execution_handoff");
    assert_eq!(rows.len(), 2);
    let applicable = complete_finding_context.handoff_output()["findings"]["applicable"].clone();
    for (row, fact) in rows.iter().zip(applicable.as_array().unwrap()) {
        for key in ["finding_id", "record_root", "blocked_actions"] {
            assert_eq!(row[key], fact[key], "{key}");
        }
        assert_eq!(row["state"], "open");
    }
    assert_eq!(rows[0]["preview"]["text"], "▣".repeat(80));
    assert_eq!(rows[0]["preview"]["truncated"], true);
    assert_eq!(rows[1]["preview"]["text"], second_finding["summary"]);
    assert_eq!(rows[1]["preview"]["truncated"], false);
    let before_finding_reads = (
        runtime_bytes(),
        fixture.cut().view.source.cut().last_sequence,
    );
    let complete_finding_originals = complete_finding_context
        .finding_sections_output(complete_finding_context.context_digest(), &[String::new()])
        .unwrap();
    let originals = &complete_finding_originals["sections"][0]["value"];
    for (index, id) in ["F-IMPLEMENTER", "F-SECOND"].into_iter().enumerate() {
        assert_eq!(
            originals["records"][index],
            read_current("finding", id).as_json()["facts"]["finding"],
        );
        assert_eq!(
            originals
                .pointer(rows[index]["preview"]["source_pointer"].as_str().unwrap())
                .unwrap(),
            &originals["records"][index]["record"]["request"]["summary"],
        );
    }
    crate::read_view::acquisition::take_current_diagnostics();
    let selected_finding = read_execution_section(
        fixture.roots(),
        &finding_overview["finding_index"]["sections_request"],
    )
    .unwrap();
    let fresh_finding_work = crate::read_view::acquisition::take_current_diagnostics();
    assert_eq!(
        selected_finding.as_json()["sections"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        selected_finding.as_json()["sections"][0]["value"],
        originals["records"][0]
    );
    assert_eq!(
        finding_overview["finding_index"]["records"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let held_finding_io =
        keelume_store::fsops::StoreIoProbe::start(&root.join(".keelume")).unwrap();
    let selected = complete_finding_context
        .finding_sections_output(
            complete_finding_context.context_digest(),
            &[
                "/records/0".to_owned(),
                "/records/0/record/request/summary".to_owned(),
                "/records/1/record/request/source_digest".to_owned(),
            ],
        )
        .unwrap();
    assert_eq!(selected["sections"][0]["value"], originals["records"][0]);
    assert_eq!(selected["sections"][1]["value"], finding["summary"]);
    assert!(selected["sections"][2]["value"].is_null());
    for pointer in [
        "records",
        "/records/01",
        "/records/-",
        "/records/2",
        "/records/0/~2",
        "/records/0/not_present",
        "/context_digest",
    ] {
        assert_eq!(
            complete_finding_context.finding_sections_output(
                complete_finding_context.context_digest(),
                &["/records/0".to_owned(), pointer.to_owned()],
            ),
            Err(keelume_engine::capsule::current::CurrentExecutionSectionErrorV1::InvalidSelector),
            "invalid Finding batch succeeded: {pointer}",
        );
    }
    let held_finding_work = crate::read_view::acquisition::take_current_diagnostics();
    assert_eq!(held_finding_work.full_acquisitions, 0);
    assert_eq!(held_finding_work.current_v2_acquisitions, 0);
    let io = held_finding_io.snapshot();
    assert_eq!(
        (
            io.directory_reads,
            io.completed_reads,
            io.completed_range_reads,
            io.write_chunks
        ),
        (0, 0, 0, 0)
    );
    drop(held_finding_io);
    eprintln!(
        "NG-006 Finding reading: K={} index_bytes={} selected_bytes={} full_bytes={} fresh_acquisitions={} held_acquisitions={}",
        rows.len(),
        serde_json::to_vec(index).unwrap().len(),
        serde_json::to_vec(selected_finding.as_json())
            .unwrap()
            .len(),
        serde_json::to_vec(&complete_finding_originals)
            .unwrap()
            .len(),
        fresh_finding_work.current_v2_acquisitions,
        held_finding_work.current_v2_acquisitions,
    );
    for (field, value) in [
        ("expected_context_digest", Value::Null),
        ("role", json!("observer")),
        ("mode", json!("postreview")),
        ("schema_version", json!(2)),
    ] {
        let mut invalid = finding_overview["finding_index"]["sections_request"].clone();
        invalid[field] = value;
        assert!(
            crate::context::ContextRequestV1::from_json_v1(
                crate::context::ContextActionV1::Section,
                &Fixture::bytes(&invalid),
            )
            .is_err(),
            "accepted invalid Finding section {field}"
        );
    }
    let mut missing = finding_overview["finding_index"]["sections_request"].clone();
    missing
        .as_object_mut()
        .unwrap()
        .remove("expected_context_digest");
    assert!(
        crate::context::ContextRequestV1::from_json_v1(
            crate::context::ContextActionV1::Section,
            &Fixture::bytes(&missing),
        )
        .is_err()
    );
    assert_eq!(
        (
            runtime_bytes(),
            fixture.cut().view.source.cut().last_sequence
        ),
        before_finding_reads,
        "Finding reads changed authority or runtime",
    );

    fs::write(root.join("src/work_package-0.rs"), b"// delivered change\n").unwrap();
    let progress_input = |action: &str| {
        let cut = fixture.cut();
        let record = cut
            .view
            .initialized()
            .unwrap()
            .attempt
            .record(&keelume_model::AttemptId::new("A1").unwrap())
            .unwrap();
        let mut intent =
            json!({"action":action,"subject":{"attempt_id":"A1","record_root":record.root()}});
        if action == "checkpoint" {
            intent["summary"] = json!("Retain dirty work and remaining responsibility");
            intent["unfinished_responsibilities"] = json!(["Verify the full product"]);
            intent["evidence_limits"] = json!(["No acceptance or independent review claimed"]);
            intent["contributions"] =
                json!([{"declared_reference":"contributor-b","role":"contributor"}]);
        } else {
            intent["candidate_commit"] = json!(cut.authority.binding().head)["commit"].clone();
            intent["statement"] = json!("Submit the cumulative synthetic candidate");
        }
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"attempt_operation_preparation",
            "operation_id":fixture.operation(),"actor_reference":"worker-a","intent":intent})
    };
    let progress = |action: &str| {
        crate::attempt::mutation::operation_prepare(
            fixture.roots(),
            action,
            &Fixture::bytes(&progress_input(action)),
        )
        .unwrap()
        .as_json()["request"]
            .clone()
    };
    let stale_checkpoint = progress("checkpoint");
    let checkpoint = progress("checkpoint");
    let checkpoint_before = runtime_bytes();
    assert_eq!(checkpoint_before, after_second_finding);
    let checkpoint_started = current_time_ms().unwrap();
    let checkpoint_output = mutate("checkpoint", &checkpoint).unwrap();
    let after_checkpoint = check_automatic(
        "Checkpoint",
        &checkpoint_before,
        checkpoint_started,
        current_time_ms().unwrap(),
        checkpoint_output.as_json(),
    );
    let unchanged = (runtime_bytes(), fixture.cut().view.source.cut().clone());
    assert!(
        mutate("checkpoint", &stale_checkpoint).is_err(),
        "writer accepted the stale prepared cut"
    );
    assert_eq!(
        (runtime_bytes(), fixture.cut().view.source.cut().clone()),
        unchanged
    );
    assert!(
        crate::attempt::mutation::operation_prepare(
            fixture.roots(),
            "submit",
            &Fixture::bytes(&progress_input("submit"))
        )
        .is_err(),
        "Submit preparation accepted dirty product bytes"
    );
    let capsule = read_capsule().unwrap();
    assert_eq!(
        capsule.as_json()["capsule"]["checkpoint"]["attempt_id"],
        "A1"
    );
    assert_eq!(
        capsule.as_json()["capsule"]["checkpoint"]["unfinished_responsibilities"],
        json!(["Verify the full product"])
    );
    let refreshed_execution = execution_app.refresh(&refreshed_execution).unwrap();
    let refreshed_context = refreshed_execution.batch().execution_context().unwrap();
    let refreshed_handoff = refreshed_context.handoff_output();
    let sections = refreshed_context
        .sections_output(
            refreshed_context.context_digest(),
            &[
                "/capsule/checkpoint".to_owned(),
                "/attempt/participant_basis".to_owned(),
            ],
        )
        .unwrap();
    assert_eq!(
        sections["sections"][0]["value"],
        capsule.as_json()["capsule"]["checkpoint"]
    );
    assert_eq!(
        sections["sections"][1]["value"],
        refreshed_handoff["attempt"]["participant_basis"]
    );
    assert_eq!(
        json!(acquire_snapshot(&fixture.roots()).unwrap().lease),
        json!(decode_bundle(&after_checkpoint.1).unwrap().lease),
        "post-checkpoint reads changed the observed optional lease",
    );
    assert_eq!(runtime_bytes(), after_checkpoint);
    planning::git(root, &["add", "--", "src/work_package-0.rs"]);
    planning::git(
        root,
        &["commit", "-qm", "Save cumulative product candidate"],
    );
    let mut wrong_head = progress_input("submit");
    wrong_head["intent"]["candidate_commit"] = json!("0000000000000000000000000000000000000000");
    assert_eq!(
        crate::attempt::mutation::operation_prepare(
            fixture.roots(),
            "submit",
            &Fixture::bytes(&wrong_head)
        )
        .unwrap_err()
        .code(),
        "prepare_binding_mismatch"
    );
    let submitted = mutate("submit", &progress("submit")).unwrap();
    assert_eq!(submitted.as_json()["commit"], "committed");
    assert!(acquire_snapshot(&fixture.roots()).unwrap().lease.is_none());
    assert!(
        execution_app.refresh(&refreshed_execution).is_err(),
        "ReviewPending restored active execution context"
    );
    assert_eq!(
        execution_app.read_view().batch().version(),
        refreshed_execution.batch().version()
    );
    assert_eq!(
        refreshed_execution
            .batch()
            .execution_context()
            .unwrap()
            .handoff_output(),
        refreshed_handoff
    );
    let observed = read_current("attempt", "A1");
    assert_eq!(
        observed.as_json()["facts"]["record"]["state"],
        "review_pending"
    );
    assert!(!observed.as_json()["facts"]["record"]["candidate"].is_null());
    let mut terminal_selector = capsule_request.clone();
    terminal_selector["projection"] = json!("overview");
    assert!(read_execution_section(fixture.roots(), &terminal_selector).is_err());
    let pending = application.refresh(&refreshed).unwrap();
    let pending_output = application.query(&pending, active_query()).unwrap();
    assert_eq!(
        pending_output.as_json()["attempts"][0]["record"]["state"],
        "review_pending"
    );
    assert_eq!(
        pending_output.as_json()["attempts"][0]["eligibility"],
        "not_in_progress"
    );
    assert!(pending_output.as_json()["attempts"][0]["capsule"].is_null());
    let excluded = finding_request("F-REVIEWER", "contributor-b", "reviewer");
    assert!(
        crate::finding::api::record_current_json(fixture.roots(), &Fixture::bytes(&excluded))
            .is_err(),
        "checkpoint contributor became an independent Finding reviewer"
    );
    let reviewer_finding = finding_request("F-REVIEWER", "independent-reviewer", "reviewer");
    crate::finding::api::record_current_json(fixture.roots(), &Fixture::bytes(&reviewer_finding))
        .unwrap();
    assert!(acquire_snapshot(&fixture.roots()).unwrap().lease.is_none());
    let cut = fixture.cut();
    let record = cut
        .view
        .initialized()
        .unwrap()
        .attempt
        .record(&keelume_model::AttemptId::new("A1").unwrap())
        .unwrap();
    assert_eq!(record.state(), AttemptState::ReviewPending);
    assert!(
        read_capsule().is_err(),
        "ReviewPending produced a writable Capsule"
    );
    assert!(record.participant_basis().participants().iter().any(|row| {
        row.declared_reference.as_str() == "contributor-b"
            && row.target
                == (keelume_model::DeclaredContributionTargetV1::Attempt {
                    attempt_id: record.id().clone(),
                })
    }));
    let abort = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"operation_epoch":operation_epoch,"action":"abort",
        "project_id":"PROJECT","generation_id":cut.store.generation_id(),"operation_id":fixture.operation(),
        "attempt_id":"A1","actor_reference":"worker-a","expected":expected(&cut),
        "expected_record_root":record.root(),"mode":"canonical_only_recovery","reason":"End the retained synthetic review candidate"});
    drop(cut);
    assert!(
        mutate("abort", &abort).is_err(),
        "recovery mode used ordinary route"
    );
    let absent_roots = || OpenRequest {
        canonical_root: root.to_owned(),
        implementation_root: root.join("absent-implementation"),
    };
    let aborted = crate::attempt::mutation::execute_current_json(
        absent_roots(),
        "recover",
        &Fixture::bytes(&abort),
    )
    .unwrap();
    assert_eq!(aborted.as_json()["commit"], "committed");
    let exact = crate::attempt::mutation::execute_current_json(
        absent_roots(),
        "recover",
        &Fixture::bytes(&abort),
    )
    .unwrap();
    assert_eq!(exact.as_json()["receipt"], aborted.as_json()["receipt"]);
    let cut = fixture.cut();
    assert_eq!(
        cut.view
            .initialized()
            .unwrap()
            .attempt
            .record(&keelume_model::AttemptId::new("A1").unwrap())
            .unwrap()
            .state(),
        AttemptState::Aborted
    );
    drop(cut);
    // Read original conclusions after the origin is terminal. A history read
    // must not re-admit the old Finding or checkpoint against today's state.
    let before_reads = runtime_bytes();
    let observed = read_current("attempt", "A1");
    let record = &observed.as_json()["facts"]["record"];
    assert_eq!(record["state"], "aborted");
    assert_eq!(record["delivery_base"], start["expected_delivery_base"]);
    assert!(!record["checkpoint"].is_null());
    assert!(!record["submission"].is_null());
    assert!(!record["abort"].is_null());
    for id in ["F-IMPLEMENTER", "F-SECOND", "F-REVIEWER"] {
        let finding = read_current("finding", id);
        assert_eq!(finding.as_json()["facts"]["applicability"], "not_evaluated");
        assert_eq!(finding.as_json()["facts"]["finding"]["state"], "open");
    }
    let history_request = |kind: &str| {
        json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "generation_id":start["generation_id"],"project_id":"PROJECT",
            "kind":kind,"limit":1,"continuation":null
        })
    };
    for (kind, expected_routes) in [
        (
            "attempt",
            vec![
                "attempt_start",
                "attempt_checkpoint",
                "attempt_submit",
                "attempt_abort",
            ],
        ),
        (
            "finding",
            vec!["finding_record", "finding_record", "finding_record"],
        ),
    ] {
        let mut request = history_request(kind);
        let mut routes = Vec::new();
        loop {
            let page =
                crate::query::owner_history_json(absent_roots(), kind, &Fixture::bytes(&request))
                    .unwrap();
            assert_eq!(page.as_json()["write_authorized"], false);
            let items = page.as_json()["items"].as_array().unwrap();
            assert!(items.len() <= 1);
            for item in items {
                assert_eq!(item["judgment"]["authority"], "historical_conclusion");
                routes.push(item["route"].as_str().unwrap().to_owned());
            }
            request["continuation"] = page.as_json()["continuation"].clone();
            if request["continuation"].is_null() {
                break;
            }
        }
        assert_eq!(routes, expected_routes);
    }
    assert!(
        crate::query::owner_history_json(
            fixture.roots(),
            "attempt",
            &Fixture::bytes(&history_request("finding")),
        )
        .is_err()
    );
    for kind in ["plan", "work_package"] {
        let mut request = history_request(kind);
        request["limit"] = json!(100);
        let page = crate::query::history_json(fixture.roots(), &Fixture::bytes(&request)).unwrap();
        assert!(!page.as_json()["items"].as_array().unwrap().is_empty());
        assert!(
            page.as_json()["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|item| {
                    let route = item["route"].as_str().unwrap();
                    route.starts_with("plan_") || route.starts_with("work_package_")
                })
        );
    }
    assert_eq!(runtime_bytes(), before_reads, "audit reads changed runtime");
    let terminal = application.refresh(&pending).unwrap();
    let terminal_output = application.query(&terminal, active_query()).unwrap();
    assert_eq!(
        terminal_output.as_json()["attempts"][0]["record"]["state"],
        "aborted"
    );
    assert!(terminal_output.as_json()["attempts"][0]["capsule"].is_null());
    assert!(read_execution_section(fixture.roots(), &terminal_selector).is_err());
    assert_eq!(
        application.query(&held, active_query()).unwrap().as_json(),
        held_output.as_json()
    );
    let original_path = root.join(format!(
        ".keelume/work_packages/{}/revisions/{}.md",
        start["work_package_spec_ref"]["work_package_id"]
            .as_str()
            .unwrap(),
        start["work_package_spec_ref"]["revision"].as_u64().unwrap()
    ));
    let original_bytes = fs::read(&original_path).unwrap();
    fs::remove_file(&original_path).unwrap();
    // Held projection still works while a necessary live original is absent.
    // It neither reacquires a source nor upgrades the old snapshot.
    let held_sections = held_context
        .sections_output(
            &digest,
            &[
                "/approved_work_package".to_owned(),
                "/capsule/checkpoint".to_owned(),
            ],
        )
        .unwrap();
    assert_eq!(
        held_sections["sections"][0]["value"],
        handoff["approved_work_package"]
    );
    assert!(held_sections["sections"][1]["value"].is_null());
    assert!(
        application.refresh(&terminal).is_err(),
        "missing original became ordinary ineligibility"
    );
    assert_eq!(
        application
            .query(&terminal, active_query())
            .unwrap()
            .as_json(),
        terminal_output.as_json()
    );
    assert_eq!(
        application.read_view().batch().version(),
        terminal.batch().version()
    );
    // All live Finding sources are unavailable; retained originals stay exact.
    let unavailable = root.join("held-finding-authority-unavailable");
    fs::rename(root.join(".keelume"), &unavailable).unwrap();
    assert_eq!(
        complete_finding_context
            .finding_sections_output(complete_finding_context.context_digest(), &[String::new()])
            .unwrap(),
        complete_finding_originals,
    );
    fs::rename(&unavailable, root.join(".keelume")).unwrap();
    fs::write(&original_path, original_bytes).unwrap();
    assert_eq!(
        runtime_bytes(),
        before_reads,
        "active reads changed runtime"
    );
    // Human Attempt origins remain lawful even after the ordinary lifecycle
    // has ended; the original owner, not the selector, decides this policy.
    let human = finding_request("F-HUMAN-TERMINAL", "human-observer", "human");
    let input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "kind":"finding_record_preparation","operation_id":human["operation_id"],"actor_reference":human["actor_reference"],
        "subject":{"mode":"attempt","attempt_id":"A1","record_root":human["origin"]["attempt_record_root"]},
        "finding_id":human["finding_id"],"origin_role":"human","category":human["category"],"acceptance_ids":human["acceptance_ids"],
        "source_reference":human["source_reference"],"source_excerpt":human["source_excerpt"],
        "source_digest":null,"summary":human["summary"]});
    let prepared =
        crate::finding::api::record_prepare_json(fixture.roots(), &Fixture::bytes(&input)).unwrap();
    assert_eq!(prepared.as_json()["request"], human);
    crate::finding::api::record_current_json(
        fixture.roots(),
        &Fixture::bytes(&prepared.as_json()["request"]),
    )
    .unwrap();
}

// A changed Finding cut can fail active eligibility before digest comparison.
// This separate real lifecycle ends at that refusal; no synthetic invalidation
// or lease reissue is added merely to continue the unrelated progress witness.
#[test]
fn new_generation_finding_sections_preserve_eligibility_rejection() {
    use crate::work_package_spec::live_candidate_contract::Fixture;
    use keelume_engine::attempt::live::AttemptCurrentCutV1;

    let fixture = Fixture::with_plan(planning::with_responsibilities(
        review::plan_with_work_packages(1, None, Vec::new()),
    ));
    let operation_epoch =
        crate::project::status(fixture.roots()).unwrap().as_json()["operation_epoch"]
            .as_u64()
            .unwrap();
    let mut draft = fixture.next_work_package(false);
    draft["candidate"]["workset_policy"] = json!({
        "version":1,"profile":"none","effective_rules":[],
        "canonical_projection":"verified-authority-v1"
    });
    fixture.work_package("save", &draft).unwrap();
    fixture
        .work_package("freeze", &fixture.next_work_package(true))
        .unwrap();
    fixture.pass_work_package_reviews_for(&review::work_package_id(0));
    fixture
        .work_package(
            "approve",
            &fixture.work_package_approval(
                "human",
                fixture.human_work_package_decision("human", "direct", json!([])),
            ),
        )
        .unwrap();
    let root = fixture.root.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/work_package-0.rs"), b"// original\n").unwrap();
    planning::git(root, &["add", "--", ".keelume", "src/work_package-0.rs"]);
    planning::git(
        root,
        &["commit", "-qm", "Save actual Approved prerequisite"],
    );

    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let expected = AttemptCurrentCutV1::from_roots(
        cut.view.source.profile(),
        cut.view.source.cut().last_sequence,
        cut.view.source.cut().last_digest.clone().unwrap(),
        &owners.roots(),
    )
    .unwrap();
    let start = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,
        "operation_epoch":operation_epoch,"action":"start","project_id":"PROJECT",
        "generation_id":cut.store.generation_id(),"operation_id":fixture.operation(),
        "attempt_id":"A-BLOCKED","work_package_spec_ref":owners.work_package.latest(&review::work_package_id(0)).unwrap().reference(),
        "actor_reference":"worker-a","implementer_reference":"worker-a","expected":expected,
        "workspace_binding":cut.authority.binding(),"expected_delivery_base":cut.authority.binding().base_commit,
        "continue_from":null,"statement":"Start the actual qualified fixture WorkPackage","implementation_successor_from":null});
    drop(cut);
    crate::attempt::mutation::execute_current_json(
        fixture.roots(),
        "start",
        &Fixture::bytes(&start),
    )
    .unwrap();
    assert!(acquire_snapshot(&fixture.roots()).unwrap().lease.is_some());

    let request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "generation_id":start["generation_id"],"project_id":"PROJECT",
        "actor_reference":"worker-a","attempt_id":"A-BLOCKED",
        "mode":"active","role":"implementer","projection":"overview"});
    let demand = crate::context::ContextRequestV1::from_json_v1(
        crate::context::ContextActionV1::Section,
        &Fixture::bytes(&request),
    )
    .unwrap()
    .read_demand()
    .unwrap();
    let mut application = crate::application::Application::open(fixture.roots(), demand).unwrap();
    let held = application.read_view();
    let context = held.batch().execution_context().unwrap();
    let overview = context.overview_output();
    let originals = context
        .finding_sections_output(context.context_digest(), &[String::new()])
        .unwrap();
    let bound = overview["finding_index"]["sections_request"].clone();

    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let record = owners
        .attempt
        .record(&keelume_model::AttemptId::new("A-BLOCKED").unwrap())
        .unwrap();
    let qualification = owners
        .work_package
        .qualified_approval(&owners.planning, record.work_package_id())
        .unwrap()
        .unwrap();
    let blocking = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "operation_epoch":operation_epoch,"generation_id":start["generation_id"],
        "project_id":"PROJECT","operation_id":fixture.operation(),"actor_reference":"worker-a",
        "work_package_id":record.work_package_id(),"finding_id":"F-BLOCKING",
        "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
        "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
        "work_package_qualification_root":qualification.qualification_root(),
        "origin":{"attempt_id":record.id(),"attempt_record_root":record.root(),
            "binding_root":record.binding_root(),"candidate_root":record.candidate_root()},
        "origin_role":"implementer","category":"plan_error","acceptance_ids":[],
        "source_reference":"fixture://finding-read-eligibility",
        "source_excerpt":"A real Plan-error Finding disqualifies active execution.",
        "source_digest":null,"summary":"Repair the Plan before active execution"});
    drop(cut);
    let recorded =
        crate::finding::api::record_current_json(fixture.roots(), &Fixture::bytes(&blocking))
            .unwrap_err();
    assert_eq!(recorded.code(), "upstream_authority");
    assert_eq!(
        json!(
            recorded
                .committed_response()
                .expect("Finding committed before runtime refusal")
        )["publication"],
        "recovery_required",
    );
    assert_eq!(
        acquire_snapshot(&fixture.roots()).err().unwrap().code(),
        "context_revoked",
    );
    // The record mutation caused revocation. Only subsequent reads are compared.
    let observed = || {
        let (barrier, bundle) = runtime_paths(root);
        (
            fs::read(barrier).unwrap(),
            fs::read(bundle).unwrap(),
            fixture.cut().view.source.cut().last_sequence,
            planning::head(root),
        )
    };
    let before_reads = observed();
    let fresh = read_execution_section(fixture.roots(), &bound).unwrap_err();
    assert_eq!(fresh.code(), "upstream_authority");
    assert!(
        fresh
            .detail()
            .contains("Finding facts block the current action"),
        "{fresh:?}"
    );
    let refresh = application.refresh(&held).err().unwrap();
    assert_eq!(refresh.code(), "upstream_authority");
    assert_eq!(
        application.read_view().batch().version(),
        held.batch().version()
    );
    assert_eq!(context.overview_output(), overview);
    assert_eq!(
        context
            .finding_sections_output(context.context_digest(), &[String::new()])
            .unwrap(),
        originals,
    );
    assert_eq!(
        observed(),
        before_reads,
        "Finding reads changed authority, Git or runtime"
    );
}

/// One real selection/continuation chain. In particular, the newest Approved
/// WorkPackage on B must not replace P's older carried proof when Q is selected.
#[test]
fn new_generation_cross_plan_qualification_findings_and_continuation() {
    use crate::work_package_spec::live_candidate_contract::Fixture;
    use keelume_engine::attempt::live::AttemptCurrentCutV1;
    use keelume_engine::work_package_spec::live::WorkPackageQualificationKindV1;

    let mut p = review::plan_with_work_packages(2, None, Vec::new());
    p.execution_dependencies.clear();
    // Both WorkPackages may be prepared for the first time. Approval of the upstream
    // is not Accepted and must still be insufficient for the downstream Start.
    p.selected_frontier = vec![review::work_package_id(0), review::work_package_id(1)];
    let p = planning::with_responsibilities(p);
    let fixture = Fixture::with_plan(p.clone());
    // This fixture does not retire operations; retain its public epoch observation.
    let operation_epoch =
        crate::project::status(fixture.roots()).unwrap().as_json()["operation_epoch"]
            .as_u64()
            .unwrap();
    let task0 = review::work_package_id(0);
    let task1 = review::work_package_id(1);
    let approve = |work_package: &keelume_model::WorkPackageId| {
        fixture
            .work_package("freeze", &fixture.next_work_package_for(work_package, true))
            .unwrap();
        fixture.pass_work_package_reviews_for(work_package);
        fixture
            .work_package(
                "approve",
                &fixture.work_package_approval_for(
                    work_package,
                    "human",
                    fixture.human_work_package_decision("human", "direct", Value::Null),
                ),
            )
            .unwrap()
    };
    let mut draft = fixture.next_work_package(false);
    draft["candidate"]["workset_policy"] = json!({"version":1,"profile":"none",
        "effective_rules":[],"canonical_projection":"verified-authority-v1"});
    fixture.work_package("save", &draft).unwrap();
    let original_approval = approve(&task0)["receipt"]["candidate_ref"].clone();
    let root = fixture.root.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/work_package-0.rs"), b"// original\n").unwrap();
    planning::git(root, &["add", "--", ".keelume", "src/work_package-0.rs"]);
    planning::git(
        root,
        &["commit", "-qm", "Save real cross-Plan prerequisites"],
    );
    let expected = |cut: &crate::planning::service::CurrentPlanSourceV2| {
        AttemptCurrentCutV1::from_roots(
            cut.view.source.profile(),
            cut.view.source.cut().last_sequence,
            cut.view.source.cut().last_digest.clone().unwrap(),
            &cut.view.initialized().unwrap().roots(),
        )
        .unwrap()
    };
    let start_request = |id: &str, predecessor: Value| {
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let qualified = owners
            .work_package
            .qualified_approval(&owners.planning, &task0)
            .unwrap()
            .unwrap();
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"operation_epoch":operation_epoch,"action":"start",
            "generation_id":cut.store.generation_id(),"project_id":"PROJECT","operation_id":fixture.operation(),
            "attempt_id":id,"work_package_spec_ref":qualified.approved_ref(),"actor_reference":"worker-a",
            "implementer_reference":"worker-a","expected":expected(&cut),"workspace_binding":cut.authority.binding(),
            "expected_delivery_base":cut.authority.binding().base_commit,"continue_from":predecessor,
            "statement":"Implement the actual currently qualified WorkPackage","implementation_successor_from":null})
    };
    let mutate = |action: &str, request: &Value| {
        crate::attempt::mutation::execute_current_json(
            fixture.roots(),
            action,
            &Fixture::bytes(request),
        )
    };
    let start = start_request("A1", Value::Null);
    mutate("start", &start).unwrap();
    let id = keelume_model::AttemptId::new("A1").unwrap();
    let original_record = fixture
        .cut()
        .view
        .initialized()
        .unwrap()
        .attempt
        .record(&id)
        .unwrap()
        .as_json();
    let initial_lease = acquire_snapshot(&fixture.roots()).unwrap().lease.unwrap();
    let runtime_bytes = || {
        let (barrier, bundle) = runtime_paths(root);
        (fs::read(barrier).unwrap(), fs::read(bundle).unwrap())
    };
    let capsule = |id: &str| {
        let request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "generation_id":start["generation_id"],"project_id":"PROJECT","actor_reference":"worker-a",
            "attempt_id":id,"mode":"active","role":"implementer"});
        crate::context::execute(
            fixture.roots(),
            crate::context::ContextRequestV1::from_json_v1(
                crate::context::ContextActionV1::Capsule,
                &Fixture::bytes(&request),
            )
            .unwrap(),
        )
    };
    let issue = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "generation_id":start["generation_id"],"project_id":"PROJECT","actor_reference":"worker-a",
        "attempt_id":"A1","ttl_ms":300_000});
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let record = owners.attempt.record(&id).unwrap();
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, &task0)
        .unwrap()
        .unwrap();
    let finding = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"operation_epoch":operation_epoch,
        "generation_id":start["generation_id"],"project_id":"PROJECT","operation_id":fixture.operation(),
        "actor_reference":"worker-a","work_package_id":task0,"finding_id":"F-CROSS-PLAN",
        "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
        "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
        "work_package_qualification_root":qualified.qualification_root(),"origin_role":"implementer",
        "origin":{"attempt_id":"A1","attempt_record_root":record.root(),"binding_root":record.binding_root(),
            "candidate_root":record.candidate_root()},"category":"optimization","acceptance_ids":[],
        "source_reference":"fixture://cross-plan","source_excerpt":"Keep this observation across selection and continuation",
        "source_digest":null,"summary":"Nonblocking Finding remains applicable across legitimate selections"});
    drop(cut);
    crate::finding::api::record_current_json(fixture.roots(), &Fixture::bytes(&finding)).unwrap();
    let finding_facts = |attempt: &keelume_model::AttemptId| {
        let mut cut = fixture.cut();
        let owners = cut.view.initialized().unwrap().clone();
        let qualified = owners
            .work_package
            .qualified_approval(&owners.planning, &task0)
            .unwrap()
            .unwrap();
        let original = cut
            .view
            .acquire_qualified_work_package_approval_original(&cut.store, &qualified)
            .unwrap();
        json!(
            owners
                .finding
                .attempt_facts(
                    cut.view.source.profile(),
                    &owners.planning,
                    &qualified,
                    &original,
                    &owners.attempt,
                    Some(attempt)
                )
                .unwrap()
        )
    };
    let original_finding = finding_facts(&id)["applicable"].clone();
    assert_eq!(original_finding[0]["finding_id"], "F-CROSS-PLAN");
    let mut q = p.clone();
    q.id = keelume_model::PlanId::new("Q").unwrap();
    fixture.publish_distinct_plan(&q);
    for plan in ["Q", "P"] {
        fixture.decide_named_plan(plan, 3, true);
        let observed = capsule("A1").unwrap();
        assert_eq!(observed.as_json()["capsule"]["plan_ref"]["plan_id"], plan);
        assert_eq!(
            observed.as_json()["capsule"]["work_package_spec_ref"],
            original_approval
        );
        assert_eq!(
            observed.as_json()["capsule"]["binding_root"],
            original_record["binding"]["root"]
        );
        assert_eq!(finding_facts(&id)["applicable"], original_finding);
        let lease = acquire_snapshot(&fixture.roots()).unwrap().lease.unwrap();
        assert_eq!(lease.issued_at_ms(), initial_lease.issued_at_ms());
        assert_eq!(lease.expires_at_ms(), initial_lease.expires_at_ms());
    }

    let mut b = json!(&p);
    b["id"] = json!("B");
    b["execution_dependencies"] = json!([{"upstream_work_package_id":task1,"downstream_work_package_id":task0,
        "intent":"WorkPackage0 requires the actual Accepted delivery of WorkPackage1"}]);
    b["responsibility_contract"]["definitions"][0]["source_refs"]
        .as_array_mut()
        .unwrap()
        .push(json!({"kind":"dependency","upstream_work_package_id":task1,"downstream_work_package_id":task0}));
    fixture.publish_distinct_plan(
        &keelume_model::PlanRevision::from_json_v1(&Fixture::bytes(&b)).unwrap(),
    );
    let selected = fixture.try_decide_named_plan("B", 3, true).unwrap_err();
    assert_eq!(
        json!(
            selected
                .committed_response()
                .expect("selection committed before publication")
        )["publication"],
        "recovery_required"
    );
    assert_eq!(
        fixture
            .cut()
            .view
            .initialized()
            .unwrap()
            .planning
            .selection()
            .unwrap()
            .selected_plan()
            .plan_id
            .as_str(),
        "B"
    );
    assert_eq!(
        acquire_snapshot(&fixture.roots())
            .err()
            .expect("selection revoked the now-ineligible runtime")
            .code(),
        "context_revoked"
    );
    let denied_bytes = runtime_bytes();
    let denied_sequence = fixture.cut().view.source.cut().last_sequence;
    assert!(capsule("A1").is_err());
    assert!(crate::workspace_edit::issue_lease(fixture.roots(), &Fixture::bytes(&issue)).is_err());
    assert_eq!(runtime_bytes(), denied_bytes);
    assert_eq!(
        fixture.cut().view.source.cut().last_sequence,
        denied_sequence
    );

    // Approve the true new WorkPackage under B and its upstream. Neither approval
    // creates Accepted; the Start rejection must reach Attempt's owner lookup.
    let mut newer = fixture.next_work_package(false);
    let preparation = fixture
        .work_package("preparation-context", &fixture.work_package_selector(false))
        .unwrap();
    let sources = preparation["facts"]["required_sources"].as_array().unwrap();
    newer["candidate"]["behavior_contract"]["scenarios"][0]["basis"] = json!(
        sources
            .iter()
            .map(|source| json!({"kind":"plan_source","source_id":source["id"]}))
            .collect::<Vec<_>>()
    );
    newer["candidate"]["behavior_contract"]["sources"] = json!(sources.iter()
        .map(|source| json!({"source_id":source["id"],"applicability":{"kind":"applicable","scenario_ids":["S1"]}}))
        .collect::<Vec<_>>());
    newer["milestone_bindings"] = json!(
        preparation["facts"]["formal_context"]["responsibilities"]["definitions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|definition| json!({"definition_id":definition["id"],"verification_ids":["V-1"]}))
            .collect::<Vec<_>>()
    );
    fixture.work_package("save", &newer).unwrap();
    let latest_approval = approve(&task0)["receipt"]["candidate_ref"].clone();
    fixture
        .work_package("save", &fixture.next_work_package_for(&task1, false))
        .unwrap();
    approve(&task1);
    {
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let upstream = owners
            .work_package
            .qualified_approval(&owners.planning, &task1)
            .unwrap()
            .unwrap();
        assert!(
            owners
                .attempt
                .accepted_record(upstream.approved_ref())
                .is_none()
        );
    }
    let before = (
        runtime_bytes(),
        fixture.cut().view.source.cut().last_sequence,
    );
    let rejected = mutate("start", &start_request("A-NEEDS-UPSTREAM", Value::Null)).unwrap_err();
    assert_eq!(rejected.code(), "dependency_not_accepted", "{rejected:?}");
    assert!(
        rejected.detail().contains("no Accepted Attempt"),
        "{rejected:?}"
    );
    assert!(rejected.committed_response().is_none());
    assert_eq!(
        (
            runtime_bytes(),
            fixture.cut().view.source.cut().last_sequence
        ),
        before
    );

    for (plan, kind) in [
        ("P", WorkPackageQualificationKindV1::DirectApproved),
        ("Q", WorkPackageQualificationKindV1::CarriedUnchanged),
    ] {
        fixture.decide_named_plan(plan, 3, true);
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let qualified = owners
            .work_package
            .qualified_approval(&owners.planning, &task0)
            .unwrap()
            .unwrap();
        assert_eq!(qualified.kind(), kind);
        assert_eq!(json!(qualified.approved_ref()), original_approval);
        assert_eq!(
            json!(
                owners
                    .work_package
                    .latest_approved(&task0)
                    .unwrap()
                    .reference()
            ),
            latest_approval
        );
        assert_ne!(original_approval, latest_approval);
        assert!(
            qualified
                .required_upstream_work_package_ids()
                .unwrap()
                .is_empty()
        );
        drop(cut);
        let before = runtime_bytes();
        let reading = capsule("A1").unwrap();
        assert_eq!(
            reading.as_json()["capsule"]["work_package_spec_ref"],
            original_approval
        );
        let handoff = crate::context::execute(
            fixture.roots(),
            crate::context::ContextRequestV1::from_json_v1(
                crate::context::ContextActionV1::ExecutionHandoff,
                &Fixture::bytes(&reading.as_json()["execution_handoff_request"]),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            handoff.as_json()["selected_plan"]["reference"]["plan_id"],
            plan
        );
        assert_eq!(
            handoff.as_json()["approved_work_package"]["reference"],
            original_approval
        );
        assert_eq!(
            handoff.as_json()["approved_work_package"]["origin_plan_ref"]["plan_id"],
            "P"
        );
        assert_eq!(
            handoff.as_json()["approved_work_package"]["declaration"]["revision"],
            original_approval["revision"]
        );
        assert_ne!(
            handoff.as_json()["approved_work_package"]["reference"],
            latest_approval
        );
        assert_execution_sections(fixture.roots(), reading.as_json(), handoff.as_json());
        assert_eq!(finding_facts(&id)["applicable"], original_finding);
        assert_eq!(
            runtime_bytes(),
            before,
            "read republished the revoked lease"
        );
        assert!(
            acquire_snapshot(&fixture.roots()).unwrap().lease.is_none(),
            "selection minted a lease"
        );
    }
    crate::workspace_edit::issue_lease(fixture.roots(), &Fixture::bytes(&issue)).unwrap();
    let reissued = acquire_snapshot(&fixture.roots()).unwrap().lease.unwrap();
    assert!(reissued.issued_at_ms() > initial_lease.issued_at_ms());
    assert_eq!(reissued.expires_at_ms() - reissued.issued_at_ms(), 300_000);
    let progress = |id: &str, action: &str| {
        let cut = fixture.cut();
        let attempt = keelume_model::AttemptId::new(id).unwrap();
        let record = cut
            .view
            .initialized()
            .unwrap()
            .attempt
            .record(&attempt)
            .unwrap();
        let mut request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"operation_epoch":operation_epoch,"action":action,
            "project_id":"PROJECT","generation_id":start["generation_id"],"operation_id":fixture.operation(),
            "attempt_id":id,"actor_reference":"worker-a","expected":expected(&cut),
            "expected_record_root":record.root(),"expected_binding_root":record.binding_root(),
            "workspace_binding":cut.authority.binding()});
        if action == "checkpoint" {
            request["summary"] = json!("Preserve progress under Q using P's original approval");
            request["unfinished_responsibilities"] = json!(["Complete independent review"]);
            request["evidence_limits"] = json!(["Not Accepted"]);
            request["contributions"] = json!([{"declared_reference":"contributor-b","role":"contributor",
                "source_operation_epoch":request["operation_epoch"],"source_operation_id":request["operation_id"],"target":{"kind":"attempt","attempt_id":id}}]);
        } else {
            request["statement"] = json!("Submit the unchanged cumulative responsibility");
        }
        request
    };
    fs::write(
        root.join("src/work_package-0.rs"),
        b"// cumulative cross-Plan work\n",
    )
    .unwrap();
    let checkpoint = progress("A1", "checkpoint");
    mutate("checkpoint", &checkpoint).unwrap();
    let lease = acquire_snapshot(&fixture.roots()).unwrap().lease.unwrap();
    assert_eq!(lease.expires_at_ms(), reissued.expires_at_ms());
    planning::git(root, &["add", "--", "src/work_package-0.rs"]);
    planning::git(root, &["commit", "-qm", "Save cumulative cross-Plan work"]);
    let cut = fixture.cut();
    let record = cut.view.initialized().unwrap().attempt.record(&id).unwrap();
    let abort = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"operation_epoch":operation_epoch,"action":"abort",
        "project_id":"PROJECT","generation_id":start["generation_id"],"operation_id":fixture.operation(),
        "attempt_id":"A1","actor_reference":"worker-a","expected":expected(&cut),
        "expected_record_root":record.root(),"mode":"normal","reason":"Continue the retained work after switching back to P"});
    drop(cut);
    let abort_input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"attempt_operation_preparation",
        "operation_id":abort["operation_id"],"actor_reference":abort["actor_reference"],
        "intent":{"action":"abort","subject":{"attempt_id":"A1","record_root":abort["expected_record_root"]},"reason":abort["reason"]}});
    let absent = OpenRequest {
        canonical_root: root.to_owned(),
        implementation_root: root.join("absent-preparation-workspace"),
    };
    assert!(
        crate::attempt::mutation::operation_prepare(absent, "abort", &Fixture::bytes(&abort_input))
            .is_err(),
        "normal Abort preparation silently fell back to canonical-only recovery"
    );
    let prepared = crate::attempt::mutation::operation_prepare(
        fixture.roots(),
        "abort",
        &Fixture::bytes(&abort_input),
    )
    .unwrap();
    assert_eq!(prepared.as_json()["request"], abort);
    let abort = prepared.as_json()["request"].clone();
    mutate("abort", &abort).unwrap();
    let previous = fixture
        .cut()
        .view
        .initialized()
        .unwrap()
        .attempt
        .record(&id)
        .unwrap()
        .as_json();
    fixture.decide_named_plan("P", 3, true);
    let mut continuation = start_request(
        "A2",
        json!({"predecessor_id":"A1","predecessor_record_root":previous["record_root"]}),
    );
    continuation["expected_delivery_base"] = start["expected_delivery_base"].clone();
    mutate("start", &continuation).unwrap();
    let id2 = keelume_model::AttemptId::new("A2").unwrap();
    let current = fixture
        .cut()
        .view
        .initialized()
        .unwrap()
        .attempt
        .record(&id2)
        .unwrap()
        .as_json();
    assert_eq!(current["delivery_base"], original_record["delivery_base"]);
    assert_eq!(current["baseline_root"], original_record["baseline_root"]);
    assert_eq!(current["lineage_attempt_ids"], json!(["A1", "A2"]));
    assert!(
        current["participant_basis"]["participants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["declared_reference"] == "contributor-b")
    );
    let inherited = capsule("A2").unwrap();
    assert_eq!(
        inherited.as_json()["capsule"]["checkpoint"]["operation_id"],
        checkpoint["operation_id"]
    );
    assert_eq!(
        inherited.as_json()["capsule"]["checkpoint"]["evidence_limits"],
        checkpoint["evidence_limits"]
    );
    assert_eq!(finding_facts(&id2)["applicable"], original_finding);
    mutate("submit", &progress("A2", "submit")).unwrap();
    let cut = fixture.cut();
    let record = cut
        .view
        .initialized()
        .unwrap()
        .attempt
        .record(&id2)
        .unwrap();
    assert_eq!(record.state(), AttemptState::ReviewPending);
    assert!(record.candidate_root().is_some());
    assert_eq!(
        json!(record.original_delivery_base()),
        start["expected_delivery_base"]
    );
    assert_eq!(finding_facts(&id2)["applicable"], original_finding);
    assert!(acquire_snapshot(&fixture.roots()).unwrap().lease.is_none());
    // Reviewer-origin observations require the real fixed ReviewPending
    // candidate; they cannot be invented while the implementer is still active.
    let owners = cut.view.initialized().unwrap();
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, &task0)
        .unwrap()
        .unwrap();
    let mut reviewed = finding.clone();
    reviewed["operation_id"] = json!(fixture.operation());
    reviewed["finding_id"] = json!("F-REVIEWED");
    reviewed["actor_reference"] = json!("independent-reviewer");
    reviewed["origin_role"] = json!("reviewer");
    reviewed["expected_planning_root"] = json!(owners.planning.root());
    reviewed["expected_work_package_root"] = json!(owners.work_package.root());
    reviewed["expected_attempt_root"] = json!(owners.attempt.root());
    reviewed["expected_finding_root"] = json!(owners.finding.root());
    reviewed["work_package_qualification_root"] = json!(qualified.qualification_root());
    reviewed["origin"] = json!({"attempt_id":"A2","attempt_record_root":record.root(),
        "binding_root":record.binding_root(),"candidate_root":record.candidate_root()});
    drop(cut);
    crate::finding::api::record_current_json(fixture.roots(), &Fixture::bytes(&reviewed)).unwrap();
    let both = finding_facts(&id2)["applicable"].clone();
    assert_eq!(both.as_array().unwrap().len(), 2);
    assert!(
        both.as_array()
            .unwrap()
            .iter()
            .any(|row| row["finding_id"] == "F-REVIEWED")
    );
    fixture.decide_named_plan("Q", 3, true);
    assert_eq!(finding_facts(&id2)["applicable"], both);
    assert!(acquire_snapshot(&fixture.roots()).unwrap().lease.is_none());
}

// These live publication witnesses need a qualified current WorkPackage. Historical
// absent-contract fixtures remain in their dedicated replay/receipt families.
struct NgRuntimeFixture {
    _root: tempfile::TempDir,
    roots: OpenRequest,
    store: Store,
    authority: WorkspaceAuthority,
    init: Value,
}

fn ng_runtime_fixture(seed: u8) -> NgRuntimeFixture {
    let root = tempfile::tempdir().unwrap();
    planning::git(root.path(), &["init", "-q"]);
    planning::git(
        root.path(),
        &[
            "-c",
            "user.name=NG runtime",
            "-c",
            "user.email=runtime@example.invalid",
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
    let init = json!({
        "protocol":"keelume/1", "schema_version":2, "generation_id":null, "operation_epoch":null,
        "project":{"schema_version":1,"id":"P","name":"Runtime P"},
        "operation_id":format!("sha256:{seed:064x}"),
        "actor_reference":"declared/initializer", "markdown_body":"# P\n", "provenance":[],
    });
    let request =
        crate::project_bootstrap::BootstrapRequest::from_json(&serde_json::to_vec(&init).unwrap())
            .unwrap();
    crate::project_bootstrap::initialize(roots.clone(), request).unwrap();
    let (store, _) = Store::open_current_v2(
        keelume_store::StoreRoot::new(root.path().to_owned()),
        &crate::read_view::acquisition::current_profile(),
    )
    .unwrap();
    let authority =
        crate::binding::bind(keelume_model::ProjectId::new("P").unwrap(), &roots).unwrap();
    NgRuntimeFixture {
        _root: root,
        roots,
        store,
        authority,
        init,
    }
}

fn ng_runtime_tree(root: &Path) -> std::collections::BTreeMap<PathBuf, (u32, Vec<u8>)> {
    use std::os::unix::fs::PermissionsExt;
    fn walk(
        root: &Path,
        path: &Path,
        out: &mut std::collections::BTreeMap<PathBuf, (u32, Vec<u8>)>,
    ) {
        let metadata = fs::symlink_metadata(path).unwrap();
        let bytes = if metadata.file_type().is_symlink() {
            fs::read_link(path)
                .unwrap()
                .as_os_str()
                .as_encoded_bytes()
                .to_vec()
        } else if metadata.is_file() {
            fs::read(path).unwrap()
        } else {
            Vec::new()
        };
        out.insert(
            path.strip_prefix(root).unwrap().to_owned(),
            (metadata.permissions().mode(), bytes),
        );
        if metadata.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                walk(root, &entry.unwrap().path(), out);
            }
        }
    }
    let mut result = std::collections::BTreeMap::new();
    walk(root, root, &mut result);
    result
}

fn ng_publish_revoked(fixture: &NgRuntimeFixture) {
    let writer = fixture
        .store
        .acquire_current_writer_v2(&crate::read_view::acquisition::current_profile())
        .unwrap();
    let revoked = revoke_before_owner(&fixture.store, &fixture.authority).unwrap();
    assert_eq!(
        revoked.context().generation_id(),
        fixture.store.generation_id()
    );
    assert_eq!(
        publish_after_owner(&fixture.store, &fixture.authority, revoked).unwrap(),
        RuntimePublication::NotNeeded {
            reason: RuntimeNotNeeded::NoActiveAttempt
        }
    );
    drop(writer);
}

fn ng_active_pair(
    fixture: &NgRuntimeFixture,
    revoked: &HookContextReceiptV1,
    issued: i64,
    ttl: u64,
) -> (HookContextReceiptV1, ExecutionLeaseV1) {
    use keelume_engine::{RuntimeAttemptLeaseFactsV1, RuntimeContextFactsV1};
    let source = runtime_generation(&fixture.store).unwrap();
    let current = crate::project_bootstrap::read::acquire(&fixture.store).unwrap();
    let attempt_root = current.initialized().unwrap().attempt.root().clone();
    let digest = keelume_model::Sha256Digest::new(format!("sha256:{}", "a".repeat(64))).unwrap();
    let actor = keelume_model::DeclaredRef::new("declared/implementer").unwrap();
    let attempt = keelume_model::AttemptId::new("SYNTHETIC-RUNTIME").unwrap();
    let context_facts = RuntimeContextFactsV1 {
        source: source.clone(),
        actor_reference: actor.clone(),
        role: ExecutionRoleV1::Implementer,
        capsule_digest: digest.clone(),
        attempt_id: attempt.clone(),
        attempt_state: AttemptState::InProgress,
        active_root: digest.clone(),
        attempt_state_root: Some(attempt_root),
        attempt_record_root: Some(digest.clone()),
        workspace_receipt_root: digest.clone(),
        action_actor_reference: actor.clone(),
        action_context_digest: digest.clone(),
        actions: vec![keelume_model::AllowedAction {
            kind: keelume_model::AllowedActionKind::CheckpointAttempt,
            subject: keelume_model::ObjectRef::Attempt {
                attempt_id: attempt.clone(),
            },
        }],
        selected_plan_current: true,
        work_package_spec_current: true,
        workspace_identity_current: true,
    };
    let owner = RuntimeAttemptLeaseFactsV1 {
        source: source.clone(),
        attempt_id: attempt,
        state: AttemptState::InProgress,
        implementer_reference: actor,
        record_root: digest.clone(),
        workspace_receipt_root: digest,
        allowed_paths: vec![keelume_model::RepoRelativePath::new("src").unwrap()],
    };
    let context = LeaseService::current_from_facts(revoked, &context_facts, &owner).unwrap();
    let lease = LeaseService::issue_from_facts_at(
        &source,
        &context_facts,
        &context,
        &owner,
        &fixture.authority.binding().head,
        ttl,
        issued,
    )
    .unwrap();
    (context, lease)
}

// Test-owned physical data for an unsupported owner route. Store accepts only
// the common current envelope; App must not mistake it for another Bootstrap.
fn ng_append_unsupported_current_suffix(
    store: &Store,
    writer: &mut keelume_store::lock::WriterLease,
) {
    use keelume_model::canonical::CanonicalPayload;
    use keelume_model::current::{
        BeforeRoots, CurrentEventPayload, OwnerDelta, profile::CurrentOwner,
    };
    let source = store
        .acquire_current_v2(&crate::read_view::acquisition::current_profile())
        .unwrap();
    let roots = source.roots().to_vec();
    let payload = CurrentEventPayload {
        payload_version: 3,
        profile: crate::read_view::acquisition::current_profile(),
        operation_address: keelume_model::event::OperationAddress::Public(
            keelume_model::event::OperationKey {
                generation_id: store.generation_id().clone(),
                // Both source fixtures retain the initial operation epoch.
                operation_epoch: keelume_model::OperationEpoch::INITIAL,
                operation_id: keelume_model::Sha256Digest::new(format!(
                    "sha256:{}",
                    "3".repeat(64)
                ))
                .unwrap(),
            },
        ),
        route: keelume_model::ValidatedText::new("fixture.unsupported_owner").unwrap(),
        request_fingerprint: keelume_model::Sha256Digest::new(format!("sha256:{}", "3".repeat(64)))
            .unwrap(),
        before_roots: BeforeRoots::Initialized(roots.clone()),
        after_roots: roots,
        deltas: vec![OwnerDelta {
            owner: CurrentOwner::Bootstrap,
            delta_version: 3,
            payload: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
        }],
        first_result: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
    };
    let (_, is_new, locator) = store
        .append_current_v2(
            writer,
            &source,
            keelume_store::ledger::EventDraft {
                protocol: keelume_model::NG_PROTOCOL.to_owned(),
                generation_id: store.generation_id().clone(),
                operation_id: payload.request_fingerprint.clone(),
                actor: keelume_model::DeclaredRef::new("unmigrated/fixture").unwrap(),
                action: keelume_model::ValidatedText::new("fixture.unsupported_owner").unwrap(),
                subjects: vec![],
                artifacts: vec![],
                payload: payload.to_payload().unwrap(),
            },
            None,
        )
        .unwrap()
        .into_parts();
    assert!(is_new);
    locator.unwrap();
    let changed = store
        .acquire_current_v2(&crate::read_view::acquisition::current_profile())
        .unwrap();
    assert_eq!(changed.cut().last_sequence, source.cut().last_sequence + 1);
    assert_ne!(changed.cut(), source.cut());
}

// Bypass no production gate: this writes explicitly synthetic test fixture
// bytes, checks the decoder, and establishes only common guard/expiry behavior.
// It does not demonstrate an active publisher or a delivered Attempt owner.
fn ng_install_synthetic_pair(
    fixture: &NgRuntimeFixture,
    context: &HookContextReceiptV1,
    lease: &ExecutionLeaseV1,
) {
    let (_, path) = runtime_paths(&fixture.roots.canonical_root);
    let mut bundle: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    bundle["context"] = serde_json::to_value(context).unwrap();
    bundle["lease"] = serde_json::to_value(lease).unwrap();
    bundle["not_needed"] = Value::Null;
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let decoded = decode_bundle(&bytes).unwrap();
    assert_eq!(&decoded.context, context);
    assert_eq!(decoded.lease.as_ref(), Some(lease));
    fs::write(path, bytes).unwrap();
}

#[test]
fn new_generation_genesis_revoked_publication_contract() {
    let fixture = ng_runtime_fixture(41);
    let profile = crate::read_view::acquisition::current_profile();
    let ledger = ng_runtime_tree(&fixture.roots.canonical_root.join(".keelume/segments-v1"));
    ng_publish_revoked(&fixture);
    let snapshot = acquire_snapshot(&fixture.roots).unwrap();
    assert_eq!(
        snapshot.source.generation_id,
        *fixture.store.generation_id()
    );
    assert_eq!(snapshot.context.state(), HookContextStateV1::Revoked);
    assert!(snapshot.context.attempt_id().is_none());
    assert!(snapshot.lease.is_none());
    let second = acquire_snapshot(&fixture.roots).unwrap();
    assert!(fixture.store.acquire_current_writer_v2(&profile).is_err());
    drop(second);
    drop(snapshot);
    let writer = fixture.store.acquire_current_writer_v2(&profile).unwrap();
    assert!(acquire_snapshot(&fixture.roots).is_err());
    let original_source = fixture.store.acquire_current_v2(&profile).unwrap();
    let fresh_source = fixture.store.acquire_current_v2(&profile).unwrap();
    assert_eq!(original_source.cut(), fresh_source.cut());
    fixture.store.check_current_v2(&original_source).unwrap();
    let revoked = revoke_before_owner(&fixture.store, &fixture.authority).unwrap();
    assert_eq!(
        publish_after_owner(&fixture.store, &fixture.authority, revoked).unwrap(),
        RuntimePublication::NotNeeded {
            reason: RuntimeNotNeeded::NoActiveAttempt
        }
    );
    fixture.store.check_current_v2(&original_source).unwrap();
    drop(writer);
    assert_eq!(
        ng_runtime_tree(&fixture.roots.canonical_root.join(".keelume/segments-v1")),
        ledger
    );
    let before = ng_runtime_tree(&fixture.roots.canonical_root.join(".keelume"));
    let status = crate::project::status(fixture.roots.clone()).unwrap();
    assert_eq!(
        status.as_json()["generation_id"],
        json!(fixture.store.generation_id())
    );
    let request = crate::project_bootstrap::BootstrapRequest::from_json(
        &serde_json::to_vec(&fixture.init).unwrap(),
    )
    .unwrap();
    crate::project_bootstrap::query_operation(fixture.roots.clone(), request).unwrap();
    assert_eq!(
        ng_runtime_tree(&fixture.roots.canonical_root.join(".keelume")),
        before
    );
}

#[test]
fn new_generation_runtime_revocation_captures_only_matching_pair() {
    // Synthetic runtime pair proves capture, not Attempt eligibility or issuance.
    let fixture = ng_runtime_fixture(58);
    ng_publish_revoked(&fixture);
    let profile = crate::read_view::acquisition::current_profile();
    let writer = fixture.store.acquire_current_writer_v2(&profile).unwrap();
    let initial = revoke_before_owner(&fixture.store, &fixture.authority).unwrap();
    let (context, lease) = ng_active_pair(
        &fixture,
        initial.context(),
        current_time_ms().unwrap(),
        300_000,
    );
    let revoked_context = initial.context().clone();
    publish_bundle(
        &fixture.store,
        initial,
        &revoked_context,
        None,
        RuntimePublication::NotNeeded {
            reason: RuntimeNotNeeded::NoActiveAttempt,
        },
    )
    .unwrap();
    ng_install_synthetic_pair(&fixture, &context, &lease);
    let source = crate::project_bootstrap::read::acquire(&fixture.store).unwrap();
    let revoked =
        revoke_current_owner(&fixture.store, &fixture.authority, &writer, &source).unwrap();
    let previous = revoked.previous.as_ref().unwrap();
    assert_eq!(previous.context, context);
    assert_eq!(previous.lease.as_ref(), Some(&lease));
    assert_eq!(
        previous.lease.as_ref().unwrap().issued_at_ms(),
        lease.issued_at_ms()
    );
    assert_eq!(
        previous.lease.as_ref().unwrap().expires_at_ms(),
        lease.expires_at_ms()
    );

    // The old bundle is still on disk, but its token predates the new barrier.
    let next = revoke_current_owner(&fixture.store, &fixture.authority, &writer, &source).unwrap();
    assert_eq!(
        next.previous.as_ref().unwrap().context.state(),
        HookContextStateV1::Revoked
    );
    assert!(next.previous.as_ref().unwrap().lease.is_none());
    drop(writer);
    assert_eq!(
        acquire_snapshot(&fixture.roots).err().unwrap().code(),
        "context_revoked"
    );
}

#[test]
fn new_generation_recovery_abort_revocation_without_implementation() {
    // This is a common-runtime witness, not fabricated Attempt admission.
    let mut fixture = ng_runtime_fixture(55);
    let sibling = tempfile::tempdir().unwrap();
    let implementation = sibling.path().join("implementation");
    planning::git(
        &fixture.roots.canonical_root,
        &[
            "worktree",
            "add",
            "--detach",
            "-q",
            implementation.to_str().unwrap(),
            "HEAD",
        ],
    );
    fixture.roots.implementation_root = implementation.clone();
    fixture.authority =
        crate::binding::bind(keelume_model::ProjectId::new("P").unwrap(), &fixture.roots).unwrap();
    ng_publish_revoked(&fixture);
    let (barrier_path, bundle_path) = runtime_paths(&fixture.roots.canonical_root);
    let bundle = fs::read(&bundle_path).unwrap();
    let ledger = ng_runtime_tree(&fixture.roots.canonical_root.join(".keelume/segments-v1"));
    fs::rename(&implementation, sibling.path().join("unavailable")).unwrap();
    assert!(crate::planning::service::CurrentPlanSourceV2::open(&fixture.roots).is_err());
    let recovery =
        crate::planning::service::CurrentRecoveryAbortSourceV2::open(&fixture.roots.canonical_root)
            .unwrap();
    let profile = crate::read_view::acquisition::current_profile();
    let writer = recovery.store.acquire_current_writer_v2(&profile).unwrap();
    let revoked = revoke_current_recovery_abort(
        &recovery.store,
        &recovery.authority,
        &writer,
        &recovery.view,
    )
    .unwrap();
    confirm_current_recovery_abort(
        &recovery.store,
        &recovery.authority,
        &revoked,
        &recovery.view,
    )
    .unwrap();
    assert_eq!(revoked.context.state(), HookContextStateV1::Revoked);
    assert!(matches!(
        read_barrier(&fixture.roots.canonical_root).unwrap().binding,
        BarrierBinding::CanonicalOnly(_)
    ));
    drop(writer);
    assert_eq!(fs::read(&bundle_path).unwrap(), bundle);
    assert_eq!(
        ng_runtime_tree(&fixture.roots.canonical_root.join(".keelume/segments-v1")),
        ledger
    );
    assert_eq!(
        read_context_guarded(&fixture.roots).unwrap().unwrap(),
        revoked.context
    );
    assert_eq!(
        acquire_snapshot(&fixture.roots).err().unwrap().code(),
        "context_revoked"
    );

    // A newer revocation invalidates the old capability; neither can publish.
    let writer = recovery.store.acquire_current_writer_v2(&profile).unwrap();
    let replacement = revoke_current_recovery_abort(
        &recovery.store,
        &recovery.authority,
        &writer,
        &recovery.view,
    )
    .unwrap();
    assert_eq!(
        confirm_current_recovery_abort(
            &recovery.store,
            &recovery.authority,
            &revoked,
            &recovery.view,
        )
        .unwrap_err()
        .code(),
        "runtime_revocation_mismatch"
    );
    confirm_current_recovery_abort(
        &recovery.store,
        &recovery.authority,
        &replacement,
        &recovery.view,
    )
    .unwrap();
}

#[test]
fn new_generation_recovery_abort_rejects_wrong_writer_and_corrupt_barrier() {
    let fixture = ng_runtime_fixture(56);
    let foreign = ng_runtime_fixture(57);
    ng_publish_revoked(&fixture);
    let recovery =
        crate::planning::service::CurrentRecoveryAbortSourceV2::open(&fixture.roots.canonical_root)
            .unwrap();
    let profile = crate::read_view::acquisition::current_profile();
    let foreign_writer = foreign.store.acquire_current_writer_v2(&profile).unwrap();
    let before = ng_runtime_tree(&fixture.roots.canonical_root.join(".keelume"));
    assert_eq!(
        revoke_current_recovery_abort(
            &recovery.store,
            &recovery.authority,
            &foreign_writer,
            &recovery.view,
        )
        .err()
        .unwrap()
        .code(),
        "writer_lease_mismatch"
    );
    assert_eq!(
        ng_runtime_tree(&fixture.roots.canonical_root.join(".keelume")),
        before
    );
    drop(foreign_writer);

    let (barrier_path, _) = runtime_paths(&fixture.roots.canonical_root);
    fs::write(&barrier_path, b"{").unwrap();
    let writer = recovery.store.acquire_current_writer_v2(&profile).unwrap();
    let before = ng_runtime_tree(&fixture.roots.canonical_root.join(".keelume"));
    assert!(
        revoke_current_recovery_abort(
            &recovery.store,
            &recovery.authority,
            &writer,
            &recovery.view,
        )
        .is_err()
    );
    assert_eq!(
        ng_runtime_tree(&fixture.roots.canonical_root.join(".keelume")),
        before
    );
}

#[test]
fn new_generation_runtime_rejects_foreign_and_corrupt_without_mutation() {
    let first = ng_runtime_fixture(42);
    let foreign = ng_runtime_fixture(43);
    ng_publish_revoked(&first);
    ng_publish_revoked(&foreign);
    let profile = crate::read_view::acquisition::current_profile();
    let original_source = first.store.acquire_current_v2(&profile).unwrap();
    let foreign_source = foreign.store.acquire_current_v2(&profile).unwrap();
    assert_ne!(
        original_source.cut().generation_id,
        foreign_source.cut().generation_id
    );
    let foreign_before = ng_runtime_tree(&foreign.roots.canonical_root.join(".keelume"));
    let paths = runtime_paths(&first.roots.canonical_root);
    let original_barrier = fs::read(&paths.0).unwrap();
    let original_bundle = fs::read(&paths.1).unwrap();
    let foreign_paths = runtime_paths(&foreign.roots.canonical_root);
    let mut barrier: Value = serde_json::from_slice(&fs::read(&foreign_paths.0).unwrap()).unwrap();
    let mut bundle: Value = serde_json::from_slice(&fs::read(&foreign_paths.1).unwrap()).unwrap();
    // Keep the actual first workspace, isolating governance-generation mismatch
    // from the independently retained physical workspace guard.
    let workspace =
        serde_json::to_value(RuntimeWorkspace::from_authority(&first.authority).unwrap()).unwrap();
    barrier["workspace"] = workspace.clone();
    bundle["workspace"] = workspace;
    fs::write(&paths.0, serde_json::to_vec(&barrier).unwrap()).unwrap();
    fs::write(&paths.1, serde_json::to_vec(&bundle).unwrap()).unwrap();
    let before = ng_runtime_tree(&first.roots.canonical_root.join(".keelume"));
    assert_eq!(
        acquire_snapshot(&first.roots).err().unwrap().code(),
        "lease_context_mismatch"
    );
    assert!(read_context_guarded(&first.roots).is_err());
    let writer = first.store.acquire_current_writer_v2(&profile).unwrap();
    assert!(revoke_before_owner(&first.store, &first.authority).is_err());
    drop(writer);
    assert_eq!(
        ng_runtime_tree(&first.roots.canonical_root.join(".keelume")),
        before
    );
    fs::write(&paths.0, &original_barrier).unwrap();
    fs::write(&paths.1, &original_bundle).unwrap();

    // Isolate the physical workspace check while retaining the current generation.
    let mut wrong_workspace: Value = serde_json::from_slice(&original_barrier).unwrap();
    let inode = wrong_workspace["workspace"]["implementation"]["inode"]
        .as_u64()
        .unwrap();
    wrong_workspace["workspace"]["implementation"]["inode"] = json!(inode.checked_add(1).unwrap());
    fs::write(&paths.0, serde_json::to_vec(&wrong_workspace).unwrap()).unwrap();
    let before = ng_runtime_tree(&first.roots.canonical_root.join(".keelume"));
    assert_eq!(
        acquire_snapshot(&first.roots).err().unwrap().code(),
        "runtime_workspace_mismatch"
    );
    let writer = first.store.acquire_current_writer_v2(&profile).unwrap();
    assert_eq!(
        revoke_before_owner(&first.store, &first.authority)
            .err()
            .unwrap()
            .code(),
        "runtime_workspace_mismatch"
    );
    drop(writer);
    assert_eq!(
        ng_runtime_tree(&first.roots.canonical_root.join(".keelume")),
        before
    );
    fs::write(&paths.0, &original_barrier).unwrap();

    for bytes in [&original_barrier, &original_bundle] {
        let raw = std::str::from_utf8(bytes).unwrap();
        let duplicated = raw.replacen("\"generation\":", "\"generation\":1,\"generation\":", 1);
        assert!(if std::ptr::eq(bytes, &original_barrier) {
            decode_barrier(duplicated.as_bytes()).is_err()
        } else {
            decode_bundle(duplicated.as_bytes()).is_err()
        });
    }
    let mut changed: Value = serde_json::from_slice(&original_bundle).unwrap();
    changed["generation_id"] = json!(foreign.store.generation_id());
    assert!(decode_bundle(&serde_json::to_vec(&changed).unwrap()).is_err());
    changed = serde_json::from_slice(&original_bundle).unwrap();
    changed.as_object_mut().unwrap().remove("protocol");
    assert!(decode_bundle(&serde_json::to_vec(&changed).unwrap()).is_err());
    fs::write(&paths.1, b"{").unwrap();
    let before = ng_runtime_tree(&first.roots.canonical_root.join(".keelume"));
    let writer = first.store.acquire_current_writer_v2(&profile).unwrap();
    assert!(revoke_before_owner(&first.store, &first.authority).is_err());
    assert!(revoke_for_publish(&first.store, &first.authority).is_err());
    assert!(revoke_for_issue(&first.store, &first.authority).is_err());
    drop(writer);
    assert_eq!(
        ng_runtime_tree(&first.roots.canonical_root.join(".keelume")),
        before
    );
    fs::write(&paths.1, &original_bundle).unwrap();

    // A retained current cut cannot bypass a new Project dependency acquisition.
    // This changes only this existing isolated fixture, not a ledger entry.
    let project_path = first
        .roots
        .canonical_root
        .join(&first.store.project_artifact().reference.path);
    let project_bytes = fs::read(&project_path).unwrap();
    // Acquire while the Project is valid, then isolate the runtime's fresh
    // read check. Store writer acquisition itself correctly rejects corruption.
    let writer = first.store.acquire_current_writer_v2(&profile).unwrap();
    fs::write(&project_path, b"{").unwrap();
    let before = ng_runtime_tree(&first.roots.canonical_root.join(".keelume"));
    let expected = revoke_before_owner(&first.store, &first.authority)
        .err()
        .unwrap();
    assert_eq!(expected.source_kind(), crate::error::AppErrorSource::Store);
    assert_eq!(expected.code(), "read_source_changed");

    assert_eq!(
        ng_runtime_tree(&first.roots.canonical_root.join(".keelume")),
        before
    );
    fs::write(&project_path, &project_bytes).unwrap();
    drop(writer);

    // A physically valid current suffix from an unsupported route is not an
    // empty Attempt inventory. Common owner qualification rejects it before effects.
    let mut writer = first.store.acquire_current_writer_v2(&profile).unwrap();
    let revoked = revoke_before_owner(&first.store, &first.authority).unwrap();
    ng_append_unsupported_current_suffix(&first.store, &mut writer);
    assert!(first.store.check_current_v2(&original_source).is_err());
    let before = ng_runtime_tree(&first.roots.canonical_root.join(".keelume"));
    let expected = revoke_before_owner(&first.store, &first.authority)
        .err()
        .unwrap();
    assert_eq!(expected.source_kind(), crate::error::AppErrorSource::Engine);
    assert_eq!(expected.code(), "recovery_required");
    let publication = publish_after_owner(&first.store, &first.authority, revoked)
        .unwrap_err()
        .into_error();
    assert_eq!(json!(publication), json!(expected));
    assert_eq!(
        ng_runtime_tree(&first.roots.canonical_root.join(".keelume")),
        before
    );
    assert_eq!(
        ng_runtime_tree(&foreign.roots.canonical_root.join(".keelume")),
        foreign_before
    );
    drop(writer);
}
#[test]
fn new_generation_runtime_same_generation_owner_suffix_blocks_existing_lease() {
    use crate::work_package_spec::live_candidate_contract::{Fixture, prepared_evidence_fixture};
    let fixture = prepared_evidence_fixture(&[], 1);
    let roots = fixture.roots();
    let cut = fixture.cut();
    let approved = cut
        .view
        .initialized()
        .unwrap()
        .work_package
        .latest(&review::work_package_id(0))
        .unwrap()
        .reference();
    let intent = json!({"protocol":"keelume/1","schema_version":1,"kind":"attempt_operation_preparation",
        "operation_id":fixture.operation(),"actor_reference":"runtime-worker","intent":{"action":"start",
        "attempt_id":"RUNTIME-SUFFIX","work_package_spec_ref":approved,"implementer_reference":"runtime-worker",
        "predecessor":null,"statement":"Qualify an active lease before an unsupported suffix"}});
    drop(cut);
    let prepared = crate::attempt::mutation::operation_prepare(
        roots.clone(),
        "start",
        &Fixture::bytes(&intent),
    )
    .unwrap();
    crate::attempt::mutation::execute_current_json(
        roots.clone(),
        "start",
        &Fixture::bytes(&prepared.as_json()["request"]),
    )
    .unwrap();
    {
        let snapshot = acquire_snapshot(&roots).unwrap();
        let lease = snapshot.lease.as_ref().unwrap();
        let request = keelume_engine::HookPathRequestV1::for_generation(
            snapshot.source.generation_id.clone(),
            lease.actor().clone(),
            "src/work_package-0.rs",
        )
        .unwrap();
        keelume_engine::HookGuard::decide_in_generation(
            &snapshot.source,
            lease,
            &snapshot.context,
            &request,
            current_time_ms().unwrap(),
        )
        .unwrap();
    }
    let paths = runtime_paths(&roots.canonical_root);
    let runtime_before = [fs::read(&paths.0).unwrap(), fs::read(&paths.1).unwrap()];
    let cut = fixture.cut();
    let mut writer = cut
        .store
        .acquire_current_writer_v2(cut.view.source.profile())
        .unwrap();
    ng_append_unsupported_current_suffix(&cut.store, &mut writer);
    drop(writer);
    let authority = roots.canonical_root.join(".keelume");
    let before = ng_runtime_tree(&authority);
    for error in [
        acquire_snapshot(&roots).err().unwrap(),
        read_context_guarded(&roots).unwrap_err(),
    ] {
        assert_eq!(error.source_kind(), crate::error::AppErrorSource::Engine);
        assert_eq!(error.code(), "recovery_required");
    }
    assert_eq!(ng_runtime_tree(&authority), before);
    assert_eq!(
        [fs::read(&paths.0).unwrap(), fs::read(&paths.1).unwrap()],
        runtime_before
    );
}

#[test]
fn new_generation_runtime_activation_failure_and_restart_contract() {
    let fixture = ng_runtime_fixture(44);
    let original_ledger =
        ng_runtime_tree(&fixture.roots.canonical_root.join(".keelume/segments-v1"));
    let profile = crate::read_view::acquisition::current_profile();
    let writer = fixture.store.acquire_current_writer_v2(&profile).unwrap();
    fail_next_at("runtime_barrier_sync");
    assert_eq!(
        revoke_before_owner(&fixture.store, &fixture.authority)
            .err()
            .unwrap()
            .stage(),
        Some("runtime_barrier_sync")
    );
    let revoked = revoke_before_owner(&fixture.store, &fixture.authority).unwrap();
    fail_next_at("runtime_before_activation");
    assert!(matches!(
        publish_after_owner(&fixture.store, &fixture.authority, revoked)
        .unwrap_err(),
        RuntimePublicationFailure::RecoveryRequired(ref error)
            if error.stage() == Some("runtime_before_activation")
    ));
    drop(writer);
    assert_eq!(
        read_context_guarded(&fixture.roots)
            .unwrap()
            .unwrap()
            .state(),
        HookContextStateV1::Revoked
    );
    let (reopened, restarted_source) = Store::open_current_v2(
        keelume_store::StoreRoot::new(fixture.roots.canonical_root.clone()),
        &profile,
    )
    .unwrap();
    let writer = reopened.acquire_current_writer_v2(&profile).unwrap();
    let revoked = revoke_before_owner(&reopened, &fixture.authority).unwrap();
    fail_next_at("runtime_rename_error_after_effect");
    assert_eq!(
        publish_after_owner(&reopened, &fixture.authority, revoked).unwrap(),
        RuntimePublication::NotNeeded {
            reason: RuntimeNotNeeded::NoActiveAttempt
        }
    );
    // Runtime publication does not alter the freshly reopened canonical cut.
    reopened.check_current_v2(&restarted_source).unwrap();
    for stage in [
        "runtime_rename_no_effect",
        "runtime_rename_unreadable_result",
    ] {
        let previous_bundle = fs::read(runtime_paths(&fixture.roots.canonical_root).1).unwrap();
        let revoked = revoke_before_owner(&reopened, &fixture.authority).unwrap();
        fail_next_at(stage);
        let failure = publish_after_owner(&reopened, &fixture.authority, revoked).unwrap_err();
        match (stage, failure) {
            ("runtime_rename_no_effect", RuntimePublicationFailure::RecoveryRequired(error)) => {
                assert_eq!(error.stage(), Some("runtime_activation_rename"))
            }
            (
                "runtime_rename_unreadable_result",
                RuntimePublicationFailure::VisibilityUnknown(error),
            ) => {
                assert_eq!(error.stage(), Some("runtime_activation_readback"));
                assert_eq!(error.object()["io_kind"], "PermissionDenied");
                assert_eq!(
                    error.cause().unwrap().stage(),
                    Some("runtime_activation_rename")
                );
            }
            (_, failure) => panic!("wrong visibility result: {failure:?}"),
        }
        // Direct disk observation is separate from the failed writer readback.
        assert_eq!(
            fs::read(runtime_paths(&fixture.roots.canonical_root).1).unwrap(),
            previous_bundle
        );
    }
    drop(writer);
    ng_publish_revoked(&fixture);
    assert!(acquire_snapshot(&fixture.roots).unwrap().lease.is_none());
    assert_eq!(
        ng_runtime_tree(&fixture.roots.canonical_root.join(".keelume/segments-v1")),
        original_ledger
    );
}

#[test]
fn new_generation_runtime_exact_rebuild_and_rejection_do_not_refresh_lease() {
    let fixture = ng_runtime_fixture(45);
    let profile = crate::read_view::acquisition::current_profile();
    ng_publish_revoked(&fixture);
    let writer = fixture.store.acquire_current_writer_v2(&profile).unwrap();
    let revoked = revoke_before_owner(&fixture.store, &fixture.authority).unwrap();
    let now = current_time_ms().unwrap();
    let (expired_context, expired_lease) = ng_active_pair(&fixture, revoked.context(), 0, 1);
    let before_expired = ng_runtime_tree(&fixture.roots.canonical_root.join(".keelume"));
    assert_eq!(
        publish_bundle(
            &fixture.store,
            revoked,
            &expired_context,
            Some(&expired_lease),
            RuntimePublication::Complete
        )
        .unwrap_err()
        .into_error()
        .code(),
        "not_yet_migrated"
    );
    assert_eq!(
        ng_runtime_tree(&fixture.roots.canonical_root.join(".keelume")),
        before_expired
    );
    // Active publication is unavailable independently of TTL. Restore the
    // actually supported no-active publication before installing fixture bytes.
    let revoked = revoke_before_owner(&fixture.store, &fixture.authority).unwrap();
    assert_eq!(revoked.context().generation(), expired_context.generation());
    publish_after_owner(&fixture.store, &fixture.authority, revoked).unwrap();
    drop(writer);
    ng_install_synthetic_pair(&fixture, &expired_context, &expired_lease);
    let authority = fixture.roots.canonical_root.join(".keelume");
    let before = ng_runtime_tree(&authority);
    let legacy_issue = serde_json::to_vec(&json!({
        "schema_version":1,"actor":{"session_id":"foreign","agent_id":null},
        "attempt_id":"SYNTHETIC-RUNTIME",
    })).unwrap();
    let error = crate::workspace_edit::issue_lease(fixture.roots.clone(), &legacy_issue).unwrap_err();
    assert_eq!(error.code(), "invalid_request");
    assert_eq!(ng_runtime_tree(&authority), before);
    let paths = runtime_paths(&fixture.roots.canonical_root);
    let segments = ng_runtime_tree(&authority.join("segments-v1"));
    for expired_fixture in [true, false] {
        if !expired_fixture {
            ng_publish_revoked(&fixture);
        }
        let original_runtime = [fs::read(&paths.0).unwrap(), fs::read(&paths.1).unwrap()];
        let request = crate::project_bootstrap::BootstrapRequest::from_json(
            &serde_json::to_vec(&fixture.init).unwrap(),
        )
        .unwrap();
        crate::project_bootstrap::initialize(fixture.roots.clone(), request).unwrap();
        assert_eq!(
            [fs::read(&paths.0).unwrap(), fs::read(&paths.1).unwrap()],
            original_runtime
        );
        let cut = fixture
            .store
            .acquire_current_v2(&profile)
            .unwrap()
            .cut()
            .clone();
        crate::recovery::mutation::RecoverySessionV1::open(&fixture.roots.canonical_root)
            .unwrap()
            .execute(
                crate::recovery::mutation::RecoveryMutationV1::CacheRebuild,
                &serde_json::to_vec(&json!({
                    "protocol":"keelume/1","generation_id":fixture.store.generation_id(),
                    "expected_last_sequence":cut.last_sequence,"expected_last_digest":cut.last_digest,
                    "confirmation":"rebuild_cache",
                })).unwrap(),
            ).unwrap();
        assert_eq!(
            [fs::read(&paths.0).unwrap(), fs::read(&paths.1).unwrap()],
            original_runtime
        );
        assert_eq!(ng_runtime_tree(&authority.join("segments-v1")), segments);
        if expired_fixture {
            let error = acquire_snapshot(&fixture.roots).err().unwrap();
            assert_eq!(error.code(), "context_revoked");
            let original_bundle = decode_bundle(&original_runtime[1]).unwrap();
            let original = original_bundle.lease.as_ref().unwrap();
            assert_eq!(original, &expired_lease);
            assert_eq!(
                LeaseService::validate_existing_lease_at(
                    &runtime_generation(&fixture.store).unwrap(),
                    original,
                    &original_bundle.context,
                    original.actor(),
                    now,
                )
                .unwrap_err()
                .code(),
                keelume_engine::CapsuleErrorCodeV1::LeaseExpired
            );
        } else {
            let snapshot = acquire_snapshot(&fixture.roots).unwrap();
            assert_eq!(snapshot.context.state(), HookContextStateV1::Revoked);
            assert!(snapshot.lease.is_none());
        }
    }
    let original_runtime = [fs::read(&paths.0).unwrap(), fs::read(&paths.1).unwrap()];
    // Missing canonical evidence fails closed; neither failure nor restoration
    // refreshes the final supported revoked pair.
    let source = fixture.store.acquire_current_v2(&profile).unwrap();
    let ledger_path = authority.join(format!(
        "segments-v1/{:020}.jsonl",
        source.active_segment_ordinal()
    ));
    let ledger = fs::read(&ledger_path).unwrap();
    fs::remove_file(&ledger_path).unwrap();
    assert!(acquire_snapshot(&fixture.roots).is_err());
    fs::write(&ledger_path, &ledger).unwrap();
    assert_eq!(
        [fs::read(&paths.0).unwrap(), fs::read(&paths.1).unwrap()],
        original_runtime
    );
}

#[test]
fn current_runtime_same_generation_wrong_or_missing_profile_refuses_without_effects() {
    let fixture = ng_runtime_fixture(47);
    ng_publish_revoked(&fixture);
    let snapshot = acquire_snapshot(&fixture.roots).unwrap();
    assert_eq!(snapshot.context.state(), HookContextStateV1::Revoked);
    assert!(snapshot.lease.is_none());
    drop(snapshot);
    let (barrier, bundle) = runtime_paths(&fixture.roots.canonical_root);
    for path in [barrier, bundle] {
        let original = fs::read(&path).unwrap();
        for profile in [
            None,
            Some(json!({"state_format":1,"enabled_owners":["bootstrap"]})),
            Some(json!({"state_format":2,"enabled_owners":["bootstrap","planning"]})),
        ] {
            let mut wire: Value = serde_json::from_slice(&original).unwrap();
            assert_eq!(wire["generation_id"], json!(fixture.store.generation_id()));
            match profile {
                None => {
                    wire.as_object_mut().unwrap().remove("profile");
                }
                Some(profile) => wire["profile"] = profile,
            }
            fs::write(&path, serde_json::to_vec(&wire).unwrap()).unwrap();
            let before = ng_runtime_tree(&fixture.roots.canonical_root.join(".keelume"));
            assert!(acquire_snapshot(&fixture.roots).is_err());
            let writer = fixture
                .store
                .acquire_current_writer_v2(&crate::read_view::acquisition::current_profile())
                .unwrap();
            assert!(revoke_before_owner(&fixture.store, &fixture.authority).is_err());
            drop(writer);
            assert_eq!(
                ng_runtime_tree(&fixture.roots.canonical_root.join(".keelume")),
                before
            );
            fs::write(&path, &original).unwrap();
        }
    }
    let restored = acquire_snapshot(&fixture.roots).unwrap();
    assert_eq!(restored.context.state(), HookContextStateV1::Revoked);
    assert!(restored.lease.is_none());
}

#[test]
fn original_grant_completion_uses_the_observation_after_activation() {
    let grant = keelume_engine::attempt::live::save::SaveOriginalGrantV1 {
        start_event: keelume_model::Sha256Digest::zero(),
        source_lease_root: keelume_model::Sha256Digest::zero(),
        issued_at_ms: 10,
        expires_at_ms: 20,
    };
    for (publication, now, expected) in [
        (
            RuntimePublication::Complete,
            Some(19),
            "preserved_through_publication",
        ),
        (
            RuntimePublication::Complete,
            Some(20),
            "interval_unconfirmed_after_publication",
        ),
        (
            RuntimePublication::Complete,
            None,
            "interval_unconfirmed_after_publication",
        ),
        (
            RuntimePublication::Historical,
            Some(19),
            "grant_not_published",
        ),
    ] {
        assert_eq!(
            publication.original_grant_observation_at(&grant, now),
            json!({"status":expected,"observed_at_ms":now})
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorktreeScenario {
    ConcurrentRecovery,
    NamedHandoff,
    ExpireAfterGit,
    ExpireBeforeActivation,
}

/// Two genuine Starts retain their own grant through an interrupted Save.
#[test]
fn concurrent_worktrees_save_both_candidates_and_preserve_deadlines() {
    original_grant_save_worktrees(WorktreeScenario::ConcurrentRecovery);
}

#[test]
fn named_handoff_preserves_the_original_peer_and_only_the_saved_work() {
    original_grant_save_worktrees(WorktreeScenario::NamedHandoff);
}

#[test]
fn original_grant_expiry_after_git_keeps_the_exact_pending_save() {
    original_grant_save_worktrees(WorktreeScenario::ExpireAfterGit);
}

#[test]
fn original_grant_expiry_before_activation_keeps_committed_save_without_a_fresh_lease() {
    original_grant_save_worktrees(WorktreeScenario::ExpireBeforeActivation);
}

fn original_grant_save_worktrees(scenario: WorktreeScenario) {
    use crate::work_package_spec::live_candidate_contract::Fixture;
    let mut plan = review::plan_with_work_packages(2, None, Vec::new());
    plan.execution_dependencies.clear();
    plan.selected_frontier = (0..2).map(review::work_package_id).collect();
    let fixture = Fixture::with_plan(planning::with_responsibilities(plan));
    let paths = ["src/work_package-0.rs", "src/work_package-1.rs"];
    let attempts = ["RUNTIME-A", "RUNTIME-B"];
    let writers = ["runtime-test-writer-a", "runtime-test-writer-b"];
    for (i, path) in paths.iter().enumerate() {
        let wp = review::work_package_id(i);
        let mut draft = fixture.next_work_package_for(&wp, false);
        draft["candidate"]["allowed_paths"] = json!([path]);
        draft["candidate"]["workset_policy"] = json!({"version":1,"profile":"none","effective_rules":[],"canonical_projection":"verified-authority-v1"});
        fixture.work_package("save", &draft).unwrap();
        fixture
            .work_package("freeze", &fixture.next_work_package_for(&wp, true))
            .unwrap();
        fixture.pass_work_package_reviews_for(&wp);
        let approval = fixture.work_package_approval_for(
            &wp,
            "fixture-owner",
            fixture.human_work_package_decision("fixture-owner", "direct", Value::Null),
        );
        fixture.work_package("approve", &approval).unwrap();
    }
    let canonical = fixture.roots().canonical_root;
    fs::create_dir_all(canonical.join("src")).unwrap();
    for path in paths {
        fs::write(canonical.join(path), "original\n").unwrap();
    }
    planning::git(&canonical, &["add", "--", ".keelume", "src"]);
    planning::git(
        &canonical,
        &["commit", "-qm", "Fix both approved work packages"],
    );
    let base = planning::git_text(&canonical, &["rev-parse", "HEAD"]);
    let holder = tempfile::tempdir().unwrap();
    let roots: [OpenRequest; 2] = std::array::from_fn(|i| {
        let root = holder.path().join(attempts[i]);
        planning::git(
            &canonical,
            &[
                "worktree",
                "add",
                "-qb",
                attempts[i],
                root.to_str().unwrap(),
                &base,
            ],
        );
        OpenRequest {
            canonical_root: canonical.clone(),
            implementation_root: root,
        }
    });
    // Caller inputs retain their spelling. Runtime originals record physical paths.
    let physical_worktrees = roots
        .each_ref()
        .map(|request| request.implementation_root.canonicalize().unwrap());
    let cut = fixture.cut();
    let generation = cut.store.generation_id().clone();
    let approved: Vec<_> = (0..2)
        .map(|i| {
            json!(
                cut.view
                    .initialized()
                    .unwrap()
                    .work_package
                    .latest(&review::work_package_id(i))
                    .unwrap()
                    .reference()
            )
        })
        .collect();
    drop(cut);
    let prepare_start = |i: usize, actor: &str| {
        let mut intent = json!({"protocol":"keelume/1","schema_version":1,"kind":"attempt_operation_preparation",
            "operation_id":fixture.operation(),"actor_reference":actor,"intent":{"action":"start","attempt_id":attempts[i],
            "work_package_spec_ref":approved[i],"implementer_reference":actor,"predecessor":null,"statement":"Implement this fixture's assigned public behavior"}});
        if i == 0 {
            intent["schema_version"] = json!(2);
            intent["intent"]["handoff"] = json!({"withdrawal_operation_id":null,"recovery_appointment":{"delegate_reference":"fixture-recovery-coordinator",
                "source_reference":"fixture://outgoing-appointment","statement":"Coordinate a named receiver if my fixture checkout is unavailable."}});
        }
        crate::attempt::mutation::operation_prepare(
            roots[i].clone(),
            "start",
            &Fixture::bytes(&intent),
        )
    };
    let mutate = |i: usize, action: &str, request: &Value| {
        crate::attempt::mutation::execute_current_json(
            roots[i].clone(),
            action,
            &Fixture::bytes(request),
        )
    };
    let start_grants = std::cell::RefCell::new(Vec::<Value>::new());
    let start = |i: usize| {
        let prepared = prepare_start(i, writers[i]).unwrap();
        let result = mutate(i, "start", &prepared.as_json()["request"]).unwrap();
        assert_eq!(result.as_json()["receipt"]["attempt_id"], attempts[i]);
        let lease = acquire_workspace_snapshot(&roots[i])
            .unwrap()
            .lease
            .unwrap();
        assert_eq!(lease.actor().as_str(), writers[i]);
        assert_eq!(
            result.as_json()["issued_grant"],
            json!({"start_event":result.as_json()["receipt"]["event"]["event_digest"], "issued_at_ms":lease.issued_at_ms(), "expires_at_ms":lease.expires_at_ms()})
        );
        start_grants
            .borrow_mut()
            .push(result.as_json()["issued_grant"].clone());
        (lease.issued_at_ms(), lease.expires_at_ms())
    };
    let first = start(0);
    let (barrier_path, bundle_path) = runtime_paths(&canonical);
    // Withdrawal needs two ordinary saved worktrees and independent original
    // Starts. The recovery scenario separately exercises deferred publication.
    let handoff = scenario == WorktreeScenario::NamedHandoff;
    let times = if handoff {
        [first, start(1)]
    } else {
        match prepare_start(1, writers[0]) {
            Ok(read) => assert!(mutate(1, "start", &read.as_json()["request"]).is_err()),
            Err(error) => assert_eq!(error.code(), "illegal_transition"),
        }
        // Second publisher cannot discover the first checkout. Its receipt can
        // carry the original as a candidate, but cannot act on its behalf.
        let first_git = roots[0].implementation_root.join(".git");
        let held_git = holder.path().join("first-gitfile");
        fs::rename(&first_git, &held_git).unwrap();
        let times = [first, start(1)];
        let bundle = decode_bundle(&fs::read(&bundle_path).unwrap()).unwrap();
        assert_eq!(bundle.peers.len(), 1);
        let mut wire: Value = serde_json::from_slice(&fs::read(&bundle_path).unwrap()).unwrap();
        assert_eq!(wire["schema_version"], 3);
        assert!(wire.get("peers").is_none());
        assert_eq!(wire["deferred_peer_originals"].as_array().unwrap().len(), 1);
        wire["schema_version"] = json!(2);
        assert!(decode_bundle(&serde_json::to_vec(&wire).unwrap()).is_err());
        let deferred = bundle.peers[0].clone();
        assert!(deferred.own_workspace_required);
        assert!(acquire_workspace_snapshot(&roots[0]).is_err());
        assert!(read_context_guarded(&roots[0]).is_err());
        fs::rename(&held_git, &first_git).unwrap();
        let cut = fixture.cut();
        assert!(
            deferred
                .live_original(&runtime_generation(&cut.store).unwrap(), &cut.view, first.1)
                .is_err()
        );
        drop(cut);
        planning::git(
            &roots[0].implementation_root,
            &["checkout", "-q", "--detach", "HEAD^"],
        );
        assert!(acquire_workspace_snapshot(&roots[0]).is_err());
        assert!(read_context_guarded(&roots[0]).is_err());
        planning::git(
            &roots[0].implementation_root,
            &["checkout", "-q", attempts[0]],
        );
        let qualified = acquire_workspace_snapshot(&roots[0])
            .unwrap()
            .lease
            .unwrap();
        assert_eq!((qualified.issued_at_ms(), qualified.expires_at_ms()), first);

        let cut = fixture.cut();
        let original_writer = keelume_model::AttemptId::new(attempts[0]).unwrap();
        let record = cut
            .view
            .initialized()
            .unwrap()
            .attempt
            .record(&original_writer)
            .unwrap();
        let checkpoint = json!({"protocol":"keelume/1","schema_version":1,"kind":"attempt_operation_preparation",
        "operation_id":fixture.operation(),"actor_reference":writers[0],"intent":{"action":"checkpoint",
        "subject":{"attempt_id":original_writer,"record_root":record.root()},"summary":"Keep the original HEAD before the controlled Save",
        "unfinished_responsibilities":["Save the change"],"evidence_limits":["Development fixture"],"contributions":[]}});
        drop(cut);
        let prepared = crate::attempt::mutation::operation_prepare(
            roots[0].clone(),
            "checkpoint",
            &Fixture::bytes(&checkpoint),
        )
        .unwrap();
        mutate(0, "checkpoint", &prepared.as_json()["request"]).unwrap();
        times
    };
    let both_live = |phase: &str| {
        for i in 0..2 {
            let snapshot = acquire_workspace_snapshot(&roots[i]).unwrap_or_else(|error| {
                panic!(
                    "{phase}: actor {} in {} at {:?}, original grants {times:?}: {error:?}",
                    writers[i],
                    physical_worktrees[i].display(),
                    current_time_ms()
                )
            });
            let lease = snapshot
                .lease
                .expect("expected an original workspace lease");
            assert_eq!(lease.attempt_id().as_str(), attempts[i]);
            assert_eq!((lease.issued_at_ms(), lease.expires_at_ms()), times[i]);
        }
    };
    let edit = |workspace: usize, i: usize, old: &str, new: &str| {
        let input = json!({"protocol":"keelume/1","schema_version":1,"generation_id":generation,"actor_reference":writers[i],
            "attempt_id":attempts[i],"operation_id":fixture.operation(),"path":paths[i],"action":{"kind":"replace","old_text":old,"new_text":new}});
        crate::workspace_edit::edit(
            roots[workspace].clone(),
            crate::workspace_edit::WorkspaceEditRequestV1::from_json_v1(&Fixture::bytes(&input))
                .unwrap(),
        )
    };
    assert!(edit(1, 0, "original", "foreign").is_err());
    assert_eq!(
        fs::read_to_string(roots[1].implementation_root.join(paths[0])).unwrap(),
        "original\n"
    );
    for i in 0..2 {
        edit(i, i, "original", writers[i]).unwrap();
    }
    both_live("after both protected edits");
    let guard = holder.path().join("prohibitions.json");
    fs::write(&guard, b"[]").unwrap();
    let mut originals = Vec::new();
    for i in 0..2 {
        let identity = json!({"name":"Runtime test fixture","email":"runtime@example.invalid","seconds_since_epoch":1700000000,"utc_offset_minutes":0});
        let input = json!({"protocol":"keelume/1","schema_version":5,"original_grant": start_grants.borrow()[i],"operation_id":fixture.operation(),"actor_reference":writers[i],
            "attempt_id":attempts[i],"target_work_package_spec_ref":approved[i],"paths":[paths[i]],"metadata":{"author":identity,"committer":identity,
            "message":format!("Save {}",attempts[i]),"intent_digest":{"kind":"intent_digest"}}});
        let prepare_save = |input: &Value| {
            let prepared =
                crate::attempt::mutation::save_prepare(roots[i].clone(), &Fixture::bytes(input))
                    .unwrap();
            let mut save = prepared.as_json()["save_input"].clone();
            let auth = &mut save["request"]["save_authorization"];
            auth["original_text"] =
                json!("Save only the selected synthetic source for this fixture.");
            auth["source_locator"] = json!("fixture://runtime-writer-assignment");
            auth["issuer_reference"] = json!("fixture-owner");
            auth["restrictions"]["original_text"] =
                json!("Only the named worktree and its selected file.");
            auth["valid_from_ms"] = json!(times[i].0);
            auth["expires_at_ms"] = json!(times[i].1 + 60_000);
            save["prohibition_sources"] = json!([guard]);
            save
        };
        let save = prepare_save(&input);
        let selected_grant = &save["request"]["save_authorization"]["original_grant"];
        assert_eq!(selected_grant["issued_at_ms"], times[i].0);
        assert_eq!(selected_grant["expires_at_ms"], times[i].1);
        if i == 0 && scenario == WorktreeScenario::ExpireAfterGit {
            let cut = fixture.cut();
            let writer = cut
                .store
                .acquire_current_writer_v2(cut.view.source.profile())
                .unwrap();
            let busy =
                crate::attempt::mutation::save_prepare(roots[i].clone(), &Fixture::bytes(&input))
                    .unwrap_err();
            assert_eq!(busy.code(), "writer_busy");
            drop(writer);
            drop(cut);
            let mut wrong = save.clone();
            wrong["request"]["save_authorization"]["original_grant"]["source_lease_root"] =
                json!(keelume_model::Sha256Digest::zero());
            let before_cut = fixture.cut().view.source.cut().clone();
            assert_eq!(
                mutate(i, "save", &wrong).unwrap_err().code(),
                "original_grant_unavailable"
            );
            assert_eq!(fixture.cut().view.source.cut(), &before_cut);
        }
        let query = || {
            let original = keelume_engine::attempt::live::AttemptCurrentRequestV1::from_json(
                &Fixture::bytes(&save["request"]),
            )
            .unwrap();
            crate::mutation::query_current_plan_operation(
                roots[i].clone(),
                crate::mutation::CurrentPlanMutationRequestV2::Attempt(original),
            )
            .unwrap()
        };
        let before = planning::git_text(&roots[i].implementation_root, &["rev-parse", "HEAD"]);
        assert_eq!(query().as_json()["outcome"], "missing");
        assert_eq!(before, base);
        if i == 0 && scenario == WorktreeScenario::ExpireAfterGit && unsafe { libc::geteuid() } != 0
        {
            use std::os::unix::fs::PermissionsExt;
            let objects = canonical.join(".git/objects");
            let mut dirs: Vec<_> = fs::read_dir(&objects)
                .unwrap()
                .map(Result::unwrap)
                .filter(|e| e.file_name().as_encoded_bytes().len() == 2)
                .map(|e| e.path())
                .collect();
            dirs.push(objects);
            let all_objects = || {
                planning::git_text(
                    &canonical,
                    &[
                        "cat-file",
                        "--batch-all-objects",
                        "--batch-check=%(objectname)",
                    ],
                )
            };
            let original_objects = all_objects();
            let original_cut = fixture.cut().view.source.cut().clone();
            let original_barrier = fs::read(&barrier_path).unwrap();
            let original_bundle = fs::read(&bundle_path).unwrap();
            let original_modes: Vec<_> = dirs
                .iter()
                .map(|dir| {
                    let mode = fs::metadata(dir).unwrap().permissions();
                    fs::set_permissions(dir, fs::Permissions::from_mode(0o555)).unwrap();
                    mode
                })
                .collect();
            let refused = mutate(i, "save", &save).unwrap_err();
            for (dir, mode) in dirs.iter().zip(original_modes) {
                fs::set_permissions(dir, mode).unwrap();
            }
            assert_eq!(refused.code(), "save_object_destination");
            assert!(refused.detail().contains("access was denied"));
            assert!(!refused.detail().contains(canonical.to_str().unwrap()));
            assert_eq!(
                refused.write_observation(),
                Some(crate::error::WriteObservation::NotStarted)
            );
            assert_eq!(query().as_json()["outcome"], "missing");
            assert_eq!(fixture.cut().view.source.cut(), &original_cut);
            assert_eq!(all_objects(), original_objects);
            assert_eq!(fs::read(&barrier_path).unwrap(), original_barrier);
            assert_eq!(fs::read(&bundle_path).unwrap(), original_bundle);
            both_live("after the denied object write");
        }
        let second_git = roots[1].implementation_root.join(".git");
        let held_second_git = holder.path().join("second-gitfile");
        if i == 0 && !handoff {
            fs::rename(&second_git, &held_second_git).unwrap();
            // The complete primary bundle follows the same interrupted Save
            // contract as a deferred peer, including its original deadline.
            crate::mutation::fail_after_save_barrier_once();
            assert_eq!(
                mutate(i, "save", &save).unwrap_err().code(),
                "pending_recovery"
            );
            let pending = query();
            assert_eq!(pending.as_json()["outcome"], "pending_recovery");
            assert_eq!(
                pending.as_json()["save_observation"]["current_save_admission"],
                json!({
                    "state":"policy_only_at_observation", "local_predecessor":"not_checked", "external_prohibitions":"not_checked"
                })
            );
            assert_eq!(
                pending.as_json()["save_observation"]["write_authorized"],
                false
            );
            let held = read_barrier(&roots[i].canonical_root).unwrap();
            assert_eq!(
                held.save_original
                    .unwrap()
                    .peer
                    .workspace
                    .implementation
                    .path,
                physical_worktrees[i]
            );
            assert!(acquire_workspace_snapshot(&roots[i]).is_err());
        } else if !handoff {
            let bundle = decode_bundle(&fs::read(&bundle_path).unwrap()).unwrap();
            assert!(bundle.peers.iter().any(|peer| peer.own_workspace_required
                && peer.workspace.implementation.path == physical_worktrees[i]));
            crate::mutation::fail_after_save_intent_once();
            assert_eq!(
                mutate(i, "save", &save).unwrap_err().code(),
                "pending_recovery"
            );
            assert_eq!(query().as_json()["outcome"], "pending_recovery");
            assert_eq!(
                planning::git_text(&roots[i].implementation_root, &["rev-parse", "HEAD"]),
                before
            );
            let mut replacement = input.clone();
            replacement["operation_id"] = json!(fixture.operation());
            assert!(
                crate::attempt::mutation::save_prepare(
                    roots[i].clone(),
                    &Fixture::bytes(&replacement)
                )
                .is_err()
            );
            replacement["schema_version"] = json!(4);
            replacement
                .as_object_mut()
                .unwrap()
                .remove("original_grant");
            let pending_cut = fixture.cut().view.source.cut().clone();
            let denied = mutate(i, "save", &prepare_save(&replacement)).unwrap_err();
            assert_eq!(denied.code(), "illegal_transition");
            assert!(denied.detail().contains("unresolved Save effects"));
            assert_eq!(fixture.cut().view.source.cut(), &pending_cut);
            assert!(edit(i, i, writers[i], "waiting").is_err());
            let runtime_bytes = || {
                (
                    fs::read(&barrier_path).unwrap(),
                    fs::read(&bundle_path).unwrap(),
                )
            };
            let issue = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                "project_id":save["request"]["proposal"]["project_id"],"generation_id":generation,"actor_reference":writers[i],
                "attempt_id":attempts[i],"ttl_ms":60_000});
            let held = runtime_bytes();
            assert_eq!(
                crate::workspace_edit::issue_lease(roots[i].clone(), &Fixture::bytes(&issue))
                    .unwrap_err()
                    .code(),
                "context_revoked"
            );
            assert_eq!(runtime_bytes(), held);
            assert!(read_context_guarded(&roots[i]).is_err());
            crate::mutation::fail_after_save_barrier_once();
            assert_eq!(
                mutate(i, "save", &save).unwrap_err().code(),
                "pending_recovery"
            );
            assert_eq!(query().as_json()["outcome"], "pending_recovery");
            let (barrier_bytes, _) = runtime_bytes();
            let barrier = decode_barrier(&barrier_bytes).unwrap();
            let wire: Value = serde_json::from_slice(&barrier_bytes).unwrap();
            assert_eq!(wire["schema_version"], 7);
            let proof = barrier.save_original.as_ref().unwrap();
            let mut cut = fixture.cut();
            assert_eq!(
                proof.intent_event,
                cut.view.source.cut().last_digest.as_ref().unwrap().as_str()
            );
            assert_eq!(
                proof.peer.workspace.implementation.path,
                physical_worktrees[i]
            );
            let actual = keelume_engine::attempt::live::AttemptCurrentRequestV1::from_json(
                &Fixture::bytes(&save["request"]),
            )
            .unwrap();
            assert_eq!(proof.fingerprint, actual.fingerprint().unwrap().as_str());
            // A barrier-only peer must present its original Git HEAD before it
            // can become a predecessor; the owner record alone is insufficient.
            let unaffected = barrier
                .peers
                .iter()
                .find(|entry| entry.workspace.implementation.path == physical_worktrees[0])
                .unwrap();
            assert!(!unaffected.own_workspace_required);
            planning::git(
                &roots[0].implementation_root,
                &["checkout", "-q", "--detach", "HEAD^"],
            );
            let generation = runtime_generation(&cut.store).unwrap();
            let changed_head =
                crate::binding::bind(generation.project_id.clone(), &roots[0]).unwrap();
            let prior = previous_for_workspace(
                &cut.store,
                &changed_head,
                &RuntimeWorkspace::from_authority(&changed_head).unwrap(),
                &generation,
                &mut cut.view,
                None,
                false,
            )
            .unwrap();
            assert!(prior.previous.unwrap().lease.is_none());
            planning::git(
                &roots[0].implementation_root,
                &["checkout", "-q", attempts[0]],
            );
            drop(cut);
            assert!(
                barrier
                    .peers
                    .iter()
                    .all(|peer| peer.workspace.implementation.path != physical_worktrees[i])
            );
            assert!(acquire_workspace_snapshot(&roots[i]).is_err());
            assert_eq!(
                planning::git_text(&roots[i].implementation_root, &["rev-parse", "HEAD"]),
                before
            );
            // Only the peer in a different physical worktree may progress.
            edit(0, 0, writers[0], "survived intent").unwrap();
            edit(0, 0, "survived intent", writers[0]).unwrap();
        }
        if scenario == WorktreeScenario::ExpireAfterGit {
            crate::attempt::save::expire_at_canonical_once();
            let failed = mutate(i, "save", &save).unwrap_err();
            assert_eq!(failed.code(), "pending_recovery");
            assert_ne!(
                planning::git_text(&roots[i].implementation_root, &["rev-parse", "HEAD"]),
                before
            );
            assert_eq!(query().as_json()["outcome"], "pending_recovery");
            return;
        }
        if scenario == WorktreeScenario::ExpireBeforeActivation {
            fail_next_at("expire_lease_before_activation");
            let failed = mutate(i, "save", &save).unwrap_err();
            assert!(failed.committed_response().is_some());
            assert!(acquire_workspace_snapshot(&roots[i]).is_err());
            let exact = mutate(i, "save", &save).unwrap();
            assert_eq!(exact.as_json()["publication"]["status"], "historical");
            assert!(exact.as_json().get("original_grant").is_none());
            return;
        }
        let result = mutate(i, "save", &save).unwrap();
        assert_eq!(
            result.as_json()["original_grant_observation"]["status"],
            "preserved_through_publication"
        );
        assert!(
            result.as_json()["original_grant_observation"]["observed_at_ms"]
                .as_i64()
                .unwrap()
                < times[i].1
        );
        assert_eq!(&result.as_json()["original_grant"], selected_grant);
        assert_eq!(result.as_json()["publication"]["status"], "complete");
        if i == 0 && !handoff {
            fs::rename(&held_second_git, &second_git).unwrap();
        }
        let receipt = result.as_json()["receipt"].clone();
        assert_eq!(receipt["attempt_id"], attempts[i]);
        let head = planning::git_text(&roots[i].implementation_root, &["rev-parse", "HEAD"]);
        assert_ne!(head, base);
        assert_eq!(
            planning::git_text(&canonical, &["show", &format!("{head}:{}", paths[i])]),
            writers[i]
        );
        assert_eq!(
            planning::git_text(&canonical, &["rev-parse", &format!("{head}^")]),
            base
        );
        originals.push((save, receipt, head));
        both_live(if i == 0 {
            "after the first Save"
        } else {
            "after the second Save"
        });
    }
    for (i, (original, receipt, head)) in originals.iter().enumerate() {
        assert_eq!(
            &mutate(i, "save", original).unwrap().as_json()["receipt"],
            receipt
        );
        assert_eq!(
            &planning::git_text(&roots[i].implementation_root, &["rev-parse", "HEAD"]),
            head
        );
    }
    if !handoff {
        return;
    }
    let receiver = "runtime-test-receiver";
    let unavailable = holder.path().join("preserved-unavailable");
    edit(0, 0, writers[0], "unacquired bytes").unwrap();
    fs::rename(&roots[0].implementation_root, &unavailable).unwrap();
    let abort = json!({"protocol":"keelume/1","schema_version":2,"kind":"attempt_operation_preparation","operation_id":fixture.operation(),"actor_reference":"fixture-recovery-coordinator",
        "intent":{"action":"abort","subject":{"attempt_id":attempts[0],"record_root":originals[0].1["record_root"]},"canonical_only_recovery":true,
        "assignment":{"receiver_reference":receiver,"saved_commit":originals[0].2,"source_reference":"fixture://recovery-owner/assignment","statement":"Assign the fixed saved candidate to the named receiver."},"reason":"The original fixture host is unavailable"}});
    let mut superseded = abort.clone();
    superseded["operation_id"] = json!(fixture.operation());
    superseded["intent"]["assignment"]["saved_commit"] = json!(base);
    let cut_before = fixture.cut().view.source.cut().clone();
    let stale_result = crate::attempt::mutation::operation_prepare(
        roots[0].clone(),
        "abort",
        &Fixture::bytes(&superseded),
    );
    assert_eq!(stale_result.unwrap_err().code(), "illegal_transition");
    let prepared = crate::attempt::mutation::operation_prepare(
        roots[0].clone(),
        "abort",
        &Fixture::bytes(&abort),
    )
    .unwrap();
    assert_eq!(prepared.as_json()["unacquired_workspace"], "unknown");
    let mut stale_request = prepared.as_json()["request"].clone();
    stale_request["operation_id"] = superseded["operation_id"].clone();
    stale_request["assignment"]["saved_commit"] = json!(base);
    assert_eq!(
        mutate(0, "recover", &stale_request).unwrap_err().code(),
        "illegal_transition"
    );
    assert_eq!(&cut_before, fixture.cut().view.source.cut());
    // The recoverable peer has its own current record immediately before
    // withdrawal. That same original must fail even if its Git tree returns.
    let primary_snapshot = decode_bundle(&fs::read(&bundle_path).unwrap()).unwrap();
    let before_withdrawal = primary_snapshot
        .peers
        .iter()
        .find(|p| p.workspace.implementation.path == physical_worktrees[0])
        .unwrap();
    let cut = fixture.cut();
    assert!(
        before_withdrawal
            .owner_pair(&runtime_generation(&cut.store).unwrap(), &cut.view)
            .is_ok()
    );
    drop(cut);
    let withdrawn = mutate(0, "recover", &prepared.as_json()["request"]).unwrap();
    assert_eq!(withdrawn.as_json()["receipt"]["state"], "aborted");
    let cut = fixture.cut();
    assert!(
        before_withdrawal
            .owner_pair(&runtime_generation(&cut.store).unwrap(), &cut.view)
            .is_err()
    );
    drop(cut);
    edit(1, 1, writers[1], "still eligible").unwrap();
    assert_eq!(
        acquire_workspace_snapshot(&roots[1])
            .unwrap()
            .lease
            .unwrap()
            .expires_at_ms(),
        times[1].1
    );

    // Ordinary explicit issuance can grant a fresh TTL to the same live actor.
    // Even its own genuine current timestamps cannot authenticate a Start origin.
    let renewal = json!({"protocol":"keelume/1","schema_version":1,"project_id":"PROJECT", "generation_id":generation,
        "actor_reference":writers[1], "attempt_id":attempts[1], "ttl_ms":300_000});
    let reissued = crate::workspace_edit::issue_lease(roots[1].clone(), &Fixture::bytes(&renewal)).unwrap();
    let lease = reissued.as_json().get("lease").unwrap();
    assert!(lease.get("start_event").is_none());
    let mut selected = start_grants.borrow()[1].clone();
    selected["issued_at_ms"] = lease["issued_at_ms"].clone();
    selected["expires_at_ms"] = lease["expires_at_ms"].clone();
    let identity = json!({"name":"Runtime fixture","email":"runtime@example.invalid","seconds_since_epoch":1700000000,"utc_offset_minutes":0});
    let input = json!({"protocol":"keelume/1","schema_version":5,"original_grant":selected,"operation_id":fixture.operation(),"actor_reference":writers[1],
        "attempt_id":attempts[1],"target_work_package_spec_ref":approved[1],"paths":[paths[1]],"metadata":{"author":identity,"committer":identity,
        "message":"Try to use the renewed interval","intent_digest":{"kind":"intent_digest"}}});
    let denied = crate::attempt::mutation::save_prepare(roots[1].clone(), &Fixture::bytes(&input))
        .unwrap_err();
    assert_eq!(denied.code(), "original_grant_unavailable");

    let incoming = holder.path().join("receiver");
    planning::git(
        &canonical,
        &[
            "worktree",
            "add",
            "-qb",
            "receiver-branch",
            incoming.to_str().unwrap(),
            &originals[0].2,
        ],
    );
    let receiver_roots = OpenRequest {
        canonical_root: canonical,
        implementation_root: incoming.clone(),
    };
    let prepare_receiver = |who: &str, id: &str| {
        let intent = json!({"protocol":"keelume/1","schema_version":2,"kind":"attempt_operation_preparation","operation_id":fixture.operation(),
           "actor_reference":who,"intent":{"action":"start","attempt_id":id,"work_package_spec_ref":approved[0],"implementer_reference":who,
           "predecessor":{"kind":"aborted","attempt_id":attempts[0]},"statement":"Take custody of the named saved original",
           "handoff":{"withdrawal_operation_id":abort["operation_id"],"recovery_appointment":null}}});
        crate::attempt::mutation::operation_prepare(
            receiver_roots.clone(),
            "start",
            &Fixture::bytes(&intent),
        )
    };
    assert!(prepare_receiver("another-contender", "RUNTIME-X").is_err());
    let first = prepare_receiver(receiver, "RUNTIME-C").unwrap();
    let second = prepare_receiver(receiver, "RUNTIME-D").unwrap();
    let start_receiver = |prepared: &crate::AppOutput| {
        crate::attempt::mutation::execute_current_json(
            receiver_roots.clone(),
            "start",
            &Fixture::bytes(&prepared.as_json()["request"]),
        )
    };
    let acquired = start_receiver(&first).unwrap();
    assert!(start_receiver(&second).is_err());
    assert_eq!(acquired.as_json()["receipt"]["attempt_id"], "RUNTIME-C");
    assert_eq!(
        planning::git_text(&incoming, &["rev-parse", "HEAD"]),
        originals[0].2
    );
    let read = |action, request: &Value| {
        crate::context::execute(
            receiver_roots.clone(),
            crate::context::ContextRequestV1::from_json_v1(action, &Fixture::bytes(request))
                .unwrap(),
        )
        .unwrap()
    };
    let capsule = read(
        crate::context::ContextActionV1::Capsule,
        &json!({"protocol":"keelume/1","schema_version":1,"generation_id":generation,"project_id":"PROJECT",
            "actor_reference":receiver,"attempt_id":"RUNTIME-C","mode":"active","role":"implementer"}),
    );
    let handoff = read(
        crate::context::ContextActionV1::ExecutionHandoff,
        &capsule.as_json()["execution_handoff_request"],
    );
    let handoff = handoff.as_json();
    assert_eq!(handoff["capsule"]["delivery_base"], base);
    assert_eq!(
        handoff["capsule"]["workspace_head"]["commit"],
        originals[0].2
    );
    assert_eq!(handoff["capsule"]["allowed_paths"], json!([paths[0]]));
    assert_eq!(
        handoff["attempt"]["lineage_attempt_ids"],
        json!([attempts[0], "RUNTIME-C"])
    );
    assert_eq!(
        handoff["attempt"]["saved_candidates"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["commit"],
        originals[0].2
    );
    for who in [writers[0], receiver] {
        assert!(
            handoff["attempt"]["participant_basis"]["participants"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["declared_reference"] == who)
        );
    }
    assert!(!roots[0].implementation_root.exists());
    let request = json!({"protocol":"keelume/1","schema_version":1,"generation_id":generation,"actor_reference":receiver,"attempt_id":"RUNTIME-C",
        "operation_id":fixture.operation(),"path":paths[0],"action":{"kind":"replace","old_text":writers[0],"new_text":"inherited change"}});
    crate::workspace_edit::edit(
        receiver_roots.clone(),
        crate::workspace_edit::WorkspaceEditRequestV1::from_json_v1(&Fixture::bytes(&request))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(incoming.join(paths[0])).unwrap(),
        "inherited change\n"
    );
    // Reappearance of the old checkout cannot reactivate its revoked permission.
    fs::rename(&unavailable, &roots[0].implementation_root).unwrap();
    assert!(edit(0, 0, "unacquired bytes", "withdrawn").is_err());
    assert_eq!(
        fs::read_to_string(roots[0].implementation_root.join(paths[0])).unwrap(),
        "unacquired bytes\n"
    );

    // Continue requires a clean checkout; its accepted HEAD becomes required
    // ancestry for the receiver's next transfer even before another Save.
    planning::git(&incoming, &["add", "--", paths[0]]);
    planning::git(
        &incoming,
        &["commit", "-qm", "Retain the receiver's inherited change"],
    );
    let continued_head = planning::git_text(&incoming, &["rev-parse", "HEAD"]);
    assert_ne!(continued_head, originals[0].2);
    crate::work_package_spec::live_candidate_contract::approve_reviewed_method_successor(
        &fixture,
        "Continue the inherited work",
    );
    let receipt = {
        let cut = fixture.cut();
        let target = cut
            .view
            .initialized()
            .unwrap()
            .work_package
            .latest(&review::work_package_id(0))
            .unwrap()
            .reference();
        assert_ne!(json!(target), approved[0]);
        let intent = json!({"protocol":"keelume/1","schema_version":4,"operation_id":fixture.operation(),
            "actor_reference":receiver,"attempt_id":"RUNTIME-C","target_work_package_spec_ref":target,
            "statement":"Continue the assigned work under its newly approved method"});
        drop(cut);
        let prepared = crate::attempt::mutation::continuation_prepare(
            receiver_roots.clone(),
            &Fixture::bytes(&intent),
        )
        .unwrap();
        crate::attempt::mutation::execute_current_json(
            receiver_roots.clone(),
            "continue",
            &Fixture::bytes(&prepared.as_json()["request"]),
        )
        .unwrap()
        .as_json()["receipt"]
            .clone()
    };
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let (state, contents) = owners.attempt.owner_state_with_contents().unwrap();
    let restored = keelume_engine::attempt::live::AttemptCurrentV2::from_owner_state(
        cut.view.source.profile(),
        owners.bootstrap.project(),
        cut.store.generation_id(),
        cut.view.source.cut().last_sequence,
        &state,
        &contents,
        keelume_engine::attempt::live::AttemptHistoryFactsV1::new(&owners.work_package),
    )
    .unwrap();
    let id = keelume_model::AttemptId::new("RUNTIME-C").unwrap();
    let record = restored.record(&id).unwrap();
    assert_eq!(json!(record.root()), receipt["record_root"]);
    assert_eq!(
        json!(record.work_package_spec_ref()),
        json!(
            owners
                .work_package
                .latest(&review::work_package_id(0))
                .unwrap()
                .reference()
        )
    );
    assert_eq!(json!(record.original_delivery_base()), json!(base));
    assert!(
        record
            .required_ancestry_commits()
            .iter()
            .any(|id| id.as_str() == continued_head)
    );
    drop(cut);

    let mut stale_after_continue = abort;
    stale_after_continue["operation_id"] = json!(fixture.operation());
    stale_after_continue["actor_reference"] = json!(receiver);
    stale_after_continue["intent"]["subject"] =
        json!({"attempt_id":"RUNTIME-C","record_root":receipt["record_root"]});
    stale_after_continue["intent"]["assignment"]["receiver_reference"] = json!(writers[0]);
    // The prior Save is still present, but the new Continue HEAD descends from it.
    assert_eq!(
        crate::attempt::mutation::operation_prepare(
            receiver_roots,
            "abort",
            &Fixture::bytes(&stale_after_continue),
        )
        .unwrap_err()
        .code(),
        "illegal_transition"
    );
}

#[test]
fn closed_workspace_reopen_requires_the_matching_no_active_attempt_pair() {
    let fixture = ng_runtime_fixture(65);
    ng_publish_revoked(&fixture);
    let (barrier_path, bundle_path) = runtime_paths(&fixture.roots.canonical_root);
    let mut revocation: Value = serde_json::from_slice(&fs::read(barrier_path).unwrap()).unwrap();
    let mut bundle: Value = serde_json::from_slice(&fs::read(bundle_path).unwrap()).unwrap();
    // Exercise the legacy wire here. The public Abort/reattach journey uses the
    // actual legacy producer instead of modifying an observation.
    revocation["workspace"]
        .as_object_mut()
        .unwrap()
        .remove("durable");
    bundle["workspace"]
        .as_object_mut()
        .unwrap()
        .remove("durable");
    let barrier = decode_barrier(&serde_json::to_vec(&revocation).unwrap()).unwrap();
    let check = |candidate: &Value| {
        let bytes = serde_json::to_vec(candidate).unwrap();
        require_closed_workspace_pair(&barrier, Some(&bytes))
    };
    check(&bundle).unwrap();
    assert!(require_closed_workspace_pair(&barrier, None).is_err());
    for reason in [
        "lease_unavailable",
        "controlled_save",
        "pending_save",
        "multiple_active_attempts",
        "finding_gate",
    ] {
        let mut other = bundle.clone();
        other["not_needed"] = json!(reason);
        assert!(check(&other).is_err(), "accepted {reason}");
    }
    let mut other = bundle.clone();
    other["token"] = json!(if barrier.token.starts_with('0') {
        "1".repeat(64)
    } else {
        "0".repeat(64)
    });
    assert!(check(&other).is_err());
    let mut other = bundle.clone();
    other["workspace"]["implementation"]["inode"] = json!(0);
    assert!(check(&other).is_err());
    let mut other = bundle.clone();
    let (active, _) = ng_active_pair(&fixture, &barrier.context, 1_000, 60_000);
    other["context"] = json!(revoked_context(&barrier.source, Some(&active)).unwrap());
    assert!(check(&other).is_err());
}

// Inject only the historical device number into a genuine revoked original.
// The real device transition and public confirmation use an isolated APFS fixture.
#[test]
fn canonical_reopen_uses_exact_private_original_and_preserves_revocation() {
    use std::os::unix::fs::symlink;
    let fixture = ng_runtime_fixture(64);
    ng_publish_revoked(&fixture);
    let roots = &fixture.roots;
    let recovery =
        crate::planning::service::CurrentRecoveryAbortSourceV2::open(&roots.canonical_root)
            .unwrap();
    let writer = recovery
        .store
        .acquire_current_writer_v2(&crate::read_view::acquisition::current_profile())
        .unwrap();
    revoke_current_recovery_abort(
        &recovery.store,
        &recovery.authority,
        &writer,
        &recovery.view,
    )
    .unwrap();
    drop(writer);
    let (barrier, bundle) = runtime_paths(&roots.canonical_root);
    let original_bundle = fs::read(&bundle).unwrap();
    let mut original: Value = serde_json::from_slice(&fs::read(&barrier).unwrap()).unwrap();
    // Projects that share their Git admin and have never stored a local
    // confirmation retain the original v2 mount comparison.
    use std::os::unix::fs::PermissionsExt;
    let admin = roots.canonical_root.join(".git");
    let mode = fs::metadata(&admin).unwrap().permissions();
    fs::set_permissions(&admin, fs::Permissions::from_mode(mode.mode() | 0o020)).unwrap();
    let unconfirmed = read_barrier(&roots.canonical_root).unwrap();
    fs::set_permissions(&admin, mode).unwrap();
    unconfirmed.binding.validate(roots).unwrap();
    let actual = checked_root(&roots.canonical_root).unwrap();
    // A historical v2 original did not record a qualified volume.
    original.as_object_mut().unwrap().remove("canonical_pin");
    original["canonical"]["device"] = json!(actual.device ^ 1);
    let bytes = serde_json::to_vec(&original).unwrap();
    fs::write(&barrier, &bytes).unwrap();
    let physical =
        keelume_git::PhysicalRoots::observe(&roots.canonical_root, &roots.implementation_root)
            .unwrap();
    let generation = runtime_generation(&fixture.store).unwrap();
    let digest = reopen_digest(&bytes);
    let relative =
        reopen_record_path(&generation.generation_id, &digest, CANONICAL_REOPEN_VERSION).unwrap();
    let file = physical.canonical_git_dir().join(&relative);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    let neighbor = file.with_file_name("neighbor.json");
    fs::write(&neighbor, b"{}").unwrap();
    assert!(
        read_barrier(&roots.canonical_root)
            .unwrap()
            .binding
            .validate(roots)
            .is_err()
    );
    symlink(&neighbor, &file).unwrap();
    assert!(read_barrier(&roots.canonical_root).is_err());
    fs::remove_file(&file).unwrap();
    fs::write(&file, b"{").unwrap();
    assert!(read_barrier(&roots.canonical_root).is_err());
    fs::remove_file(&file).unwrap();
    assert!(acquire_snapshot(roots).is_err());

    if let Some(pin) = physical.durable_binding().unwrap() {
        let receipt = CanonicalReopen {
            schema_version: CANONICAL_REOPEN_VERSION,
            host: crate::host_config::HostV1::Codex,
            installed_executable: PathBuf::from("/synthetic/.codex/keelume/0.1.0/bin/keelume"),
            marker_digest: reopen_digest(b"synthetic installation"),
            project: generation.project_id.as_str().to_owned(),
            generation: generation.generation_id.as_str().to_owned(),
            cut: json!(recovery.view.source.cut()),
            barrier_digest: digest,
            bundle_digest: Some(reopen_digest(&original_bundle)),
            original_root: serde_json::from_value(original["canonical"].clone()).unwrap(),
            member_pin: pin,
        };
        let mismatched = CanonicalReopen {
            generation: reopen_digest(b"another generation"),
            ..receipt.clone()
        };
        fs::write(&file, serde_json::to_vec(&mismatched).unwrap()).unwrap();
        assert!(read_barrier(&roots.canonical_root).is_err());
        fs::remove_file(&file).unwrap();
        crate::installation::publish_reopen_record(
            &physical,
            &relative,
            &serde_json::to_vec(&receipt).unwrap(),
        )
        .unwrap();
        assert!(
            read_barrier(&roots.canonical_root)
                .unwrap()
                .binding
                .validate(roots)
                .is_ok()
        );
        assert_eq!(
            acquire_snapshot(roots).err().unwrap().code(),
            "context_revoked"
        );
    }
    assert_eq!(fs::read(barrier).unwrap(), bytes);
    assert_eq!(fs::read(bundle).unwrap(), original_bundle);
}
