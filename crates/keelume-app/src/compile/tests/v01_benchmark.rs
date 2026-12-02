//! Public operation cost observations, registered only in the release libtest.
//! Ordinary debug tests exclude this module; missing release prerequisites fail.

// Reuse raw source declarations only; benchmark transport and timed boundaries
// remain here. No CLI crate dependency or alternate policy is introduced.
#[path = "../../../../keelume-cli/tests/support/mod.rs"]
mod cli_source_fixture;

use crate::test_support::planning::git;
use crate::{
    OpenRequest,
    application::Application,
    query::{QueryRequestV1, ReadQueryV1},
    read_view::{BatchReadDemand, CurrentReadDemand},
};
use keelume_model::{AttemptId, PlanRef, WorkPackageId, WorkPackageSpecRef};
use keelume_store::Store;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

// Bounded no-append observation for the cost-sensitive current fixtures.
// Sealed history is not reread at every Exact; production source guards and
// separate physical tests cover retained-segment integrity.
fn current_segment_tip(root: &Path) -> (Vec<u8>, Vec<u8>) {
    let head = fs::read(root.join(".keelume/segments-v1/head.json")).unwrap();
    let value: Value = serde_json::from_slice(&head).unwrap();
    let ordinal = value["active"]["ordinal"].as_u64().unwrap();
    let active = fs::read(root.join(format!(".keelume/segments-v1/{ordinal:020}.jsonl"))).unwrap();
    (head, active)
}

fn current_encoded_wire_bytes(root: &Path) -> u64 {
    let head: Value =
        serde_json::from_slice(&fs::read(root.join(".keelume/segments-v1/head.json")).unwrap())
            .unwrap();
    let ordinal = head["active"]["ordinal"].as_u64().unwrap();
    head["active"]["before"]["encoded_byte_count"]
        .as_u64()
        .unwrap()
        .checked_add(
            fs::metadata(root.join(format!(".keelume/segments-v1/{ordinal:020}.jsonl")))
                .unwrap()
                .len(),
        )
        .unwrap()
}

const SCALE_TASKS: usize = 1_000;
const NG003_RF_HISTORY_READABLE_SAMPLING: &str = "first-and-target-cuts-v1";
const NG003_RF_HISTORY_TIMING_CONTRACT: &str =
    "sample-readable-nonsample-mutation-historical-exact-v1";

// Call only with a normally acquired current source: Store has checked the
// referenced bodies. These are logical body bytes, never disk-growth estimates.
fn current_tail_body_bytes(source: &keelume_store::current_state::CurrentAcquisitionV2) -> u64 {
    source.checked_tail().fold(0_u64, |total, (event, _)| {
        let body = keelume_model::current::CurrentEventEnvelopeV1::from_payload(&event.payload)
            .unwrap()
            .body;
        total.checked_add(body.byte_length()).unwrap()
    })
}

// First choose a reachable rollover workload from an actual public event size.
// This is a single observation, not a rollover or comparative performance PASS.
#[test]
fn ng004_finding_first_feedback() {
    use crate::application::{ApplicationCommand, ApplicationCommandKind};
    use crate::test_support::{planning, review};
    use crate::work_package_spec::live_candidate_contract::Fixture;
    use keelume_engine::attempt::live::AttemptCurrentCutV1;

    fn persist(path: &Path, report: &Value) {
        fs::write(path, serde_json::to_vec_pretty(report).unwrap()).unwrap();
    }
    fn observe(
        root: &Path,
        path: &Path,
        report: &mut Value,
        label: &str,
        call: impl FnOnce() -> Result<crate::AppOutput, crate::error::AppError>,
    ) -> Value {
        report["stage"] = json!(label);
        persist(path, report);
        crate::read_view::acquisition::take_current_diagnostics();
        crate::mutation::take_current_plan_timings();
        let probe = StoreCostProbe::start(root);
        let started = Instant::now();
        let result = call();
        let endpoint_ns = started.elapsed().as_nanos();
        let encoding_started = Instant::now();
        let value = match &result {
            Ok(output) => output.as_json().clone(),
            Err(error) => json!(error),
        };
        let encoded = serde_json::to_vec_pretty(&value).unwrap();
        let output_encoding_ns = encoding_started.elapsed().as_nanos();
        let endpoint_plus_output_ns = started.elapsed().as_nanos();
        report["calls"].as_array_mut().unwrap().push(json!({
            "label":label,"endpoint_ns":endpoint_ns,
            "output_encoding_ns":output_encoding_ns,
            "endpoint_plus_output_ns":endpoint_plus_output_ns,
            "output_bytes":encoded.len(),"ok":result.is_ok(),"response":value,
            "store_work":probe.snapshot(),
            "acquisition":crate::read_view::acquisition::take_current_diagnostics(),
            "transaction_phase_ns":crate::mutation::take_current_plan_timings()
        }));
        drop(probe);
        persist(path, report);
        result.unwrap();
        value
    }
    fn position(cut: &crate::planning::service::CurrentPlanSourceV2, root: &Path) -> Value {
        let pointer: Value = serde_json::from_slice(
            &fs::read(root.join(".keelume/current-v3/pointer.json")).unwrap(),
        )
        .unwrap();
        let selected = if cut.view.source.used_previous_base() {
            "previous"
        } else {
            "current"
        };
        let anchor = &pointer["body"][selected]["anchor"];
        json!({"cut":cut.view.source.cut(),"base_anchor":anchor,
            "tail_events":cut.view.source.tail().len(),
            "tail_body_bytes":current_tail_body_bytes(&cut.view.source),
            "tail_bytes":cut.view.source.cut().byte_boundary
                .checked_sub(anchor["byte_boundary"].as_u64().unwrap()).unwrap(),
            "rollover_due":cut.view.source.rollover_due()})
    }

    // Diagnostic metadata only, outside endpoint timers. File lengths are
    // logical retained bytes, not allocated disk space or publication work.
    fn save_content_files(root: &Path) -> BTreeMap<String, u64> {
        fn visit(root: &Path, path: &Path, files: &mut BTreeMap<String, u64>) {
            let metadata = fs::symlink_metadata(path).unwrap();
            if metadata.is_dir() {
                for entry in fs::read_dir(path).unwrap() {
                    visit(root, &entry.unwrap().path(), files);
                }
            } else {
                assert!(metadata.is_file(), "unexpected content entry");
                files.insert(
                    path.strip_prefix(root)
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_owned(),
                    metadata.len(),
                );
            }
        }
        let mut files = BTreeMap::new();
        let path = root.join(".keelume/content-v1");
        match fs::symlink_metadata(&path) {
            Ok(_) => visit(root, &path, &mut files),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("content observation failed: {error}"),
        }
        files
    }

    require_release_environment();
    let binary = require_fixed_keelume_binary();
    let mode = env::var("KEELUME_NG004_BENCHMARK_MODE").unwrap_or_else(|_| "first".to_owned());
    assert!(matches!(mode.as_str(), "first" | "byte" | "r3-save"));
    let directory = PathBuf::from(
        env::var_os("KEELUME_NG004_BENCHMARK_DIRECTORY")
            .expect("explicit NG004 first-feedback output directory"),
    );
    assert!(directory.is_absolute());
    let directory = fs::canonicalize(directory).unwrap();
    let checkout = fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
    assert!(!directory.starts_with(checkout));
    let path = directory.join(match mode.as_str() {
        "byte" => "ng004-finding-byte-rollover.json",
        "r3-save" => "ng004-r3-save-feedback.json",
        _ => "ng004-finding-first-feedback.json",
    });
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    let mut report = json!({"schema_version":1,"kind":"ng004-finding-first-feedback",
    "diagnostic_only":true,"completed":false,"work_package_acceptance":false,
    "stage":"public_prerequisites","mode":mode,"calls":[],"setup":{},
    "rollover_positions":[],"natural_byte_rollover_observed":false,
    "binary":binary,"binary_digest":sha256_file(&binary),
    "build_receipt":env::var("KEELUME_V01_BUILD_RECEIPT").unwrap(),
    "environment":{"os":env::consts::OS,"arch":env::consts::ARCH,
        "profile":"release","app_configuration":"test/release"},
    "limitations":[
        "One T1/M1 public Approved WorkPackage and actual InProgress Attempt. First mode records one Finding; byte mode then appends bounded, long-text public Findings until one natural byte rollover. Not percentiles, RF equivalence, speedup, event-count rollover or acceptance.",
        "App endpoint timers include normal acquisition, Git, guards, durability and publication. Complete output cloning/encoding is separately timed. Refresh includes its active query; the refresh-only interval is also reported and must not be added twice.",
        "Setup, request construction/persistence, position observations and report writes are outside endpoint timers; their effects on caches and scheduling are not isolated. Fresh CLI means a new process, not OS-cache cold.",
        "Store counters are same-thread logical work, not physical I/O or subprocess work. Acquisition and transaction intervals overlap. Append is the existing append_artifact_event_and_locator phase, not the complete Finding mutation.",
        "Plan/WorkPackage prerequisites use the established public App lifecycle fixture; their complete setup requests are not separately journaled. Complete Start/Finding requests and known mutation responses are retained. A started call without a returned report remains unknown; reports are not crash-atomic. The disposable fixture is retained for diagnosis, not used as governance authority.",
        "Byte mode uses three valid 16300-byte synthetic Finding text fields, at most 96 records. The bound was originally chosen from an inline-event observation; that old size is not a current wire/body measurement. Current positions count wire plus verified body bytes against the unchanged 4MiB threshold, not a new product limit. Each mutation is followed by a complete active refresh/query; repeated refresh outputs are encoded and checked, then omitted from the growing report. All normal guards and thresholds remain unchanged."
    ]});
    if mode == "r3-save" {
        report["limitations"].as_array_mut().unwrap().push(json!(
            "Opt-in R3 Save: after the shared first Finding, the same A1 receives one genuinely reviewed and Approved scope-only WorkPackage successor. Save preparation, normal Save and query Exact use public App endpoints; no Continue/Submit, interruption or recovery is added. Successor setup is separately reported. Intent/final events and body references are observed after the complete Save, not separately timed. Content-file deltas cover retained content-v1 files only; direct owner references are not a transitive closure or physical I/O count. The existing held Application remains alive. No CLI Save latency, RSS, writer-wait decomposition, RF equivalence or performance PASS is asserted."
        ));
    }
    persist(&path, &report);
    let setup = Instant::now();
    let prepared = std::panic::catch_unwind(|| {
        Fixture::with_plan(planning::with_responsibilities(
            review::plan_with_work_packages(1, None, Vec::new()),
        ))
    });
    report["setup"]["plan_wall_ns"] = json!(setup.elapsed().as_nanos());
    let fixture = match prepared {
        Ok(fixture) => fixture,
        Err(error) => {
            report["fatal_error"] = json!(panic_message(error));
            persist(&path, &report);
            panic!("public Plan setup failed; see {}", path.display());
        }
    };
    report["fixture_root"] = json!(fixture.root.path());
    persist(&path, &report);
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let setup = Instant::now();
        let mut draft = fixture.next_work_package(false);
        draft["candidate"]["workset_policy"] = json!({"version":1,"profile":"none",
            "effective_rules":[],"canonical_projection":"verified-authority-v1"});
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
        git(root, &["add", "--", ".keelume", "src/work_package-0.rs"]);
        git(
            root,
            &["commit", "-qm", "Save actual Approved prerequisite"],
        );
        report["setup"]["work_package_and_git_wall_ns"] = json!(setup.elapsed().as_nanos());
        let cut = fixture.cut();
        let expected = AttemptCurrentCutV1::from_roots(
            cut.view.source.profile(),
            cut.view.source.cut().last_sequence,
            cut.view.source.cut().last_digest.clone().unwrap(),
            &cut.view.initialized().unwrap().roots(),
        )
        .unwrap();
        let start = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"action":"start",
            "operation_epoch":cut.view.initialized().unwrap().bootstrap.operation_epoch(),
            "project_id":"PROJECT","generation_id":cut.store.generation_id(),"operation_id":fixture.operation(),
            "attempt_id":"A1","work_package_spec_ref":cut.view.initialized().unwrap().work_package.latest(&review::work_package_id(0)).unwrap().reference(),
            "actor_reference":"worker-a","implementer_reference":"worker-a","expected":expected,
            "workspace_binding":cut.authority.binding(),"expected_delivery_base":cut.authority.binding().base_commit,
            "continue_from":null,"statement":"Implement the approved synthetic WorkPackage","implementation_successor_from":null});
        drop(cut);
        report["start_original"] = ng003_named_original(&directory, "ng004-first", "start", &start);
        let start_bytes = Fixture::bytes(&start);
        let started = observe(root, &path, &mut report, "start", || {
            crate::attempt::mutation::execute_current_json(fixture.roots(), "start", &start_bytes)
        });
        assert_eq!(started["commit"], "committed");
        assert_eq!(started["publication"]["status"], "complete");

        let opened = Instant::now();
        let mut app = Application::open(fixture.roots(), CurrentReadDemand::Active).unwrap();
        report["application_open_ns"] = json!(opened.elapsed().as_nanos());
        let held = app.read_view();
        let active = || QueryRequestV1::read(ReadQueryV1::Active);
        let before = observe(root, &path, &mut report, "held_active", || {
            app.query(&held, active())
        });
        assert_eq!(before["attempts"][0]["eligibility"], "eligible");
        let cli_started = Instant::now();
        let cli = Command::new(&binary)
            .arg("--json")
            .arg("--project-root")
            .arg(root)
            .arg("--implementation-root")
            .arg(root)
            .args(["query", "active"])
            .output()
            .unwrap();
        let cli_wall_ns = cli_started.elapsed().as_nanos();
        fs::write(directory.join("fresh-active.stdout.json"), &cli.stdout).unwrap();
        fs::write(directory.join("fresh-active.stderr.txt"), &cli.stderr).unwrap();
        report["fresh_cli_active"] = json!({"wall_ns":cli_wall_ns,"exit_code":cli.status.code(),
            "stdout_bytes":cli.stdout.len(),"stderr_bytes":cli.stderr.len()});
        persist(&path, &report);
        assert!(cli.status.success());
        let cli: Value = serde_json::from_slice(&cli.stdout).unwrap();
        assert_eq!(cli["data"], before);

        let cut = fixture.cut();
        report["before_finding"] = position(&cut, root);
        let owners = cut.view.initialized().unwrap();
        let record = owners
            .attempt
            .record(&AttemptId::new("A1").unwrap())
            .unwrap();
        let qualified = owners
            .work_package
            .qualified_approval(&owners.planning, record.work_package_id())
            .unwrap()
            .unwrap();
        let finding = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "operation_epoch":owners.bootstrap.operation_epoch(),
            "project_id":"PROJECT","generation_id":cut.store.generation_id(),"operation_id":fixture.operation(),
            "actor_reference":"worker-a","work_package_id":record.work_package_id(),"finding_id":"F-1",
            "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
            "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
            "work_package_qualification_root":qualified.qualification_root(),
            "origin":{"attempt_id":"A1","attempt_record_root":record.root(),
                "binding_root":record.binding_root(),"candidate_root":null},
            "origin_role":"implementer","category":"optimization","acceptance_ids":[],
            "source_reference":"fixture://finding-first-feedback","source_excerpt":"Observed repeated work",
            "source_digest":null,"summary":"A nonblocking observation retained for later evaluation"});
        drop(cut);
        report["finding_original"] =
            ng003_named_original(&directory, "ng004-first", "finding", &finding);
        let bytes = Fixture::bytes(&finding);
        let recorded = observe(root, &path, &mut report, "finding_record", || {
            app.execute(ApplicationCommand::from_json_v1(
                ApplicationCommandKind::Finding(crate::finding::api::FindingActionV1::Record),
                &bytes,
            )?)
        });
        assert_eq!(recorded["commit"], "committed");
        assert_eq!(recorded["publication"]["status"], "complete");
        let mut refresh_ns = 0;
        let after = observe(root, &path, &mut report, "refresh_and_active", || {
            let started = Instant::now();
            let refreshed = app.refresh(&held)?;
            refresh_ns = started.elapsed().as_nanos();
            app.query(&refreshed, active())
        });
        report["refresh_only_ns"] = json!(refresh_ns);
        assert_eq!(
            after["attempts"][0]["findings"]["applicable"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(app.query(&held, active()).unwrap().as_json(), &before);
        let mut cut = fixture.cut();
        report["after_finding"] = position(&cut, root);
        assert_eq!(
            report["after_finding"]["cut"]["last_sequence"]
                .as_u64()
                .unwrap(),
            report["before_finding"]["cut"]["last_sequence"]
                .as_u64()
                .unwrap()
                + 1
        );
        let event_bytes = report["after_finding"]["cut"]["byte_boundary"]
            .as_u64()
            .unwrap()
            - report["before_finding"]["cut"]["byte_boundary"]
                .as_u64()
                .unwrap();
        let (event, _) = cut.view.source.checked_tail().last().unwrap();
        let body_bytes =
            keelume_model::current::CurrentEventEnvelopeV1::from_payload(&event.payload)
                .unwrap()
                .body
                .byte_length();
        report["finding_event_bytes"] = json!(event_bytes);
        report["finding_body_bytes"] = json!(body_bytes);
        report["conditional_events_per_4mib_at_this_size"] =
            json!((4 * 1024 * 1024u64).div_ceil(event_bytes.checked_add(body_bytes).unwrap()));
        report["event_size_projection_limit"] = json!(
            "Arithmetic over this wire plus verified body size only; later events/state may grow. Body size is logical content, not disk growth. This is not a measured rollover or a proof that another public route cannot reach 1024 events."
        );
        if mode == "byte" {
            for index in 0..96 {
                let before = position(&cut, root);
                let due = cut.view.source.rollover_due();
                if due {
                    assert!(
                        before["tail_bytes"]
                            .as_u64()
                            .unwrap()
                            .checked_add(before["tail_body_bytes"].as_u64().unwrap())
                            .unwrap()
                            >= 4 * 1024 * 1024
                    );
                    assert!(before["tail_events"].as_u64().unwrap() < 1024);
                }
                let owners = cut.view.initialized().unwrap();
                let record = owners
                    .attempt
                    .record(&AttemptId::new("A1").unwrap())
                    .unwrap();
                let qualified = owners
                    .work_package
                    .qualified_approval(&owners.planning, record.work_package_id())
                    .unwrap()
                    .unwrap();
                let mut request = finding.clone();
                request["operation_id"] = json!(fixture.operation());
                request["finding_id"] = json!(format!("F-BYTE-{index:03}"));
                request["expected_planning_root"] = json!(owners.planning.root());
                request["expected_work_package_root"] = json!(owners.work_package.root());
                request["expected_attempt_root"] = json!(owners.attempt.root());
                request["expected_finding_root"] = json!(owners.finding.root());
                request["work_package_qualification_root"] = json!(qualified.qualification_root());
                request["origin"] = json!({"attempt_id":record.id(),
                    "attempt_record_root":record.root(),"binding_root":record.binding_root(),
                    "candidate_root":record.candidate_root()});
                request["source_reference"] = json!(format!("fixture://{}", "r".repeat(16290)));
                request["source_excerpt"] = json!("e".repeat(16300));
                request["summary"] = json!("s".repeat(16300));
                drop(cut);
                let label = format!("byte-{index:03}");
                report["current_finding_original"] =
                    ng003_named_original(&directory, "ng004-byte", &label, &request);
                let bytes = Fixture::bytes(&request);
                let held = app.read_view();
                let mutation_label = if due {
                    "byte_rollover_mutation"
                } else {
                    "byte_finding_mutation"
                };
                let result = observe(root, &path, &mut report, mutation_label, || {
                    app.execute(ApplicationCommand::from_json_v1(
                        ApplicationCommandKind::Finding(
                            crate::finding::api::FindingActionV1::Record,
                        ),
                        &bytes,
                    )?)
                });
                assert_eq!(result["commit"], "committed");
                assert_eq!(result["publication"]["status"], "complete");
                let mut refresh_ns = 0;
                let result = observe(root, &path, &mut report, "byte_refresh_and_active", || {
                    let started = Instant::now();
                    let refreshed = app.refresh(&held)?;
                    refresh_ns = started.elapsed().as_nanos();
                    app.query(&refreshed, active())
                });
                assert_eq!(
                    result["attempts"][0]["findings"]["applicable"]
                        .as_array()
                        .unwrap()
                        .len(),
                    index + 2
                );
                assert_eq!(app.query(&held, active()).unwrap().as_json()["attempts"][0]
                    ["findings"]["applicable"].as_array().unwrap().len(), index + 1);
                let observation = report["calls"].as_array_mut().unwrap().last_mut().unwrap();
                observation["response"] = Value::Null;
                observation["response_retention"] =
                    json!("complete encoding and facts checked; repeated output omitted");
                observation["refresh_only_ns"] = json!(refresh_ns);
                cut = fixture.cut();
                let after = position(&cut, root);
                assert_eq!(
                    after["cut"]["last_sequence"].as_u64().unwrap(),
                    before["cut"]["last_sequence"].as_u64().unwrap() + 1
                );
                let original = report["current_finding_original"].clone();
                report["rollover_positions"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({
                    "index":index,"before":before,"after":after,"rollover_expected":due,
                    "request":original}));
                if due {
                    assert_eq!(
                        after["base_anchor"]["sequence"],
                        before["cut"]["last_sequence"]
                    );
                    assert_eq!(after["tail_events"], 1);
                    assert_eq!(after["rollover_due"], false);
                    report["natural_byte_rollover_observed"] = json!(true);
                    break;
                }
                assert_eq!(after["base_anchor"], before["base_anchor"]);
                persist(&path, &report);
            }
            assert_eq!(
                report["natural_byte_rollover_observed"], true,
                "bounded diagnostic did not reach the unchanged byte threshold"
            );
        }
        drop(cut);
        if mode == "r3-save" {
            use keelume_engine::attempt::live::{
                AttemptEventReadV1, save::intent::AttemptSaveIntentReadV1,
            };

            report["stage"] = json!("save_successor_setup");
            persist(&path, &report);
            let setup = Instant::now();
            let mut successor = fixture.next_work_package(false);
            successor["candidate"]["allowed_paths"]
                .as_array_mut()
                .unwrap()
                .push(json!("tests"));
            fixture.work_package("save", &successor).unwrap();
            fixture
                .work_package("freeze", &fixture.next_work_package(true))
                .unwrap();
            fixture.pass_work_package_reviews_for(&review::work_package_id(0));
            let approval = fixture.work_package_approval(
                "human",
                fixture.human_work_package_decision("human", "direct", json!([])),
            );
            report["save_successor_approval_original"] =
                ng003_named_original(&directory, "ng004-r3-save", "approval", &approval);
            match fixture.work_package("approve", &approval) {
                Ok(output) => report["save_successor_approval"] = output,
                Err(error) => {
                    // A durable successor may invalidate A1's automatic
                    // publication. Retain the actual error and confirm its
                    // original receipt, as in current_continuation_history.
                    let error = json!(error);
                    report["save_successor_approval_error"] = error.clone();
                    persist(&path, &report);
                    assert_eq!(error["committed"]["publication"], "recovery_required");
                    let exact = crate::planning::api::query_operation_json(
                        fixture.roots(),
                        &Fixture::bytes(&approval),
                    )
                    .unwrap();
                    assert_eq!(exact.as_json()["receipt"], error["committed"]["receipt"]);
                    report["save_successor_approval_exact"] = exact.as_json().clone();
                }
            }
            report["setup"]["save_successor_wall_ns"] = json!(setup.elapsed().as_nanos());

            fs::write(
                root.join("src/work_package-0.rs"),
                b"// observed controlled save\n",
            )
            .unwrap();
            let before = fixture.cut();
            let owners = before.view.initialized().unwrap();
            let id = AttemptId::new("A1").unwrap();
            let original_record = owners.attempt.record(&id).unwrap().as_json();
            let qualified = owners
                .work_package
                .qualified_approval(&owners.planning, &review::work_package_id(0))
                .unwrap()
                .unwrap();
            assert_ne!(
                qualified.approved_ref(),
                owners.attempt.record(&id).unwrap().work_package_spec_ref()
            );
            let prepare = json!({
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":3,
                "project_id":"PROJECT","generation_id":before.store.generation_id(),
                "operation_epoch":owners.bootstrap.operation_epoch(),
                "operation_id":fixture.operation(),"actor_reference":"worker-a",
                "attempt_id":"A1","target_work_package_spec_ref":qualified.approved_ref(),
                "paths":["src/work_package-0.rs"],
                "metadata":{
                    "author":{"name":"Save witness","email":"save@example.invalid",
                        "seconds_since_epoch":1700000000,"utc_offset_minutes":0},
                    "committer":{"name":"Save witness","email":"save@example.invalid",
                        "seconds_since_epoch":1700000000,"utc_offset_minutes":0},
                    "message":"Retain the observed original-scope contribution",
                    "intent_digest":{"kind":"intent_digest"}
                }
            });
            report["before_save_prepare"] = position(&before, root);
            drop(before);
            report["save_prepare_original"] =
                ng003_named_original(&directory, "ng004-r3-save", "prepare", &prepare);
            let bytes = Fixture::bytes(&prepare);
            let prepared = observe(root, &path, &mut report, "save_prepare", || {
                crate::attempt::mutation::save_prepare(fixture.roots(), &bytes)
            });
            assert_eq!(prepared["write_authorized"], false);
            let mut input = prepared["save_input"].clone();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            let authorization = &mut input["request"]["save_authorization"];
            authorization["original_text"] =
                json!("Save only the observed original-scope bytes in this synthetic fixture.");
            authorization["source_locator"] = json!("fixture://r3-save-declaration");
            authorization["issuer_reference"] = json!("human");
            authorization["restrictions"]["original_text"] =
                json!("No editing, expanded scope, continuation or ordinary lease.");
            authorization["valid_from_ms"] = json!(now - 1000);
            authorization["expires_at_ms"] = json!(now + 300000);
            report["save_original"] =
                ng003_named_original(&directory, "ng004-r3-save", "save", &input);

            let before = fixture.cut();
            report["before_save"] = position(&before, root);
            assert_eq!(
                report["before_save"]["cut"],
                report["before_save_prepare"]["cut"]
            );
            let sequence = before.view.source.cut().last_sequence;
            let wire_before = current_encoded_wire_bytes(root);
            let content_before = save_content_files(root);
            drop(before);
            let bytes = Fixture::bytes(&input);
            let saved = observe(root, &path, &mut report, "normal_save", || {
                crate::attempt::mutation::execute_current_json(fixture.roots(), "save", &bytes)
            });
            assert_eq!(saved["commit"], "committed");
            assert_eq!(saved["publication"]["reason"], "controlled_save");
            assert_eq!(saved["receipt"]["ordinary_write_authorized"], false);

            let after = fixture.cut();
            report["after_save"] = position(&after, root);
            assert_eq!(after.view.source.cut().last_sequence, sequence + 2);
            let mut rows = Vec::new();
            let mut direct_refs = BTreeMap::new();
            let mut event_wire_bytes = 0_u64;
            let mut body_bytes = 0_u64;
            for (event, payload) in after
                .view
                .source
                .checked_tail()
                .filter(|(event, _)| event.sequence > sequence)
            {
                let body =
                    keelume_model::current::CurrentEventEnvelopeV1::from_payload(&event.payload)
                        .unwrap()
                        .body;
                let references = match payload.route.as_str() {
                    "attempt_save_intent" => {
                        AttemptSaveIntentReadV1::from_payload(after.view.source.profile(), payload)
                            .unwrap()
                            .content_references()
                    }
                    "attempt_save" => {
                        AttemptEventReadV1::from_payload(after.view.source.profile(), payload)
                            .unwrap()
                            .content_references()
                    }
                    route => panic!("unexpected Save event: {route}"),
                };
                let wire_bytes = keelume_model::canonicalize_json_value_v1(&json!(event))
                    .unwrap()
                    .len() as u64
                    + 1;
                event_wire_bytes += wire_bytes;
                body_bytes += body.byte_length();
                for reference in references.iter().chain(std::iter::once(&body)) {
                    if let Some(previous) = direct_refs
                        .insert(reference.digest().as_str().to_owned(), reference.clone())
                    {
                        assert_eq!(previous, *reference);
                    }
                }
                rows.push(json!({
                    "route":payload.route,"event":event,
                    "event_receipt":keelume_model::event::EventReceipt::from(event),
                    "first_result":payload.first_result.as_value(),
                    "canonical_wire_bytes":wire_bytes,
                    "body":body,"direct_owner_references":references
                }));
            }
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0]["route"], "attempt_save_intent");
            assert_eq!(rows[1]["route"], "attempt_save");
            assert_eq!(rows[1]["event_receipt"], saved["receipt"]["event"]);
            assert_eq!(
                event_wire_bytes,
                current_encoded_wire_bytes(root) - wire_before
            );
            let record = after
                .view
                .initialized()
                .unwrap()
                .attempt
                .record(&id)
                .unwrap()
                .as_json();
            assert_eq!(record["binding"], original_record["binding"]);
            assert_eq!(record["checkpoint"], original_record["checkpoint"]);
            assert_eq!(
                record["saved_candidates"].as_array().unwrap().len(),
                original_record["saved_candidates"]
                    .as_array()
                    .unwrap()
                    .len()
                    + 1
            );
            drop(after);
            let content_after = save_content_files(root);
            for (path, bytes) in &content_before {
                assert_eq!(content_after.get(path), Some(bytes));
            }
            let new_files = content_after
                .iter()
                .filter(|(path, _)| !content_before.contains_key(*path))
                .map(|(path, bytes)| json!({"path":path,"bytes":bytes}))
                .collect::<Vec<_>>();
            report["save_delta"] = json!({
                "events":rows,"event_count":2,"wire_bytes":event_wire_bytes,
                "body_bytes":body_bytes,
                "direct_unique_references":direct_refs.values().collect::<Vec<_>>(),
                "direct_unique_reference_count":direct_refs.len(),
                "direct_unique_reference_bytes":
                    direct_refs.values().map(|r|r.byte_length()).sum::<u64>(),
                "content_file_count_before":content_before.len(),
                "content_file_count_after":content_after.len(),
                "new_content_files":new_files,
                "new_content_bytes":content_after.values().sum::<u64>()
                    - content_before.values().sum::<u64>(),
                "reference_scope":"The two events' direct owner ContentRefs plus their bodies; not a transitive closure. New files are observed across the whole Save and are not assigned separate intent/final timings."
            });
            persist(&path, &report);
            let tip = current_segment_tip(root);
            let bytes = Fixture::bytes(&input["request"]);
            let exact = observe(root, &path, &mut report, "save_query_exact", || {
                crate::planning::api::query_operation_json(fixture.roots(), &bytes)
            });
            assert_eq!(exact["outcome"], "exact");
            assert_eq!(exact["receipt"], saved["receipt"]);
            assert_eq!(current_segment_tip(root), tip);
            assert_eq!(save_content_files(root), content_after);
        }
    }));
    if let Err(error) = outcome {
        report["fatal_error"] = json!(panic_message(error));
    } else {
        report["completed"] = json!(true);
        report["stage"] = json!("complete");
    }
    report["fixture_retained_for_next_observation"] = json!(true);
    std::mem::forget(fixture);
    persist(&path, &report);
    println!("{}", serde_json::to_string(&report).unwrap());
    assert_eq!(
        report["completed"],
        true,
        "diagnostic incomplete: {}",
        path.display()
    );
}

const NG003_LANES: [&str; 10] = [
    "plan_query",
    "work_package_query",
    "preparation_context",
    "review_packet",
    "work_package_save_readable",
    "work_package_save_exact",
    "review_record_readable",
    "review_correct_readable",
    "operation_exact",
    "operation_missing",
];

#[test]
fn ng003_benchmark() {
    require_release_environment();
    let binary = require_fixed_keelume_binary();
    let mode = env::var("KEELUME_NG003_BENCHMARK_MODE").expect("runner supplies NG003 mode");
    assert!(matches!(mode.as_str(), "strict" | "collect"));
    let directory = PathBuf::from(
        env::var_os("KEELUME_NG003_BENCHMARK_DIRECTORY")
            .expect("runner supplies NG003 output directory"),
    );
    let directory = benchmark_run_directory(&directory).expect("runner-approved benchmark output");
    let workload = env::var("KEELUME_NG003_BENCHMARK_WORKLOAD")
        .unwrap_or_else(|_| "public-history".to_owned());
    assert!(matches!(
        workload.as_str(),
        "public-history"
            | "review-scale"
            | "rf-declaration-probe"
            | "rf-review-history"
            | "rf-first-feedback"
            | "rf-count-history"
    ));
    if workload == "rf-count-history" {
        assert_eq!(mode, "collect", "Named history-count diagnostics only");
        ng003_rf_count_history(false);
        return;
    }
    if workload == "rf-first-feedback" {
        assert_eq!(mode, "collect", "First feedback is diagnostic only");
        ng003_rf_first_feedback(false);
        return;
    }
    if workload == "rf-review-history" {
        assert_eq!(
            mode, "collect",
            "RF-shaped review history is diagnostic only"
        );
        let run_path = directory.join("ng003-rf-review-history-run.json");
        assert!(!run_path.exists());
        let declaration = ng003_rf_history_original(
            &directory,
            "declaration",
            &scale_plan(1, "draft", SCALE_TASKS),
        );
        let mut report = json!({
            "schema_version":1,"kind":"ng003-rf-review-history","mode":"collect",
            "readable_sampling":NG003_RF_HISTORY_READABLE_SAMPLING,
            "timing_contract":NG003_RF_HISTORY_TIMING_CONTRACT,
            "completed":false,"stage":"public_seed_and_history","fatal_error":null,
            "diagnostic_only":true,"work_package_acceptance":false,"performance_comparison":"not_evaluated",
            "fixture":{"kind":"rf-review-history-t1000-m1-v1","plan_work_packages":1000,
                "retained_tracks":1,"target_cuts":[10000,100000],"history_route":"work_package_review_correct",
                "history_work_package":"T-1","history_slot":"verification_primary","sample_events":0},
            "environment":{"profile":"release","app_configuration":"test/release",
                "keelume_binary":binary,"keelume_binary_digest":sha256_file(&binary),"os":env::consts::OS,"arch":env::consts::ARCH},
            "declaration_original":declaration,"witness_original":null,
            "limitations":[
                "T counts current Plan-declared WorkPackages; M counts retained WorkPackageSpec tracks. The current scale_plan producer expresses the RF chain/frontier/dense all_work_packages shape before mapping project_id V01 to PROJECT.",
                "Exact N counts every seed, generated and public bridge event. Read-only cut samples add zero events. N=100000 qualifies only this legal correction distribution, not candidate-heavy history or 100000 public transactions.",
                "Only the first correction and actual N=10000/N=100000 bridges include fresh complete review-packet and pretty output. Nonsample bridge wall time is mutation-only; historical Exact is separately scoped. This loses nonsample-cut public packet, serializer and visibility coverage and is not an equivalent-endpoint speedup. Read-only cut samples remain single observations, not p95.",
                "Generated setup omits per-event public transaction work. Small byte-bounded chunks may multiply cold acquisition and bridge costs; chunking is not a performance guarantee.",
                "Stop/failure is incomplete, never a waived V15. Complete original requests and returned receipts are external; a started request without a return is unknown and requires actual-effect inspection. No pause workflow or automatic recovery is introduced."
            ]
        });
        fs::write(&run_path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ng003_task4_generated_chunks(Ng003GeneratedWitness::RfReviewHistory)
        })) {
            Ok(witness) => {
                let path = directory.join("ng003-generated-rf-review-history.json");
                report["witness_original"] = json!({"path":path,
                    "bytes":fs::metadata(&path).unwrap().len(),"digest":sha256_file(&path)});
                for key in ["completed", "stage", "fatal_error"] {
                    report[key] = witness[key].clone();
                }
            }
            Err(error) => {
                report["fatal_error"] = json!(panic_message(error));
                report["stage"] = json!("public_seed_failed");
            }
        }
        fs::write(&run_path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
        println!("{}", serde_json::to_string(&report).unwrap());
        assert_eq!(
            report["completed"],
            true,
            "RF review history incomplete; see {}",
            run_path.display()
        );
        return;
    }
    if workload == "rf-declaration-probe" {
        assert_eq!(mode, "collect", "RF declaration probe is diagnostic only");
        // This declaration-sized preflight precedes Fixture::with_plan: that
        // constructor already asks for a complete public Plan review packet.
        let original = scale_plan(1, "draft", SCALE_TASKS);
        let declaration = directory.join("ng003-rf-declaration-plan.json");
        let run_path = directory.join("ng003-rf-declaration-probe-run.json");
        assert!(!declaration.exists() && !run_path.exists());
        fs::write(&declaration, serde_json::to_vec(&original).unwrap()).unwrap();
        let refs = original["responsibility_contract"]["definitions"][0]["source_refs"]
            .as_array()
            .unwrap()
            .len();
        let disposition = env::var("KEELUME_NG003_RF_PROBE_OUTPUT_DISPOSITION").ok();
        let permitted = disposition.as_deref() == Some("attempt-full-output");
        let mut report = json!({
            "schema_version":1,"kind":"ng003-rf-declaration-probe","mode":"collect",
            "completed":false,"stage":"resource_preflight","fatal_error":null,
            "diagnostic_only":true,"work_package_acceptance":false,
            "performance_comparison":"not_evaluated","large_generator_ready":false,
            "fixture":{"kind":"rf-declaration-t1000-m1-v1","plan_work_packages":1000,
                "retained_tracks":1,"generated_events":8,"public_bridges":1,
                "history_route":"work_package_review_correct","history_work_package":"T-1",
                "history_slot":"verification_primary","final_ten_lane_samples":false},
            "environment":{"profile":"release","app_configuration":"test/release",
                "keelume_binary":binary,"keelume_binary_digest":sha256_file(&binary),
                "os":env::consts::OS,"arch":env::consts::ARCH},
            "declaration_original":{"path":declaration,"bytes":fs::metadata(&declaration).unwrap().len(),
                "digest":sha256_file(&declaration)},
            "resource_preflight":{"disposition":disposition,"execution_requested":permitted,
                "available_memory_bytes":null,"peak_memory_bound_bytes":null,
                "counts":{"requirements":original["requirements"].as_array().unwrap().len(),
                    "work_packages":original["milestones"][0]["work_package_ids"].as_array().unwrap().len(),
                    "dependency_edges":original["execution_dependencies"].as_array().unwrap().len(),
                    "frontier_work_packages":original["selected_frontier"].as_array().unwrap().len(),
                    "responsibility_definitions":1,"declared_source_refs":refs,
                    "all_work_packages_support_targets":1000,
                    "source_ref_support_pairs":refs.checked_mul(1000).unwrap()},
                "actual_required_output_bytes":null,
                "scope":"One explicit diagnostic resource disposition, not a performance gate or evidence that memory is sufficient. No large public preparation has run at preflight."},
            "mapping":{"project_id":{"from":"V01","to":"PROJECT"},
                "work_package_ids":"unchanged","declaration_fields":"current Keelume declaration fields unchanged except project_id",
                "execution":"NG public declaration/review/decision transport and cooperative fixture roles; no legacy native-source or Attempt premise"},
            "witness_original":null,
            "limitations":[
                "RF declares 1000 WorkPackages but creates one approved WorkPackageSpec and an Attempt; this probe retains one Frozen WorkPackage and one review slot. Neither is 1000 retained WorkPackageSpecs.",
                "RF chain/frontier/non_goals/dense all_work_packages responsibility are preserved. Required full NG output is not RF active/Capsule summary output and does not establish equivalent-work speedup.",
                "Eight production-admitted corrections are setup, not eight public transactions or crash qualification; the bridge and historical Exact calls use public endpoints.",
                "A successful short window is not 10k/100k qualification. Setup, bucket-prefix checks, sync, rollover and complete output remain costs, including costs omitted by generated setup.",
                "Initial Fixture constructor failure is outside the helper's retained-fixture catch; this run report records that stage, not complete recovery."
            ]
        });
        fs::write(&run_path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
        if permitted {
            report["stage"] = json!("public_seed_and_probe");
            fs::write(&run_path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                ng003_task4_generated_chunks(Ng003GeneratedWitness::RfDeclarationProbe)
            }));
            match outcome {
                Ok(witness) => {
                    let path = directory.join("ng003-generated-rf-declaration-probe.json");
                    report["witness_original"] = json!({"path":path,
                        "bytes":fs::metadata(&path).unwrap().len(),"digest":sha256_file(&path)});
                    report["completed"] = witness["completed"].clone();
                    report["stage"] = witness["stage"].clone();
                    report["fatal_error"] = witness["fatal_error"].clone();
                    report["resource_preflight"]["actual_required_output_bytes"] =
                        witness["observations"]
                            .as_array()
                            .and_then(|rows| rows.iter().find(|row| row["phase"] == "A_bridge"))
                            .map_or(Value::Null, |row| row["readable_output_bytes"].clone());
                }
                Err(error) => {
                    report["fatal_error"] = json!(panic_message(error));
                    report["stage"] = json!("public_seed_or_probe_failed");
                }
            }
        } else {
            report["incomplete_reason"] = json!(
                "Full-output resource disposition absent or unrecognized. No public fixture was constructed; required packet expansion and available memory remain unmeasured."
            );
        }
        fs::write(&run_path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
        // Only this compact report enters libtest stdout. Large complete
        // readable JSON remains an external original with bytes and digest.
        println!("{}", serde_json::to_string(&report).unwrap());
        assert_eq!(
            report["completed"],
            true,
            "RF declaration probe incomplete; see {}",
            run_path.display()
        );
        return;
    }
    if workload == "review-scale" {
        assert_eq!(mode, "collect", "review-scale is a bounded diagnostic only");
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ng003_task4_generated_chunks(Ng003GeneratedWitness::ReviewScale)
        }));
        let (witness, fatal) = match outcome {
            Ok(report) => {
                let error = report["fatal_error"].as_str().map(str::to_owned);
                (report, error)
            }
            Err(error) => (Value::Null, Some(panic_message(error))),
        };
        let report = json!({
            "schema_version":2,"kind":"ng003-review-scale-benchmark","mode":"collect",
            "fixture":{"kind":"ng003-review-scale-v1","plan_work_packages":4,"retained_tracks":4,
                "chunk_schedule":[32,480,32],"skippable_chunk":"B","generated_event_limit":544},
            "environment":{"profile":"release","app_configuration":"test/release",
                "os":env::consts::OS,"arch":env::consts::ARCH,
                "keelume_binary":binary,"keelume_binary_digest":sha256_file(&binary),
                "setup":"Public Bootstrap/Approved selected Plan, three Frozen WorkPackages, one Draft and one actual recorded verification_primary slot; then production-admitted generated correction chunks and public bridges. Setup and diagnostic costs are retained.",
                "cold_definition":"Fresh public App/Store acquisition in release libtest, not fresh CLI startup or OS-cache cold.",
                "readable_boundary":"Each bridge includes public review-correct, fresh public review-packet, exact new result/operation visibility and pretty JSON serialization. Final ten lanes reuse the existing NG readable/Exact boundaries.",
                "comparability":"Fixed-candidate review-heavy history, not RF inert history, candidate-heavy growth, 1k retained WorkPackages, 100k public transactions or human research."},
            "witness":witness,"fatal_error":fatal,
            "diagnostic_only":true,"work_package_acceptance":false,"performance_comparison":"not_evaluated"
        });
        println!("{}", serde_json::to_string(&report).unwrap());
        assert!(
            fatal.is_none() && report["witness"]["completed"] == true,
            "bounded review-scale incomplete; retained diagnostics are not qualification"
        );
        return;
    }
    let count = if mode == "strict" { 20 } else { 3 };
    let mut scales = Vec::new();
    let mut fatal = None;
    for (name, drafts) in [("small", 1), ("medium", 16), ("large", 64)] {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ng003_scale(&directory, name, drafts, count, mode == "collect")
        })) {
            Ok(scale) => scales.push(scale),
            Err(error) => {
                fatal = Some(format!(
                    "{name} setup/measurement: {}",
                    panic_message(error)
                ));
                break;
            }
        }
    }
    let report = json!({"schema_version":1,"kind":"ng003-public-operation-benchmark","mode":mode,
        "fixture":{"kind":"ng003-public-owners-v1","scale_dimension":"public WorkPackage draft history and cumulative participant provenance","drafts":[1,16,64]},
        "environment":{"profile":"release","app_configuration":"test/release","os":env::consts::OS,"arch":env::consts::ARCH,
            "keelume_binary":binary,"keelume_binary_digest":sha256_file(&binary),
            "setup":"Genuine public Bootstrap, Plan draft/freeze/review/approve/select, 20 independent Frozen review WorkPackages and one Draft save WorkPackage, with public WorkPackage history; strict and collect share the fixture definition. Temporary fixture allocation precedes the setup clock.",
            "cold_definition":"Each timed call decodes original bytes at a public App endpoint and freshly acquires Store/current owners; no retained App view. In-process release libtest with test counters, not fresh CLI startup or OS-page-cache cold.",
            "readable_boundary":"The *_readable mutation samples include the mutation, fresh public current-query or review-packet reopening, checking the new result is visible, and pretty JSON serialization of both outputs. work_package_save_exact instead executes the unchanged original save bytes through the public mutation endpoint, checks the first receipt and historical publication, and pretty-serializes that response without a fresh save or read-after. Read-only samples include complete pretty JSON output; packet bundles are not expanded for timing.",
            "installed_binary_role":"verified release prerequisite binding; samples execute this release libtest's public App functions, not the installed CLI process"},
        "scales":scales,"fatal_error":fatal});
    println!("{}", serde_json::to_string(&report).unwrap());
    assert!(fatal.is_none(), "NG003 fixture failed: {fatal:?}");
}

// Outside measured intervals; the product's Git/PATH selection is unchanged.
fn ng003_git_tool_selection() -> Value {
    let observe = |program: &str, arguments: &[&str]| match Command::new(program)
        .args(arguments)
        .env("LC_ALL", "C")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
    {
        Ok(output) => json!({
            "program":program,"arguments":arguments,
            "exit_code":output.status.code(),"success":output.status.success(),
            "stdout":String::from_utf8_lossy(&output.stdout),
            "stderr":String::from_utf8_lossy(&output.stderr),"spawn_error":null
        }),
        Err(error) => json!({
            "program":program,"arguments":arguments,
            "exit_code":null,"success":false,"stdout":null,"stderr":null,
            "spawn_error":error.to_string()
        }),
    };
    json!({
        "path":env::var_os("PATH").map(|value| value.to_string_lossy().into_owned()),
        "developer_dir_is_set":env::var_os("DEVELOPER_DIR").is_some(),
        "path_lookup":observe("/bin/sh", &["-c", "command -v git"]),
        "version":observe("git", &["--version"]),
        "exec_path":observe("git", &["--exec-path"]),
        "scope":"Read-only observations under inherited PATH, outside measured intervals. Shell command-v reports the PATH entry, not a launcher's eventual executable; version and exec-path are actual Command::new(git) outputs. No PATH or DEVELOPER_DIR override."
    })
}

#[test]
fn ng003_plan_transaction_phase_diagnostic() {
    use crate::planning::api::{PlanningActionV1 as PlanAction, PlanningRequestV1};
    use crate::test_support::{planning as fixture_data, review as declarations};
    use crate::work_package_spec::live_candidate_contract::Fixture;

    require_release_environment();
    let binary = require_fixed_keelume_binary();
    let directory = PathBuf::from(
        env::var_os("KEELUME_NG003_BENCHMARK_DIRECTORY")
            .expect("explicit Plan transaction diagnostic output directory"),
    );
    assert!(directory.is_absolute());
    let directory = fs::canonicalize(directory).unwrap();
    let checkout = fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
    assert!(!directory.starts_with(checkout));
    let report_path = directory.join("ng003-plan-transaction-phases.json");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&report_path)
        .unwrap();
    let requests_path = directory.join("fixture-seed-requests.jsonl");
    let outcomes_path = directory.join("fixture-seed-outcomes.jsonl");
    let locator_path = directory.join("fixture-seed-root.json");
    let persist = |report: &Value| {
        fs::write(&report_path, serde_json::to_vec_pretty(report).unwrap()).unwrap();
    };
    let mut report = json!({
        "schema_version":1,"kind":"ng003-plan-transaction-phase-diagnostic",
        "diagnostic_only":true,"performance_acceptance":false,"work_package_acceptance":false,
        "completed":false,"stage":"before_seed","fatal_error":null,"pending":null,
        "fixture_locator":locator_path,"fixture_retained_for_diagnosis":false,
        "request_journal":requests_path,"outcome_journal":outcomes_path,
        "dimensions":{"work_packages":1,"milestones":1,"attempts":0,"inert_padding":0},
        "environment":{
            "profile":"release","app_configuration":"test/release",
            "os":env::consts::OS,"arch":env::consts::ARCH,
            "verified_binary":binary,"verified_binary_digest":sha256_file(&binary),
            "binary_role":"Verified environment prerequisite only; this diagnostic calls public App functions, not the CLI.",
            "git_tool_selection":ng003_git_tool_selection()
        },
        "seed_transaction_phase_ns":[],"seed_nested_check_intervals":[],"mutations":[],"exact":[],
        "unknown":{"plan_store_counts":null,"hash_bytes":null,"rss_bytes":null,
            "git_process_counts":null,"git_internal_ns":null},
        "limitations":[
            "One fresh retained T1/M1 App fixture, not a CLI sample, paired speedup, percentile or performance acceptance.",
            "The existing constructor performs public Bootstrap, Plan save/freeze, four durable review records, approval and selection; its original negative controls remain unchanged.",
            "Journal public_call_wall_ns measures App execution after request decoding and before outcome-journal persistence. It excludes response pretty serialization.",
            "Transaction phases partition execute_current_plan_inner and are nested inside the journal App wall. Do not add their sum to that wall or sum unrelated acquisition timers.",
            "Opt-in check intervals are nested inside their named transaction phase, grouped by App caller, not chronological order across owners. Never add them to outer transaction/App wall or acquisition timers.",
            "bind and authority_revalidate include complete calls: filesystem identity, parsing, process execution and waiting, not isolated Git startup. view_check includes the complete source/dependency guard. Runtime residuals do not identify fsync or any single cost.",
            "This synchronous non-reentrant seed binds companion rows by the checked outer-phase sequence. Transaction entry discards earlier read-only/fixture intervals; each completed or early-return phase drains intervals once. The diagnostic scope disables collectors on exit/unwind.",
            "Git Trace2 is not enabled or counted here. Externally supplied counts/internal elapsed require separately bounded originals; subtraction is not an isolated spawn measurement. App libtest observations do not establish CLI process counts.",
            "The timer has no operation identity. Binding follows the synchronous same-thread seed sequence, checked against all eight ordered mutation journals and receipts; Bootstrap and read-only preparation produce no segments.",
            "No per-Plan Store counts, complete hash work, physical disk traffic or RSS are inferred from these phases.",
            "Only the first ReviewRecord, Approve and Select receive deferred Exact checks, after the complete normal seed. The other five Exact requests are not executed by this diagnostic.",
            "Exact uses unchanged journal request bytes and compares the first receipt and ledger bytes. Zero append is not zero I/O.",
            "A failed seed outcome with a null receipt does not establish non-commit or zero effects; retain its error, fixture locator and requests for inspection.",
            "Synthetic reviewer and human declarations do not qualify real independent review or human authority. This observation does not replace the existing CLI paired results or establish WorkPackage acceptance."
        ]
    });
    persist(&report);

    crate::mutation::take_current_plan_timings();
    let _check_observation = crate::mutation::observe_current_plan_checks();
    let seed_started = Instant::now();
    let seeded = std::panic::catch_unwind(|| {
        Fixture::with_plan_retained(
            fixture_data::with_responsibilities(declarations::plan_with_work_packages(
                1,
                None,
                Vec::new(),
            )),
            &directory,
        )
    });
    let seed_wall_ns = seed_started.elapsed().as_nanos();
    let seed_phases = crate::mutation::take_current_plan_timings();
    let seed_checks = crate::mutation::take_current_plan_check_phases();
    let fixture = match seeded {
        Ok(fixture) => fixture,
        Err(error) => {
            report["stage"] = json!("seed_failed");
            report["seed_wall_ns"] = json!(seed_wall_ns);
            report["seed_transaction_phase_ns"] = json!(seed_phases);
            report["seed_nested_check_intervals"] = json!(seed_checks);
            report["fatal_error"] = json!(panic_message(error));
            report["fixture_retained_for_diagnosis"] = Value::Null;
            report["recovery"] = json!(
                "Fixture retention is unknown: journal/locator initialization can fail before the constructor retention guard. Inspect any locator, actual fixture existence and seed journals; a missing outcome or null receipt does not establish non-commit or zero effects."
            );
            persist(&report);
            println!("{}", serde_json::to_string(&report).unwrap());
            panic!("Plan seed failed; see {}", report_path.display());
        }
    };

    let inspected = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        report["stage"] = json!("match_seed_transactions");
        report["fixture_root"] = json!(fixture.root.path());
        report["seed_wall_ns"] = json!(seed_wall_ns);
        report["seed_transaction_phase_ns"] = json!(seed_phases);
        report["seed_nested_check_intervals"] = json!(seed_checks);
        persist(&report);

        let expected = [
            ("SavePlan", "plan_save_draft"),
            ("Freeze", "plan_freeze"),
            ("ReviewRecord", "plan_review_record"),
            ("ReviewRecord", "plan_review_record"),
            ("ReviewRecord", "plan_review_record"),
            ("ReviewRecord", "plan_review_record"),
            ("Approve", "plan_approve"),
            ("Select", "plan_select"),
        ];
        let mut requests = Vec::<(usize, Value)>::new();
        for (line_index, line) in fs::read_to_string(&requests_path)
            .unwrap()
            .lines()
            .enumerate()
        {
            let row: Value = serde_json::from_str(line).unwrap();
            if row["family"] == "plan"
                && matches!(
                    row["action"].as_str(),
                    Some("SavePlan" | "Freeze" | "ReviewRecord" | "Approve" | "Select")
                )
            {
                requests.push((line_index + 1, row));
            }
        }
        let mut outcomes = Vec::<(usize, Value)>::new();
        for (line_index, line) in fs::read_to_string(&outcomes_path)
            .unwrap()
            .lines()
            .enumerate()
        {
            let row: Value = serde_json::from_str(line).unwrap();
            if row["family"] == "plan"
                && matches!(
                    row["action"].as_str(),
                    Some("SavePlan" | "Freeze" | "ReviewRecord" | "Approve" | "Select")
                )
            {
                outcomes.push((line_index + 1, row));
            }
        }
        assert_eq!(requests.len(), expected.len());
        assert_eq!(outcomes.len(), expected.len());

        assert_eq!(seed_checks.len(), seed_phases.len());
        let mut segments = Vec::<Vec<(&str, u128)>>::new();
        let mut check_segments = Vec::new();
        for (&(phase, elapsed), checks) in seed_phases.iter().zip(&seed_checks) {
            assert_eq!(checks.phase, phase);
            if phase == "open_qualified_cut_and_bind_git" {
                if let Some(previous) = segments.last() {
                    assert_eq!(previous.last().unwrap().0, "response");
                }
                segments.push(Vec::new());
                check_segments.push(Vec::new());
            }
            segments
                .last_mut()
                .expect("every transaction begins with its actual open phase")
                .push((phase, elapsed));
            check_segments.last_mut().unwrap().push(checks);
        }
        assert_eq!(segments.len(), expected.len());
        let mut operation_ids = BTreeSet::new();
        let mut originals = Vec::new();
        for (index, (expected_action, expected_route)) in expected.iter().enumerate() {
            let (request_line, request_row) = &requests[index];
            let (outcome_line, outcome) = &outcomes[index];
            assert_eq!(request_row["action"], *expected_action);
            assert_eq!(outcome["action"], *expected_action);
            let raw = request_row["request_json"]
                .as_str()
                .expect("complete original request text");
            let request: Value = serde_json::from_str(raw).unwrap();
            assert_eq!(request["route"], *expected_route);
            let operation = request["operation_id"]
                .as_str()
                .expect("original operation identity");
            assert!(operation_ids.insert(operation.to_owned()));
            assert_eq!(outcome["operation_id"], request["operation_id"]);
            assert_eq!(outcome["commit"], "committed");
            assert!(outcome["error"].is_null());
            assert!(outcome["public_call_wall_ns"].as_u64().is_some());
            assert_eq!(outcome["receipt"]["route"], request["route"]);
            assert_eq!(outcome["receipt"]["operation_id"], request["operation_id"]);
            assert_eq!(
                outcome["receipt"]["event"]["operation_id"],
                request["operation_id"]
            );
            assert_eq!(
                outcome["receipt"]["generation_id"],
                request["generation_id"]
            );
            assert_eq!(outcome["receipt"]["project_id"], request["project_id"]);
            let phases = &segments[index];
            assert_eq!(phases.first().unwrap().0, "open_qualified_cut_and_bind_git");
            assert_eq!(phases.last().unwrap().0, "response");
            assert_eq!(
                phases
                    .iter()
                    .filter(|(phase, _)| *phase == "response")
                    .count(),
                1
            );
            assert!(!phases.iter().any(|(phase, _)| *phase == "exact_response"));
            let phase_sum_ns = phases.iter().map(|(_, ns)| *ns).sum::<u128>();
            let app_wall_ns = outcome["public_call_wall_ns"].as_u64().unwrap() as u128;
            assert!(
                phase_sum_ns <= app_wall_ns,
                "phases stay inside the App wall"
            );
            let checks = &check_segments[index];
            for required in ["bind", "authority_revalidate", "view_check"] {
                assert!(
                    checks.iter().any(|phase| {
                        phase.plan_source.iter().any(|(call, _)| *call == required)
                    }),
                    "normal transaction observes Plan source {required}"
                );
            }
            for required in ["authority_revalidate", "view_check"] {
                assert!(
                    checks
                        .iter()
                        .any(|phase| { phase.mutation.iter().any(|(call, _)| *call == required) }),
                    "normal transaction observes mutation {required}"
                );
            }
            for required in [
                "revoke_current_owner.authority_revalidate",
                "revoke_current_owner.view_check",
                "revoke_from_source.authority_revalidate",
                "publish_current_owner.authority_revalidate",
                "ensure_source_current.view_check",
            ] {
                assert!(
                    checks
                        .iter()
                        .any(|phase| { phase.runtime.iter().any(|(call, _)| *call == required) }),
                    "normal transaction observes runtime {required}"
                );
            }
            report["mutations"].as_array_mut().unwrap().push(json!({
                "index":index,"action":expected_action,"route":request["route"],
                "operation_id":request["operation_id"],
                "request_journal_line":request_line,"outcome_journal_line":outcome_line,
                "app_execute_wall_ns":outcome["public_call_wall_ns"],
                "transaction_phase_ns":phases,
                "nested_check_intervals":checks,
                "transaction_phase_sum_ns":phase_sum_ns,
                "app_unattributed_ns":app_wall_ns-phase_sum_ns,
                "receipt":outcome["receipt"],"publication":outcome["publication"],
                "first_review_record":index == 2
            }));
            let action = match *expected_action {
                "SavePlan" => PlanAction::SavePlan,
                "Freeze" => PlanAction::Freeze,
                "ReviewRecord" => PlanAction::ReviewRecord,
                "Approve" => PlanAction::Approve,
                "Select" => PlanAction::Select,
                _ => unreachable!("closed diagnostic action list"),
            };
            originals.push((action, raw.to_owned(), outcome["receipt"].clone()));
            persist(&report);
        }
        assert_eq!(
            outcomes[6].1["receipt"]["target"],
            json!({"plan_id":"P","revision":3})
        );
        assert_eq!(
            outcomes[7].1["receipt"]["target"],
            json!({"plan_id":"P","revision":3})
        );
        report["normal_lanes_completed"] = json!(true);
        report["seed_assertion_scope"] = json!(
            "The unchanged constructor returned after its Approved/selected Plan and empty WorkPackage-owner assertions; the matched approval and selection receipts target P revision 3."
        );
        report["stage"] = json!("deferred_exact");
        persist(&report);

        for index in [2_usize, 6, 7] {
            let (action, raw, receipt) = &originals[index];
            report["pending"] = json!({
                "normal_mutation_index":index,
                "request_journal_line":requests[index].0,
                "operation_id":receipt["operation_id"],
                "route":receipt["route"]
            });
            persist(&report);
            let ledger_before = current_segment_tip(fixture.root.path());
            crate::mutation::take_current_plan_timings();
            crate::mutation::take_current_plan_check_phases();
            let exact_started = Instant::now();
            let returned = PlanningRequestV1::from_json_v1(*action, raw.as_bytes())
                .and_then(|request| crate::planning::api::execute(fixture.roots(), request));
            let exact_wall_ns = exact_started.elapsed().as_nanos();
            let exact_phases = crate::mutation::take_current_plan_timings();
            let exact_checks = crate::mutation::take_current_plan_check_phases();
            report["exact"].as_array_mut().unwrap().push(json!({
                "normal_mutation_index":index,"route":receipt["route"],
                "request_journal_line":requests[index].0,
                "original_request_bytes_reused":true,
                "app_decode_and_execute_wall_ns":exact_wall_ns,
                "transaction_phase_ns":exact_phases,
                "nested_check_intervals":exact_checks,
                "response":returned.as_ref().ok().map(crate::AppOutput::as_json),
                "error":returned.as_ref().err().map(|error| format!("{error:?}")),
                "committed_response":returned.as_ref().err()
                    .and_then(|error| error.committed_response()),
                "write_observation":returned.as_ref().err()
                    .and_then(|error| error.write_observation()),
                "same_receipt":null,"current_segment_tip_unchanged":null
            }));
            persist(&report);
            let returned = returned.expect("deferred original Exact succeeds");
            assert_eq!(exact_checks.len(), exact_phases.len());
            for (checks, (phase, _)) in exact_checks.iter().zip(&exact_phases) {
                assert_eq!(checks.phase, *phase);
                assert!(
                    checks.runtime.is_empty(),
                    "historical Exact has no runtime checks"
                );
            }
            assert_eq!(returned.as_json()["commit"], "committed");
            assert_eq!(returned.as_json()["receipt"], *receipt);
            assert_eq!(
                returned.as_json()["publication"],
                json!({"status":"historical"})
            );
            assert_eq!(current_segment_tip(fixture.root.path()), ledger_before);
            let row = report["exact"].as_array_mut().unwrap().last_mut().unwrap();
            row["same_receipt"] = json!(true);
            row["current_segment_tip_unchanged"] = json!(true);
            report["pending"] = Value::Null;
            persist(&report);
        }
        report["completed"] = json!(true);
        report["stage"] = json!("complete");
        persist(&report);
    }));
    if let Err(error) = inspected {
        std::mem::forget(fixture);
        report["completed"] = json!(false);
        report["fatal_error"] = json!(panic_message(error));
        report["fixture_retained_for_diagnosis"] = json!(true);
        report["uncollected_transaction_phase_ns"] =
            json!(crate::mutation::take_current_plan_timings());
        report["uncollected_nested_check_intervals"] =
            json!(crate::mutation::take_current_plan_check_phases());
        persist(&report);
        println!("{}", serde_json::to_string(&report).unwrap());
        panic!(
            "Plan transaction diagnostic incomplete; see {}",
            report_path.display()
        );
    }
    println!("{}", serde_json::to_string(&report).unwrap());
}

// This is a separate diagnostic over one exact cut. Production rows keep their
// unobserved owner-pass fields null.
fn ng005_issue_dimensions(
    fixture: &crate::work_package_spec::live_candidate_contract::Fixture,
    current: &Value,
    history: &Value,
    work_package: &Value,
) -> Value {
    use keelume_engine::planning::draft::{IssueCommitmentTargetV1, IssueGateTargetV1};
    crate::read_view::acquisition::take_current_diagnostics();
    let probe = StoreCostProbe::start(fixture.root.path());
    let started = Instant::now();
    let cut =
        crate::planning::service::CurrentPlanSourceV2::acquire_for_read(&fixture.roots()).unwrap();
    assert_eq!(json!(cut.view.source.cut()), current["read_prefix"]);
    assert_eq!(current["read_prefix"], history["read_prefix"]);
    let owners = cut.view.initialized().unwrap();
    let metadata = &work_package["facts"]["candidate"]["metadata"];
    let plan = PlanRef::from_json_v1(&serde_json::to_vec(&metadata["plan_ref"]).unwrap()).unwrap();
    let work_package_ref =
        WorkPackageSpecRef::from_json_v1(&serde_json::to_vec(&metadata["candidate_ref"]).unwrap())
            .unwrap();
    let target = IssueGateTargetV1::Release {
        plan,
        work_packages: vec![work_package_ref],
    };
    let demand = owners.planning.issue_gate_demand(&target).unwrap();
    let state = owners.planning.owner_state().unwrap();
    let summary = owners.planning.issue_summary();
    let fields = &current["facts"]["result"]["item"]["issue"]["body"]["fields"];
    let history_rows = history["facts"]["result"]["items"].as_array().unwrap();
    assert_eq!(summary["total"], 1);
    assert_eq!(
        summary["history_count"].as_u64().unwrap(),
        history_rows.len() as u64
    );
    let dimensions = json!({
        "I":summary["total"],"B":fields["impact_bindings"].as_array().unwrap().len(),
        "L":fields["links"].as_array().unwrap().len(),"H":summary["history_count"],
        "T":demand.commitments.iter().filter(|target| matches!(target,
            IssueCommitmentTargetV1::WorkPackageSpec{..} | IssueCommitmentTargetV1::Attempt{..})).count(),
        "R":demand.references.len(),"requested_commitment_targets":demand.commitments,
        "requested_owner_references":demand.references,
        "current_cut":cut.view.source.cut(),
        "base_sequence":cut.view.source.base_event().map(|event|event.sequence),
        "base_owner_payload_bytes":cut.view.source.owner_states().iter().map(|state|
            json!({"owner":state.owner,"root":state.root,"bytes":state.payload.as_bytes().len()})).collect::<Vec<_>>(),
        "tail_events":cut.view.source.tail().len(),
        "tail_body_descriptor_bytes":current_tail_body_bytes(&cut.view.source),
        "regenerated_planning_payload_bytes":state.payload.as_bytes().len(),
        "regenerated_issue_history_bytes":serde_json::to_vec(&state.payload.as_value()["issues"]).unwrap().len(),
        "public_originals":"The position's call indexes identify complete current/history stdout and the child's measured output bytes.",
        "scope":"One actual general Issue and its complete small history. T/R count unique requested owner references for a Release-shaped target from current WorkPackage metadata, not executed owner loads or approval admission."
    });
    cut.ensure_current().unwrap();
    let elapsed = started.elapsed().as_nanos();
    let result = json!({"dimensions":dimensions,"observation_prepare_ns":elapsed,
        "measurement_profile":"same_cut_instrumented_libtest_diagnostic",
        "store_work":probe.snapshot(),"acquisition":crate::read_view::acquisition::take_current_diagnostics(),
        "observer_work":"One independent checked source acquisition, one demand projection and one Planning owner/history encoding. These are observer work outside production endpoints.",
        "growth_limits":"Three naturally reached history positions; no latency slope, delegated-grant/revocation or ReviewFinding-reference scaling inference.",
        "unknown":{"production_owner_passes":null,"issue_history_scan_count":null,
            "hash_cpu_ns":null,"physical_io_bytes":null,"rss_bytes":null}});
    drop(probe);
    result
}

fn ng005_issue_cost_sequence(
    fixture: &crate::work_package_spec::live_candidate_contract::Fixture,
    work_package_selector_bytes: &[u8],
) -> Value {
    let started = Instant::now();
    let calls = std::cell::RefCell::new(Vec::new());
    let call = |group: &str, action: &str, request: &Value| {
        let mutation = group == "issue" && matches!(action, "record" | "change");
        let (output, observation) = fixture
            .bounded_lifecycle_output(
                group,
                action,
                &serde_json::to_vec(request).unwrap(),
                mutation,
                false,
            )
            .unwrap();
        calls.borrow_mut().push(observation);
        output.value
    };
    let status = call("project", "validate", &json!({}));
    // Reuse the selector formed from the actual Draft request and already
    // checked by this same fixture's ordinary save/approval readbacks.
    let work_package_selector: Value = serde_json::from_slice(work_package_selector_bytes)
        .expect("the ordinary WorkPackage query supplies its complete selector");
    let work_package_id = work_package_selector["work_package_id"]
        .as_str()
        .expect("the ordinary WorkPackage selector names its actual WorkPackage");
    assert_eq!(work_package_selector["project_id"], status["project_id"]);
    assert_eq!(
        work_package_selector["generation_id"],
        status["generation_id"]
    );
    let work_package = call("query", "work_package", &work_package_selector);
    assert_eq!(work_package["facts"]["work_package_id"], work_package_id);
    let metadata = work_package["facts"]["candidate"]
        .get("metadata")
        .filter(|value| value.is_object())
        .expect("fresh Issue inputs must expose the actual Approved WorkPackage metadata");
    assert_eq!(metadata["state"], "approved");
    assert_eq!(
        metadata["candidate_ref"]["work_package_id"],
        work_package_id
    );
    let plan_ref = metadata["plan_ref"].clone();
    assert!(
        plan_ref.is_object(),
        "the Approved WorkPackage supplies its exact Plan reference"
    );
    let plan_selector = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "project_id":status["project_id"],"generation_id":status["generation_id"],"candidate_ref":plan_ref});
    let plan = call("plan", "commitment-prepare", &plan_selector);
    let preparation = &plan["preparation"];
    assert_eq!(preparation["candidate"]["reference"], plan_ref);
    assert_eq!(
        preparation["source_bundle"]["encoding"],
        "plan-commitment-source-bundle-v3"
    );
    assert!(preparation["after_sources"]["endpoint_ref"].is_string());
    let endpoint = preparation["source_bundle"]["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["endpoint_root"] == preparation["after_sources"]["endpoint_ref"])
        .unwrap();
    let source = endpoint["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["key"]["source_ref"]["kind"] == "requirement")
        .unwrap();
    assert_eq!(
        source["content"]["content"]["owner_work_package_id"],
        work_package_id
    );
    let baseline = preparation["baselines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["approved"]["reference"] == plan_ref)
        .unwrap();
    assert!(baseline["candidate_root"].is_string());
    let binding = json!({"kind":"requirement","plan":plan_ref,
        "candidate_root":baseline["candidate_root"],"source_id":source["id"],
        "requirement_id":source["key"]["source_ref"]["requirement_id"]});
    let approved = &metadata["approval_declaration"];
    assert_eq!(
        approved["reviewed_frozen_ref"]["work_package_id"],
        work_package_id
    );
    let target = json!({"kind":"work_package_spec","plan":plan_ref,
        "reference":approved["reviewed_frozen_ref"],"candidate_root":approved["reviewed_candidate_root"]});
    assert!(target["candidate_root"].is_string());
    let envelope = |current: &Value| {
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "project_id":current["project_id"],"generation_id":current["generation_id"],
        "operation_epoch":current["operation_epoch"],"operation_id":fixture.operation(),
        "actor_reference":"cost-issue-courier",
        "confirmation":{"actor_reference":"cost-issue-courier","statement":"Record this complete synthetic cost Issue"},
        "expected_planning_root":current["planning_root"],
        "workspace_binding_digest":current["workspace_binding_digest"],
        "route":"issue_record","decision":null,"observed_revocations":[]})
    };
    let mut record = envelope(&status);
    record["record"] = json!({"kind":"general",
        "source":{"kind":"user","original_proposer":"cost-original-user","registered_by":"cost-issue-courier",
            "relay":[],"source_reference":"fixture://ng005-cost-issue"},
        "content":"Keep this exact allocated requirement visible","impact_bindings":[binding],"links":[]});
    let recorded = call("issue", "record", &record);
    assert_eq!(recorded["commit"], "committed");
    let issue_id = recorded["receipt"]["issue_id"].clone();
    assert!(issue_id.is_string());
    let selector = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"issue_read",
        "project_id":status["project_id"],"generation_id":status["generation_id"],
        "expected_planning_root":null,"selection":{"mode":"current","issue_id":issue_id}});
    let mut history_selector = selector.clone();
    history_selector["selection"] =
        json!({"mode":"history","issue_id":issue_id,"limit":16,"after_sequence":null});
    let mut positions = Vec::new();
    for stage in ["recorded", "linked", "noted"] {
        if stage != "recorded" {
            let current = call("project", "validate", &json!({}));
            let mut change = envelope(&current);
            change["route"] = json!("issue_change");
            change["issue_id"] = issue_id.clone();
            change["change"] = json!({"kind":"general","change":{
                "fields":{"content":"Keep this exact allocated requirement visible","impact_bindings":[binding],
                    "decision":"pending","reason":null,"revisit_conditions":[],
                    "links":[{"binding":binding,"target":target}]},
                "provenance_correction":null,
                "note":if stage == "linked" { "Link the exact retained Frozen predecessor" }
                    else { "Retain the measured handoff note on this same obligation" }}});
            let preparation = call("issue", "decision-prepare", &change);
            assert!(
                preparation["preparation"]["required_actions"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
            let changed = call("issue", "change", &change);
            assert_eq!(changed["commit"], "committed");
        }
        let current_call_index = calls.borrow().len();
        let current = call("issue", "current", &selector);
        let history = call("issue", "history", &history_selector);
        assert_eq!(history["facts"]["result"]["items"][0]["request"], record);
        positions.push(
            json!({"stage":stage,"current_call_index":current_call_index,
            "history_call_index":current_call_index+1,
            "observation":ng005_issue_dimensions(fixture, &current, &history, &work_package)}),
        );
    }
    json!({"completed":true,"lane":"issue_added","comparison":"NG_only_no_equivalent_RF_operation",
        "caller_workflow_ns":started.elapsed().as_nanos(),"calls":calls.into_inner(),"positions":positions,
        "scope":"One user requirement Issue, exact retained WorkPackage link and one ordinary note, including public request facts, intake/change preparation, three fresh current/history observations and separately identified diagnostic acquisitions.",
        "cold_scope":"Each production App call is a fresh process and normal checked canonical read. OS cache, forced base restore and physical I/O are unobserved.",
        "remaining":"Reference-only R>0, grant/revocation growth and Issue-only Release rebinding cost are outside this small sequence; preserve their existing functional evidence and measure only a decision-relevant remaining case."})
}

// One bounded public lifecycle. Existing save-only and four-lane diagnostics
// below keep their original setup, timing and immediate-Exact contracts.
#[test]
fn ng003_bounded_public_lifecycle_diagnostic() {
    ng003_bounded_public_lifecycle_case(false, false);
}

#[test]
fn ng003_receipt_bound_public_lifecycle_diagnostic() {
    ng003_bounded_public_lifecycle_case(true, false);
}

#[test]
#[ignore = "explicit NG005 bounded production App observation with source-bound public child"]
fn ng005_public_approval_cost_witness() {
    ng003_bounded_public_lifecycle_case(true, true);
}

fn ng003_bounded_public_lifecycle_case(receipt_bound: bool, production_app: bool) {
    use crate::test_support::{planning as fixture_data, review as declarations};
    use crate::work_package_spec::live_candidate_contract::Fixture;

    require_release_environment();
    let binary = require_fixed_keelume_binary();
    let (public_binary, public_binding) = if production_app {
        let receipt: Value = serde_json::from_slice(
            &fs::read(env::var_os("KEELUME_V01_BUILD_RECEIPT").unwrap()).unwrap(),
        )
        .unwrap();
        let (binary, mut binding) = ng006_public_binding(&receipt);
        binding["source"] = receipt["source"].clone();
        binding["product_build_receipt"] = json!(env::var_os("KEELUME_V01_BUILD_RECEIPT").unwrap());
        (
            Some(binary.expect("source-bound normal-release App child required")),
            binding,
        )
    } else {
        (None, Value::Null)
    };
    let directory = PathBuf::from(
        env::var_os("KEELUME_NG003_BENCHMARK_DIRECTORY")
            .expect("explicit lifecycle diagnostic output directory"),
    );
    assert!(directory.is_absolute());
    let directory = fs::canonicalize(directory).unwrap();
    let checkout = fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
    assert!(!directory.starts_with(checkout));
    let report_path = directory.join(if production_app {
        "ng005-public-approval-cost.json"
    } else if receipt_bound {
        "ng003-receipt-bound-public-lifecycle.json"
    } else {
        "ng003-bounded-public-lifecycle.json"
    });
    assert!(
        !report_path.exists(),
        "do not overwrite a lifecycle observation"
    );
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&report_path)
        .unwrap();
    let persist = |report: &Value| {
        fs::write(&report_path, serde_json::to_vec_pretty(report).unwrap()).unwrap();
    };
    let retain = |name: &str, bytes: &[u8]| {
        let path = directory.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
        path
    };
    let plan = fixture_data::with_responsibilities(declarations::plan_with_work_packages(
        1,
        None,
        Vec::new(),
    ));
    let mut report = json!({
        "schema_version":1,
        "kind":if receipt_bound {
            "ng003-receipt-bound-public-lifecycle-diagnostic"
        } else {
            "ng003-bounded-public-lifecycle-diagnostic"
        },
        "diagnostic_only":true,"work_package_acceptance":false,"completed":false,
        "normal_lanes_complete":false,"stage":"setup","fatal_error":null,
        "fixture_retained_for_diagnosis":null,
        "dimensions":{"work_packages":1,"milestones":1,"attempts":0,"inert_padding":0},
        "environment":{"profile":"release","app_configuration":"test/release",
            "os":env::consts::OS,"arch":env::consts::ARCH,
            "verified_cli":binary,"verified_cli_digest":sha256_file(&binary)},
        "comparison_input":{"plan":plan},
        "plan_review_flow":if receipt_bound {"receipt_bound"} else {"prepared"},
        "plan_review_workflow_expectation":{
            "public_calls_packet_through_approve":if receipt_bound {8} else {13},
            "scope":"Source-derived expectation, not an execution result. Complete retained requests, outcomes and assertions establish the observed workflow."
        },
        "work_package_calls":[],"proposals":[],"deferred_work_package_exact":[],
        "fixture_observations":[],"pending":null,
        "identity_preparation":{
            "kind":"cooperative-declared-references",
            "native_participant_source_ns":null,
            "scope":"NG does not acquire RF native participant sources; null is not a measured zero."
        },
        "unknown":{"rss_bytes":null,"physical_disk_bytes":null,"hash_bytes":null},
        "limitations":[
            "One shared T1/M1 lifecycle per invocation, not percentiles, a matrix, a pure equal-work speedup or formal acceptance.",
            "Receipt-bound mode is an alternative consumer workflow over existing APIs. Prepared mode and its earlier observations remain distinct; removing five public reads is not itself measured latency saving or performance acceptance.",
            "All Plan public operations use the verified CLI and complete --json output. CLI wall already includes serialization; do not add a pretty timer.",
            "Plan approval workflow is one continuous wall after Frozen setup's existing negative control through complete Approve CLI stdout. It includes intermediate preparation and diagnostic overhead, without Exact subtraction or nested-timer synthesis.",
            "WorkPackage common prepared-response time sums fresh public App decode/mutation and complete response pretty. Proposal, output-file persistence, read-after and deferred Exact are separate.",
            "Complete NG WorkPackage queries and fresh review packets/current_result checks are additional measured outputs, not replacements for the common mutation receipt boundary.",
            "The existing fixture acquires current-owner cuts for proposal roots and selectors. Those costs and public preparation calls are separately observed; nested observations are not additive.",
            "Only comparison projections omit semantic_inventory and behavior_contract. Product requests and complete originals remain unchanged.",
            "All original Plan and WorkPackage mutation requests are retried only after every normal lane completes, on the same fixture; unchanged receipts and zero ledger append are asserted.",
            "The versions retain different identity, decision, behavior-contract and publication guarantees. Store probes are version-specific observations, not physical disk traffic or complete hash-work counts.",
            "The existing synthetic human originals do not qualify real human authority. The seed's two expected negative WorkPackage preparation controls remain preparation diagnostics."
        ]
    });
    if production_app {
        report["kind"] = json!("ng005-public-approval-cost");
        report["performance_acceptance"] = json!(false);
        report["public_consumer"] = public_binding;
        report["libtest_binary"] = json!(env::current_exe().unwrap());
        report["libtest_digest"] = json!(sha256_file(&env::current_exe().unwrap()));
        report["environment"]["app_configuration"] = json!("normal-release-public-child");
        report["environment"]["execution"] = json!("production_app_child");
        report["ordinary_lane"] = json!(true);
        report["limitations"] = json!([
            "One complete public Plan/WorkPackage approval case, including actual caller work; no RF comparison or noise qualification is produced by this invocation.",
            "Plan reuses the existing receipt-bound eight command sends. Its approval child performs one separately reported fresh Plan read before the fixture continues to Select.",
            "WorkPackage helper preparations and measured operations use the bound normal-release child. Fixture source-root lookup and independent assertions remain disclosed caller work.",
            "Every child reports decoder/execute through complete compact output and transient output destruction. Parent process capture, diagnostic pretty and complete workflow are distinct nested intervals.",
            "Original fixture field names containing cli identify their historical record shape. The execution field and exact binary bind this invocation to the production App child.",
            "Production owner passes, physical I/O, hash CPU and RSS remain unmeasured. Separate same-cut libtest observations retain their diagnostic label.",
            "WorkPackage ordinary approval records each required initial review slot once; review-correct remains part of the earlier diagnostic only.",
            "Synthetic human/reviewer declarations belong only to this isolated fixture. Unknown mutation results retain their exact original request."
        ]);
    }
    persist(&report);
    let setup_started = Instant::now();
    let prepared = std::panic::catch_unwind(|| {
        if receipt_bound {
            Fixture::with_plan_retained_cli_receipt_bound_lifecycle(
                plan,
                &directory,
                public_binary.as_deref().unwrap_or(&binary),
            )
        } else {
            Fixture::with_plan_retained_cli_lifecycle(plan, &directory, &binary)
        }
    });
    report["setup_wall_ns"] = json!(setup_started.elapsed().as_nanos());
    let mut fixture = match prepared {
        Ok(fixture) => fixture,
        Err(error) => {
            report["fatal_error"] = json!(panic_message(error));
            report["recovery"] = json!(
                "Inspect fixture-seed-root.json, seed requests/outcomes and complete CLI originals. A missing outcome is unknown, not a failed mutation."
            );
            persist(&report);
            panic!(
                "bounded lifecycle setup failed; see {}",
                report_path.display()
            );
        }
    };
    // Retained Plan files remain intact. Restore the ordinary WorkPackage consumer,
    // which resolves packet obligation identities rather than consuming refs
    // as inline rows. The named lifecycle transport retains preparation
    // originals independently of these seed-only journals.
    if production_app {
        fixture.root.disable_cleanup(true);
        fixture.use_lifecycle_child_for_work_package_calls();
    }
    fixture.setup_request_journal = None;
    fixture.setup_outcome_journal = None;
    report["fixture_root"] = json!(fixture.root.path());
    report["fixture_observations"] = json!(fixture.setup_operations.borrow().clone());
    persist(&report);

    let sequence = std::cell::Cell::new(0_u64);
    let originals = std::cell::RefCell::new(Vec::<(String, Vec<u8>, Value)>::new());
    let call = |action: &str,
                label: &str,
                bytes: &[u8],
                exact: bool,
                report: &mut Value|
     -> Value {
        assert!(matches!(
            action,
            "save"
                | "freeze"
                | "review-packet"
                | "review-record"
                | "review-correct"
                | "readiness"
                | "approve"
                | "work_package-query"
        ));
        let mutation = matches!(
            action,
            "save" | "freeze" | "review-record" | "review-correct" | "approve"
        );
        assert!(!exact || mutation);
        let ordinal = sequence.get();
        sequence.set(ordinal + 1);
        let request_path = (!production_app).then(|| {
            retain(
                &format!("work_package-{ordinal:03}-{label}-request.json"),
                bytes,
            )
        });
        report["stage"] = json!(label);
        report["pending"] = json!({
            "family":"work_package","action":action,"exact":exact,"request":request_path
        });
        report["fixture_observations"] = json!(fixture.setup_operations.borrow().clone());
        persist(report);
        crate::read_view::acquisition::take_current_diagnostics();
        crate::mutation::take_current_plan_timings();
        let probe = (!production_app).then(|| StoreCostProbe::start(fixture.root.path()));
        let started = Instant::now();
        let mut child_observation = Value::Null;
        let output = if production_app {
            let (output, observation) = fixture
                .bounded_lifecycle_output(
                    if action == "work_package-query" {
                        "query"
                    } else {
                        "work_package"
                    },
                    if action == "work_package-query" {
                        "work_package"
                    } else {
                        action
                    },
                    bytes,
                    mutation,
                    exact,
                )
                .unwrap();
            child_observation = observation;
            Ok(output)
        } else if action == "work_package-query" {
            crate::query::current_owner_json(fixture.roots(), "work_package", bytes)
        } else {
            crate::work_package_spec::live::execute_json(fixture.roots(), action, bytes)
        };
        let app_wall_ns = started.elapsed().as_nanos();
        let store_work = probe
            .as_ref()
            .map(StoreCostProbe::snapshot)
            .unwrap_or(Value::Null);
        drop(probe);
        let acquisition = crate::read_view::acquisition::take_current_diagnostics();
        let transaction = crate::mutation::take_current_plan_timings();
        let pretty_started = Instant::now();
        let readable = (!production_app).then(|| match &output {
            Ok(output) => serde_json::to_vec_pretty(output.as_json()).unwrap(),
            Err(error) => serde_json::to_vec_pretty(&json!({
                "error":format!("{error:?}"),
                "committed_response":error.committed_response(),
                "write_observation":error.write_observation()
            }))
            .unwrap(),
        });
        let pretty_ns = readable
            .as_ref()
            .map(|_| pretty_started.elapsed().as_nanos());
        let output_path = readable.as_ref().map(|readable| {
            retain(
                &format!("work_package-{ordinal:03}-{label}-output.json"),
                readable,
            )
        });
        let returned = output.as_ref().ok().map(crate::AppOutput::as_json);
        report["work_package_calls"].as_array_mut().unwrap().push(json!({
            "action":action,"label":label,"exact":exact,"mutation":mutation,
            "request":if production_app { child_observation["request"].clone() } else { json!(request_path) },
            "request_bytes":bytes.len(),
            "output":if production_app { child_observation["stdout"].clone() } else { json!(output_path) },
            "output_bytes":if production_app { child_observation["child_observation"]["output_bytes"].clone() }
                else { json!(readable.as_ref().unwrap().len()) },
            "app_wall_ns":if production_app {
                child_observation["child_observation"]["public_operation_ns"].clone()
            } else { json!(app_wall_ns) },
            "caller_roundtrip_ns":if production_app { Some(app_wall_ns) } else { None },
            "public_child":child_observation,"output_pretty_ns":pretty_ns,
            "output_pretty_scope":if production_app { "complete original stdout contains the owned App data; parent pretty field is null" } else { "complete public response pretty" },
            "prepared_response_ns":if production_app {
                child_observation["child_observation"]["public_operation_ns"].clone()
            } else { json!(app_wall_ns+pretty_ns.unwrap()) },
            "success":output.is_ok(),
            "receipt":returned.map(|value| &value["receipt"]),
            "publication":returned.map(|value| &value["publication"]),
            "store_work":store_work,"acquisition":if production_app { Value::Null } else { json!(acquisition) },
            "transaction_phase_ns":if production_app { Value::Null } else { json!(transaction) },
            "error":output.as_ref().err().map(|error| format!("{error:?}")),
            "committed_response":output.as_ref().err().and_then(|error| error.committed_response()),
            "write_observation":output.as_ref().err().and_then(|error| error.write_observation())
        }));
        persist(report);
        let output = output.unwrap();
        if mutation {
            assert_eq!(output.as_json()["commit"], "committed");
            assert!(output.as_json()["receipt"].is_object());
            if !exact {
                originals.borrow_mut().push((
                    action.to_owned(),
                    bytes.to_vec(),
                    output.as_json()["receipt"].clone(),
                ));
            }
        }
        report["pending"] = Value::Null;
        persist(report);
        output.value
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if production_app {
            for observation in fixture
                .setup_operations
                .borrow()
                .iter()
                .filter(|row| row["operation"] == "lifecycle_plan_cli")
            {
                assert_eq!(observation["execution"], "production_app_child");
                assert_eq!(
                    observation["child_observation"]["completed"], true,
                    "Plan operation/readback observation incomplete; preserve original child output"
                );
            }
            let before = current_segment_tip(fixture.root.path());
            let refused = fixture
                .work_package("approval-prepare", &json!({}))
                .unwrap_err();
            let original = &refused.object()["child_error"];
            let observation = &refused.object()["observation"];
            assert_eq!(observation["execution"], "production_app_child");
            assert_eq!(
                observation["child_observation"]["execution"],
                "production_app_child"
            );
            assert_eq!(
                observation["child_observation"]["operation_succeeded"],
                false
            );
            assert_eq!(refused.code(), "invalid_request");
            assert_eq!(original["code"], "invalid_request");
            assert_eq!(original["source"], "cli");
            assert!(original["write_observation"].is_null());
            assert!(original["stage"].is_null());
            assert!(original["committed"].is_null());
            assert_eq!(refused.object()["child_data_is_null"], true);
            assert!(refused.committed_response().is_none());
            assert_eq!(current_segment_tip(fixture.root.path()), before);
            report["work_package_child_negative_control"] = json!({
                "rejected":true,"code":refused.code(),"source":original["source"],
                "write_observation":original["write_observation"],"stage":original["stage"],
                "zero_append":true,"original_stdout":observation["stdout"],
                "scope":"Specific product rejection from the bound child. Transport failures cannot satisfy this control; the product's null observations remain null."
            });
        }
        let mut work_package_query = Vec::new();
        for (action, freeze) in [("save", false), ("freeze", true)] {
            report["stage"] = json!(format!("{action}-proposal"));
            persist(&report);
            let started = Instant::now();
            let request = fixture.next_work_package(freeze);
            let bytes = Fixture::bytes(&request);
            report["proposals"].as_array_mut().unwrap().push(json!({
                "action":action,"wall_ns":started.elapsed().as_nanos(),
                "request_bytes":bytes.len()
            }));
            let mut common = request["candidate"].clone();
            common.as_object_mut().unwrap().remove("semantic_inventory");
            common.as_object_mut().unwrap().remove("behavior_contract");
            report["comparison_input"][if freeze {
                "frozen_work_package"
            } else {
                "work_package"
            }] = common;
            if !freeze {
                assert_eq!(request["candidate"]["revision"], 1);
                assert_eq!(request["candidate"]["state"], "draft");
                assert!(request["previous"].is_null());
                report["comparison_input"]["risk"] = request["risk"].clone();
                report["comparison_input"]["markdown_body"] = request["markdown_body"].clone();
                report["actual_milestone_bindings"] = request["milestone_bindings"].clone();
                work_package_query = Fixture::bytes(&json!({
                    "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                    "generation_id":request["generation_id"],
                    "project_id":request["project_id"],
                    "work_package_id":request["candidate"]["work_package_id"]
                }));
            }
            drop(call(action, action, &bytes, false, &mut report));
            if !freeze {
                let after = call(
                    "work_package-query",
                    "save-read-after",
                    &work_package_query,
                    false,
                    &mut report,
                );
                assert_eq!(
                    after["facts"]["candidate"]["candidate"], request["candidate"],
                    "fresh complete WorkPackage read exposes this first Draft"
                );
            }
        }

        let work_package_workflow_started = Instant::now();
        let packet_selector = Fixture::bytes(&fixture.work_package_selector(true));
        {
            let before = current_segment_tip(fixture.root.path());
            let packet = call(
                "review-packet",
                "pre-review-packet",
                &packet_selector,
                false,
                &mut report,
            );
            let packets = packet["facts"]["packets"].as_array().unwrap();
            assert!(!packets.is_empty());
            assert!(packets.iter().all(|row| {
                row.get("current_result")
                    .expect("complete current-result field")
                    .is_null()
            }));
            assert_eq!(current_segment_tip(fixture.root.path()), before);
            report["pre_review_packet"] = json!({
                "zero_append":true,
                "slots":packets.iter().map(|row| row["packet"]["slot"].clone()).collect::<Vec<_>>()
            });
        }
        let mut previous_result = Value::Null;
        let mut remaining_slots = Vec::<String>::new();
        for (action, correct) in [("review-record", false), ("review-correct", true)] {
            if production_app && correct {
                continue;
            }
            report["stage"] = json!(format!("{action}-proposal"));
            persist(&report);
            let started = Instant::now();
            let proposal =
                fixture.review_proposal("verification_primary", "bounded-reviewer", correct);
            let request = fixture.prepare_work_package_review(&proposal);
            if correct {
                assert_eq!(request["previous_result_root"], previous_result);
            }
            let bytes = Fixture::bytes(&request);
            report["proposals"].as_array_mut().unwrap().push(json!({
                "action":action,"slot":"verification_primary",
                "wall_ns":started.elapsed().as_nanos(),"request_bytes":bytes.len(),
                "scope":"Existing public packet/submission producers and independent result-root assertion; preparation outputs and current-cut costs retained separately."
            }));
            let saved = call(action, action, &bytes, false, &mut report);
            let result_root = saved["receipt"]["result_root"].clone();
            assert!(result_root.is_string());
            drop(saved);
            let after = call(
                "review-packet",
                &format!("{action}-read-after"),
                &packet_selector,
                false,
                &mut report,
            );
            let packets = after["facts"]["packets"].as_array().unwrap();
            let visible = packets
                .iter()
                .find(|row| row["packet"]["slot"] == "verification_primary")
                .expect("verification slot remains readable");
            assert_eq!(
                visible["current_result"]["result"]["result_root"], result_root,
                "fresh complete packet exposes the just-committed result"
            );
            if correct || production_app {
                remaining_slots = packets
                    .iter()
                    .filter(|row| row.get("current_result").unwrap().is_null())
                    .map(|row| row["packet"]["slot"].as_str().unwrap().to_owned())
                    .collect();
            }
            previous_result = result_root;
        }
        report["remaining_review_slots"] = json!(remaining_slots);
        for slot in remaining_slots {
            report["stage"] = json!(format!("remaining-{slot}-proposal"));
            persist(&report);
            let started = Instant::now();
            let proposal =
                fixture.review_proposal(&slot, &format!("bounded-approval-{slot}"), false);
            let bytes = Fixture::bytes(&fixture.prepare_work_package_review(&proposal));
            report["proposals"].as_array_mut().unwrap().push(json!({
                "action":"review-record","slot":slot,"purpose":"remaining-required-slot",
                "wall_ns":started.elapsed().as_nanos(),"request_bytes":bytes.len()
            }));
            drop(call(
                "review-record",
                &format!("remaining-{slot}"),
                &bytes,
                false,
                &mut report,
            ));
        }
        let ready = call(
            "readiness",
            "readiness",
            &packet_selector,
            false,
            &mut report,
        );
        assert_eq!(ready["facts"]["ready"], true);
        drop(ready);
        report["stage"] = json!("approve-proposal");
        persist(&report);
        let started = Instant::now();
        let request = fixture.work_package_approval(
            "human-work_package-owner",
            fixture.human_work_package_decision("human-work_package-owner", "direct", Value::Null),
        );
        assert_eq!(request["candidate"]["state"], "approved");
        let bytes = Fixture::bytes(&request);
        report["proposals"].as_array_mut().unwrap().push(json!({
            "action":"approve","wall_ns":started.elapsed().as_nanos(),
            "request_bytes":bytes.len()
        }));
        drop(call("approve", "approve", &bytes, false, &mut report));
        let after = call(
            "work_package-query",
            "approve-read-after",
            &work_package_query,
            false,
            &mut report,
        );
        assert_eq!(
            after["facts"]["candidate"]["candidate"],
            request["candidate"]
        );
        assert_eq!(
            after["facts"]["candidate"]["candidate"]["state"],
            "approved"
        );
        assert!(after["facts"]["candidate"]["metadata"]["approval"].is_object());
        drop((after, request));
        if production_app {
            report["work_package_approval_workflow"] = json!({
                "completed":true,"caller_workflow_ns":work_package_workflow_started.elapsed().as_nanos(),
                "execution":"production_app_child",
                "boundary":"Before the first Frozen WorkPackage packet selector through required review preparation/record, readiness, both approval preparations, approve and complete fresh WorkPackage readback. Includes caller lookups, assertions and journals; nested intervals are not additive."
            });
        }

        // No normal timing lane follows this point. Both owner families use
        // their unchanged original bytes and receipts, on this same fixture.
        report["normal_lanes_complete"] = json!(true);
        report["stage"] = json!("deferred-plan-exact");
        persist(&report);
        fixture.bounded_lifecycle_plan_exact();
        let work_package_originals = originals.borrow().clone();
        for (index, (action, bytes, receipt)) in work_package_originals.into_iter().enumerate() {
            let before = current_segment_tip(fixture.root.path());
            let exact = call(
                &action,
                &format!("exact-{index:03}-{action}"),
                &bytes,
                true,
                &mut report,
            );
            assert_eq!(exact["receipt"], receipt);
            assert_eq!(exact["publication"], json!({"status":"historical"}));
            assert_eq!(
                current_segment_tip(fixture.root.path()),
                before,
                "deferred WorkPackage Exact must not append"
            );
            report["deferred_work_package_exact"]
                .as_array_mut()
                .unwrap()
                .push(json!({
                    "action":action,"receipt":receipt,"same_receipt":true,"zero_append":true
                }));
            persist(&report);
        }
        if production_app {
            report["stage"] = json!("issue-added-cost");
            persist(&report);
            report["issue_cost"] = ng005_issue_cost_sequence(&fixture, &work_package_query);
        }
    }));
    report["fixture_observations"] = json!(fixture.setup_operations.borrow().clone());
    if let Err(error) = result {
        report["fatal_error"] = json!(panic_message(error));
        report["fixture_retained_for_diagnosis"] = json!(true);
        std::mem::forget(fixture);
    } else {
        report["completed"] = json!(true);
        report["stage"] = json!("complete");
        report["fixture_retained_for_diagnosis"] = json!(production_app);
    }
    persist(&report);
    println!("{}", serde_json::to_string(&report).unwrap());
    assert_eq!(
        report["completed"],
        true,
        "bounded lifecycle incomplete; see {}",
        report_path.display()
    );
}

// One causal-feedback observation, not the three-scale benchmark or acceptance.
#[test]
fn ng003_bounded_public_mutation_diagnostic() {
    ng003_bounded_public_mutation_case(false);
}

#[test]
fn ng003_prepared_first_work_package_save_diagnostic() {
    ng003_bounded_public_mutation_case(true);
}

fn ng003_bounded_public_mutation_case(prepared_save_only: bool) {
    use crate::test_support::{planning as fixture_data, review as declarations};
    use crate::work_package_spec::live_candidate_contract::Fixture;
    require_release_environment();
    let directory = PathBuf::from(
        env::var_os("KEELUME_NG003_BENCHMARK_DIRECTORY")
            .expect("explicit diagnostic output directory"),
    );
    assert!(directory.is_absolute());
    let directory = fs::canonicalize(directory).unwrap();
    let checkout = fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
    assert!(!directory.starts_with(checkout));
    let report_path = directory.join(if prepared_save_only {
        "ng003-prepared-first-work_package-save.json"
    } else {
        "ng003-bounded-public-mutation.json"
    });
    if prepared_save_only {
        assert!(
            !report_path.exists(),
            "do not overwrite an earlier observation"
        );
    }
    let persist = |report: &Value| {
        fs::write(&report_path, serde_json::to_vec_pretty(report).unwrap()).unwrap();
    };
    let mut report = json!({"schema_version":1,"kind":"ng003-bounded-public-mutation-diagnostic",
    "diagnostic_only":true,"work_package_acceptance":false,"samples":1,"completed":false,
    "stage":"setup","fatal_error":null,"phases":{},"inventory":null,
    "samples_per_route":1,"sample_routes":["save","review-record","review-correct","approve"],
    "review_setup":null,"review_lanes":{},"approval_setup":null,"approval_lane":{},
    "environment":{"profile":"release","app_configuration":"test/release",
        "os":env::consts::OS,"arch":env::consts::ARCH},
    "unknown":{"physical_disk_bytes":null,"canonical_bytes":null,"hash_bytes":null,
        "root_calculations":null,"git_starts":null,"fsyncs":null,"rss_bytes":null},
    "limitations":[
        "One public single-WorkPackage case, not latency percentiles, RF comparison, a growth matrix or formal acceptance.",
        "Each endpoint freshly acquires current owners in this release libtest. No retained App view, fresh CLI startup, OS-cache-cold or base-rollover claim.",
        "Store probes count observed transfers/decodes, not disk traffic. Setup and proposal are separate; report flushes and assertions are outside endpoint timers.",
        "The combined endpoint duration sums mutation, read-after and output serialization. It excludes proposal, diagnostic flushes and the separately timed Exact retry.",
        "Endpoint timings execute the fixed-source release libtest's public App functions; no installed CLI qualification is claimed.",
        "Transaction phase timers partition the App transaction; acquisition phases are nested inside them. Do not sum the two streams. Instrumented wall times are diagnostic, not a before/after speed claim.",
        "Review lanes share this one fixture and Frozen verification slot: record precedes correction. They are different cuts, not paired equivalent-work samples.",
        "Review proposal timing includes the existing fixture's public packet/submission helpers, reference expansion and independent result-root assertion. It is separate from mutation timing.",
        "Initial inventory is after save/Exact and before review setup. Review inventory is after both review lanes; freeze is separately reported setup.",
        "This first-Frozen review sample has no successor lineage or carried review. Existing successor correctness evidence and source-derived cost accounting are separate; Engine canonical/hash/exact totals remain unknown.",
        "Complete review and approval response buffers are released before Exact; the bounded recovery report retains request text until that lane completes.",
        "Approval follows both review lanes on this same fixture. Only missing public review slots are completed; setup is not another endpoint sample.",
        "Approval setup wall includes public slot discovery, remaining review preparation/mutations, readiness and diagnostic bookkeeping. Approval proposal, mutation, fresh WorkPackage read, complete pretty and Exact are separately timed.",
        "Approval uses the existing synthetic fixture human original and public approval-prepare; it does not exercise real human authority."
    ]});
    if prepared_save_only {
        report["kind"] = json!("ng003-prepared-first-work_package-save-diagnostic");
        report["sample_routes"] = json!(["save"]);
        report["limitations"] = json!([
            "One fresh first-Draft fixture per invocation, after a legally selected Plan and before any WorkPackage or Attempt. Not percentiles, a growth matrix or acceptance.",
            "prepared_save_receipt_ns sums fresh public App save, including request decoding, and pretty serialization of its complete App response. Prepared-input production, setup, diagnostic flushes and Exact are outside that sum.",
            "fresh_work_package_query_pretty_ns separately sums a freshly acquired complete public WorkPackage query and pretty serialization of that query alone. It has no equivalent RF public full-WorkPackage endpoint.",
            "The common input projection retains the shared Plan, WorkPackage business fields, risk and original Markdown. Only behavior_contract and semantic_inventory are omitted from that comparison projection, never from the product request.",
            "The versions retain different identity, behavior-contract, decision, generation and publication guarantees; this is matched-business-workflow evidence, not a pure equal-work speedup.",
            "Store probes observe their version-specific transfers and decodes, not physical disk traffic or complete Engine hash work. Do not sum nested instrumentation streams.",
            "The fixed-source release libtest calls public App functions without retaining an App view. No CLI startup, OS-cache-cold or installed-CLI endpoint qualification is claimed.",
            "Exact uses the identical original request and is separately observed, not another first-Draft sample. Setup recovery uses the existing retained public-seed journals."
        ]);
    }
    persist(&report);
    let setup = Instant::now();
    let plan = fixture_data::with_responsibilities(declarations::plan_with_work_packages(
        1,
        None,
        Vec::new(),
    ));
    if prepared_save_only {
        report["comparison_input"]["plan"] = serde_json::to_value(&plan).unwrap();
    }
    let prepared = std::panic::catch_unwind(|| {
        if prepared_save_only {
            Fixture::with_plan_retained(plan, &directory)
        } else {
            Fixture::with_plan(plan)
        }
    });
    report["phases"]["setup"] = json!({"wall_ns":setup.elapsed().as_nanos()});
    let fixture = match prepared {
        Ok(fixture) => fixture,
        Err(error) => {
            report["fatal_error"] = json!(panic_message(error));
            persist(&report);
            panic!(
                "NG003 bounded diagnostic setup failed; see {}",
                report_path.display()
            );
        }
    };
    report["fixture_root"] = json!(fixture.root.path());
    report["setup_operations"] = json!(fixture.setup_operations.borrow().clone());
    persist(&report);
    let call = |action: &str, lane: &str, bytes: &[u8]| {
        assert!(matches!(
            action,
            "save" | "freeze" | "review-record" | "review-correct" | "approve"
        ));
        crate::read_view::acquisition::take_current_diagnostics();
        crate::mutation::take_current_plan_timings();
        let probe = StoreCostProbe::start(fixture.root.path());
        let started = Instant::now();
        let output = match lane {
            "mutation" | "exact" => {
                crate::work_package_spec::live::execute_json(fixture.roots(), action, bytes)
            }
            "read_after" if matches!(action, "save" | "approve") => {
                crate::query::current_owner_json(fixture.roots(), "work_package", bytes)
            }
            "read_after" => crate::work_package_spec::live::execute_json(
                fixture.roots(),
                "review-packet",
                bytes,
            ),
            _ => unreachable!(),
        };
        let wall_ns = started.elapsed().as_nanos();
        let observed = json!({"wall_ns":wall_ns,"error":output.as_ref().err().map(|error|format!("{error:?}")),
            "committed_response":output.as_ref().err().and_then(|error|error.committed_response()),
            "write_observation":output.as_ref().err().and_then(|error|error.write_observation()),
            "store_work":probe.snapshot(),"acquisition":crate::read_view::acquisition::take_current_diagnostics(),
            "transaction_phase_ns":crate::mutation::take_current_plan_timings()});
        drop(probe);
        (output, observed)
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // Do not retain the save's complete response/inventory trees while
        // measuring the subsequent review lanes.
        {
            report["stage"] = json!("proposal");
            persist(&report);
            let started = Instant::now();
            let original = fixture.next_work_package(false);
            let bytes = Fixture::bytes(&original);
            let selector = Fixture::bytes(
                &json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "generation_id":original["generation_id"],"project_id":original["project_id"],
            "work_package_id":original["candidate"]["work_package_id"]}),
            );
            report["phases"]["proposal"] =
                json!({"wall_ns":started.elapsed().as_nanos(),"request_bytes":bytes.len()});
            if prepared_save_only {
                assert_eq!(original["candidate"]["revision"], 1);
                assert_eq!(original["candidate"]["state"], "draft");
                assert!(original["previous"].is_null());
                let mut common = original["candidate"].clone();
                common.as_object_mut().unwrap().remove("behavior_contract");
                common.as_object_mut().unwrap().remove("semantic_inventory");
                report["comparison_input"]["work_package"] = common;
                report["comparison_input"]["risk"] = original["risk"].clone();
                report["comparison_input"]["markdown_body"] = original["markdown_body"].clone();
                report["actual_milestone_bindings"] = original["milestone_bindings"].clone();
                report["prepared_request_json"] = json!(std::str::from_utf8(&bytes).unwrap());
            }
            report["unresolved_request_json"] = json!(String::from_utf8(bytes.clone()).unwrap());
            report["unresolved_action"] = json!("save");
            report["stage"] = json!("mutation");
            persist(&report);
            let (saved, observed) = call("save", "mutation", &bytes);
            report["phases"]["mutation"] = observed;
            persist(&report);
            let saved = saved.unwrap();
            assert_eq!(saved.as_json()["commit"], "committed");
            assert!(saved.as_json()["receipt"].is_object());
            report["first_receipt"] = saved.as_json()["receipt"].clone();
            if prepared_save_only {
                let started = Instant::now();
                let encoded = serde_json::to_vec_pretty(saved.as_json()).unwrap();
                report["phases"]["receipt_output"] =
                    json!({"wall_ns":started.elapsed().as_nanos(),"bytes":encoded.len()});
                report["first_publication"] = saved.as_json()["publication"].clone();
                report["prepared_save_receipt_ns"] = json!(
                    report["phases"]["mutation"]["wall_ns"].as_u64().unwrap() as u128
                        + report["phases"]["receipt_output"]["wall_ns"]
                            .as_u64()
                            .unwrap() as u128
                );
            }
            let first_ledger = prepared_save_only.then(|| current_segment_tip(fixture.root.path()));
            report["stage"] = json!("read_after");
            persist(&report);
            let (after, observed) = call("save", "read_after", &selector);
            report["phases"]["read_after"] = observed;
            persist(&report);
            let after = after.unwrap();
            assert_eq!(
                after.as_json()["facts"]["candidate"]["candidate"],
                original["candidate"]
            );
            let started = Instant::now();
            let encoded = if prepared_save_only {
                serde_json::to_vec_pretty(after.as_json())
            } else {
                serde_json::to_vec_pretty(
                    &json!({"mutation":saved.as_json(),"read_after":after.as_json()}),
                )
            }
            .unwrap();
            report["phases"]["output"] =
                json!({"wall_ns":started.elapsed().as_nanos(),"bytes":encoded.len()});
            if prepared_save_only {
                report["fresh_work_package_query_pretty_ns"] = json!(
                    report["phases"]["read_after"]["wall_ns"].as_u64().unwrap() as u128
                        + report["phases"]["output"]["wall_ns"].as_u64().unwrap() as u128
                );
            }
            report["stage"] = json!("exact");
            persist(&report);
            let (exact, observed) = call("save", "exact", &bytes);
            report["phases"]["exact"] = observed;
            persist(&report);
            let exact = exact.unwrap();
            assert_eq!(exact.as_json()["commit"], "committed");
            assert_eq!(exact.as_json()["receipt"], saved.as_json()["receipt"]);
            if let Some(first_ledger) = first_ledger {
                assert_eq!(current_segment_tip(fixture.root.path()), first_ledger);
                report["read_after_exact_zero_append"] = json!(true);
            }
            assert_eq!(
                exact.as_json()["publication"],
                json!({"status":"historical"})
            );
            let started = Instant::now();
            let encoded = serde_json::to_vec_pretty(exact.as_json()).unwrap();
            report["phases"]["exact_output"] =
                json!({"wall_ns":started.elapsed().as_nanos(),"bytes":encoded.len()});
            report["stage"] = json!("inventory");
            persist(&report);
            let cut = fixture.cut();
            let state = cut
                .view
                .initialized()
                .unwrap()
                .work_package
                .owner_state()
                .unwrap();
            let value = state.payload.as_value();
            assert_eq!(state.state_version, 8);
            assert_eq!(
                value["work_package_encoding"],
                "work_package_track_facts_v8"
            );
            let canonical_len = |value: &Value| {
                keelume_model::canonicalize_json_value_v1(value)
                    .unwrap()
                    .len()
            };
            report["inventory"] = json!({"events":cut.view.source.cut().last_sequence,
            "ledger_bytes":current_encoded_wire_bytes(fixture.root.path()),
            "work_package_tracks":value["work_packages"].as_array().unwrap().len(),"plan_facts":value["plan_facts"].as_array().unwrap().len(),
            "work_package_payload_bytes":state.payload.as_bytes().len(),"plan_facts_bytes":canonical_len(&value["plan_facts"]),
            "selection_bytes":canonical_len(&value["selection"]),"decision_authority_bytes":canonical_len(&value["decision_authority"]),
            "grants":value["decision_authority"]["grants"].as_object().unwrap().len(),
            "occurrences":value["decision_authority"]["occurrences"].as_object().unwrap().len(),
            "revocations":value["decision_authority"]["revocations"].as_array().unwrap().len()});
            let complete_phases: &[&str] = if prepared_save_only {
                &["mutation", "receipt_output", "read_after", "output"]
            } else {
                &["mutation", "read_after", "output"]
            };
            report["combined_mutation_read_after_output_ns"] = json!(
                complete_phases
                    .iter()
                    .map(|phase| report["phases"][*phase]["wall_ns"].as_u64().unwrap() as u128)
                    .sum::<u128>()
            );
        }
        report
            .as_object_mut()
            .unwrap()
            .remove("unresolved_request_json");
        report.as_object_mut().unwrap().remove("unresolved_action");

        if prepared_save_only {
            persist(&report);
            return;
        }

        // The already-saved Draft is frozen through the public mutation.
        // This setup is separate from both review endpoint measurements.
        let mut previous_receipt = {
            report["stage"] = json!("review_freeze_proposal");
            persist(&report);
            let started = Instant::now();
            let bytes = Fixture::bytes(&fixture.next_work_package(true));
            report["review_setup"] = json!({
                "proposal":{"wall_ns":started.elapsed().as_nanos(),"request_bytes":bytes.len()}
            });
            report["unresolved_action"] = json!("freeze");
            report["unresolved_request_json"] = json!(std::str::from_utf8(&bytes).unwrap());
            report["stage"] = json!("review_freeze_mutation");
            persist(&report);
            let (frozen, observed) = call("freeze", "mutation", &bytes);
            report["review_setup"]["mutation"] = observed;
            persist(&report);
            let frozen = frozen.unwrap();
            assert_eq!(frozen.as_json()["commit"], "committed");
            assert!(frozen.as_json()["receipt"].is_object());
            let receipt = frozen.as_json()["receipt"].clone();
            report["review_setup"]["first_receipt"] = receipt.clone();
            receipt
        };
        report
            .as_object_mut()
            .unwrap()
            .remove("unresolved_request_json");
        report.as_object_mut().unwrap().remove("unresolved_action");
        persist(&report);

        for (action, correct) in [("review-record", false), ("review-correct", true)] {
            report["review_lanes"][action] = json!({
                "completed":false,"slot":"verification_primary",
                "input_cut_sequence":previous_receipt["event"]["sequence"],"phases":{}
            });
            report["stage"] = json!(format!("{action}_proposal"));
            persist(&report);
            let (bytes, selector, proposal_ns) = {
                let started = Instant::now();
                let proposal =
                    fixture.review_proposal("verification_primary", "bounded-reviewer", correct);
                let request = fixture.prepare_work_package_review(&proposal);
                if correct {
                    assert_eq!(
                        request["previous_result_root"], previous_receipt["result_root"],
                        "correction must name the just-recorded result"
                    );
                }
                let selector = Fixture::bytes(&json!({
                    "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                    "generation_id":request["generation_id"],
                    "project_id":request["project_id"],
                    "work_package_spec_ref":request["candidate_ref"]
                }));
                let bytes = Fixture::bytes(&request);
                (bytes, selector, started.elapsed().as_nanos())
            };
            report["review_lanes"][action]["phases"]["proposal"] =
                json!({"wall_ns":proposal_ns,"request_bytes":bytes.len()});
            report["unresolved_action"] = json!(action);
            report["unresolved_request_json"] = json!(std::str::from_utf8(&bytes).unwrap());
            report["stage"] = json!(format!("{action}_mutation"));
            persist(&report);
            let (saved, observed) = call(action, "mutation", &bytes);
            report["review_lanes"][action]["phases"]["mutation"] = observed;
            persist(&report);
            let saved = saved.unwrap();
            assert_eq!(saved.as_json()["commit"], "committed");
            assert!(saved.as_json()["receipt"].is_object());
            let receipt = saved.as_json()["receipt"].clone();
            report["review_lanes"][action]["first_receipt"] = receipt.clone();
            report["stage"] = json!(format!("{action}_read_after"));
            persist(&report);
            let (after, observed) = call(action, "read_after", &selector);
            report["review_lanes"][action]["phases"]["read_after"] = observed;
            persist(&report);
            let after = after.unwrap();
            let visible = after.as_json()["facts"]["packets"]
                .as_array()
                .unwrap()
                .iter()
                .find(|facts| facts["packet"]["slot"] == "verification_primary")
                .expect("the recorded verification slot remains readable");
            assert_eq!(
                visible["current_result"]["result"]["result_root"], receipt["result_root"],
                "fresh packet must expose this exact review result"
            );
            report["stage"] = json!(format!("{action}_output"));
            persist(&report);
            {
                let started = Instant::now();
                let encoded = serde_json::to_vec_pretty(&json!({
                    "mutation":saved.as_json(),"read_after":after.as_json()
                }))
                .unwrap();
                report["review_lanes"][action]["phases"]["output"] =
                    json!({"wall_ns":started.elapsed().as_nanos(),"bytes":encoded.len()});
            }
            drop((saved, after));
            report["stage"] = json!(format!("{action}_exact"));
            persist(&report);
            let (exact, observed) = call(action, "exact", &bytes);
            report["review_lanes"][action]["phases"]["exact"] = observed;
            persist(&report);
            let exact = exact.unwrap();
            assert_eq!(exact.as_json()["commit"], "committed");
            assert_eq!(exact.as_json()["receipt"], receipt);
            assert_eq!(
                exact.as_json()["publication"],
                json!({"status":"historical"})
            );
            {
                let started = Instant::now();
                let encoded = serde_json::to_vec_pretty(exact.as_json()).unwrap();
                report["review_lanes"][action]["phases"]["exact_output"] =
                    json!({"wall_ns":started.elapsed().as_nanos(),"bytes":encoded.len()});
            }
            report["review_lanes"][action]["combined_mutation_read_after_output_ns"] = json!(
                ["mutation", "read_after", "output"]
                    .iter()
                    .map(|phase| {
                        report["review_lanes"][action]["phases"][*phase]["wall_ns"]
                            .as_u64()
                            .unwrap() as u128
                    })
                    .sum::<u128>()
            );
            report["review_lanes"][action]["completed"] = json!(true);
            previous_receipt = receipt;
            report
                .as_object_mut()
                .unwrap()
                .remove("unresolved_request_json");
            report.as_object_mut().unwrap().remove("unresolved_action");
            persist(&report);
        }
        report["stage"] = json!("review_inventory");
        persist(&report);
        {
            let cut = fixture.cut();
            let state = cut
                .view
                .initialized()
                .unwrap()
                .work_package
                .owner_state()
                .unwrap();
            let value = state.payload.as_value();
            report["review_inventory"] = json!({
                "events":cut.view.source.cut().last_sequence,
                "tail_events":cut.view.source.tail().len(),
                "ledger_bytes":current_encoded_wire_bytes(fixture.root.path()),
                "work_package_tracks":value["work_packages"].as_array().unwrap().len(),
                "plan_facts":value["plan_facts"].as_array().unwrap().len(),
                "work_package_payload_bytes":state.payload.as_bytes().len()
            });
        }

        // Complete only the remaining public slots. The verification slot
        // already contains the correction measured above.
        report["stage"] = json!("approval_setup");
        report["approval_setup"] =
            json!({"wall_ns":null,"missing_slots":[],"review_slots":{},"ready":null});
        persist(&report);
        let setup_started = Instant::now();
        let missing_slots = {
            let packet = fixture
                .work_package_wire("review-packet", &fixture.work_package_selector(true))
                .unwrap();
            packet.as_json()["facts"]["packets"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| {
                    row.get("current_result")
                        .expect("public packet exposes current_result")
                        .is_null()
                })
                .map(|row| row["packet"]["slot"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        report["approval_setup"]["missing_slots"] = json!(missing_slots);
        for slot in missing_slots {
            report["stage"] = json!(format!("approval_setup_{slot}_proposal"));
            persist(&report);
            let started = Instant::now();
            let proposal =
                fixture.review_proposal(&slot, &format!("bounded-approval-{slot}"), false);
            let bytes = Fixture::bytes(&fixture.prepare_work_package_review(&proposal));
            report["approval_setup"]["review_slots"][slot.as_str()] = json!({
                "proposal":{"wall_ns":started.elapsed().as_nanos(),"request_bytes":bytes.len()}
            });
            report["unresolved_action"] = json!("review-record");
            report["unresolved_request_json"] = json!(std::str::from_utf8(&bytes).unwrap());
            report["stage"] = json!(format!("approval_setup_{slot}_mutation"));
            persist(&report);
            let (saved, observed) = call("review-record", "mutation", &bytes);
            report["approval_setup"]["review_slots"][slot.as_str()]["mutation"] = observed;
            persist(&report);
            let saved = saved.unwrap();
            assert_eq!(saved.as_json()["commit"], "committed");
            assert!(saved.as_json()["receipt"].is_object());
            report["approval_setup"]["review_slots"][slot.as_str()]["first_receipt"] =
                saved.as_json()["receipt"].clone();
            report
                .as_object_mut()
                .unwrap()
                .remove("unresolved_request_json");
            report.as_object_mut().unwrap().remove("unresolved_action");
            persist(&report);
        }
        {
            let readiness = fixture
                .work_package("readiness", &fixture.work_package_selector(true))
                .unwrap();
            report["approval_setup"]["ready"] = readiness["facts"]["ready"].clone();
            assert_eq!(readiness["facts"]["ready"], true);
        }
        report["approval_setup"]["wall_ns"] = json!(setup_started.elapsed().as_nanos());
        report["approval_lane"] = json!({"completed":false,"phases":{}});
        report["stage"] = json!("approve_proposal");
        persist(&report);
        let (bytes, selector, expected_candidate, proposal_ns) = {
            let started = Instant::now();
            let request = fixture.work_package_approval(
                "human-work_package-owner",
                fixture.human_work_package_decision(
                    "human-work_package-owner",
                    "direct",
                    Value::Null,
                ),
            );
            assert_eq!(request["candidate"]["state"], "approved");
            let selector = Fixture::bytes(&json!({
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                "generation_id":request["generation_id"],
                "project_id":request["project_id"],
                "work_package_id":request["candidate"]["work_package_id"]
            }));
            let expected_candidate = request["candidate"].clone();
            let bytes = Fixture::bytes(&request);
            (
                bytes,
                selector,
                expected_candidate,
                started.elapsed().as_nanos(),
            )
        };
        report["approval_lane"]["phases"]["proposal"] =
            json!({"wall_ns":proposal_ns,"request_bytes":bytes.len()});
        report["unresolved_action"] = json!("approve");
        report["unresolved_request_json"] = json!(std::str::from_utf8(&bytes).unwrap());
        report["stage"] = json!("approve_mutation");
        persist(&report);
        let (saved, observed) = call("approve", "mutation", &bytes);
        report["approval_lane"]["phases"]["mutation"] = observed;
        persist(&report);
        let saved = saved.unwrap();
        assert_eq!(saved.as_json()["commit"], "committed");
        assert!(saved.as_json()["receipt"].is_object());
        let receipt = saved.as_json()["receipt"].clone();
        report["approval_lane"]["first_receipt"] = receipt.clone();
        report["stage"] = json!("approve_read_after");
        persist(&report);
        let (after, observed) = call("approve", "read_after", &selector);
        report["approval_lane"]["phases"]["read_after"] = observed;
        persist(&report);
        let after = after.unwrap();
        assert_eq!(
            after.as_json()["facts"]["candidate"]["candidate"],
            expected_candidate,
            "fresh WorkPackage read must expose the exact approved declaration"
        );
        assert_eq!(
            after.as_json()["facts"]["candidate"]["candidate"]["state"],
            "approved"
        );
        assert!(after.as_json()["facts"]["candidate"]["metadata"]["approval"].is_object());
        let approved_cut = after.as_json()["read_prefix"].clone();
        report["stage"] = json!("approve_output");
        persist(&report);
        {
            let started = Instant::now();
            let encoded = serde_json::to_vec_pretty(&json!({
                "mutation":saved.as_json(),"read_after":after.as_json()
            }))
            .unwrap();
            report["approval_lane"]["phases"]["output"] =
                json!({"wall_ns":started.elapsed().as_nanos(),"bytes":encoded.len()});
        }
        drop((saved, after, expected_candidate));
        report["stage"] = json!("approve_exact");
        persist(&report);
        let (exact, observed) = call("approve", "exact", &bytes);
        report["approval_lane"]["phases"]["exact"] = observed;
        persist(&report);
        let exact = exact.unwrap();
        assert_eq!(exact.as_json()["commit"], "committed");
        assert_eq!(exact.as_json()["receipt"], receipt);
        assert_eq!(
            exact.as_json()["publication"],
            json!({"status":"historical"})
        );
        {
            let cut = fixture.cut();
            assert_eq!(json!(cut.view.source.cut()), approved_cut);
        }
        {
            let started = Instant::now();
            let encoded = serde_json::to_vec_pretty(exact.as_json()).unwrap();
            report["approval_lane"]["phases"]["exact_output"] =
                json!({"wall_ns":started.elapsed().as_nanos(),"bytes":encoded.len()});
        }
        report["approval_lane"]["combined_mutation_read_after_output_ns"] = json!(
            ["mutation", "read_after", "output"]
                .iter()
                .map(|phase| {
                    report["approval_lane"]["phases"][*phase]["wall_ns"]
                        .as_u64()
                        .unwrap() as u128
                })
                .sum::<u128>()
        );
        report["approval_lane"]["completed"] = json!(true);
        report
            .as_object_mut()
            .unwrap()
            .remove("unresolved_request_json");
        report.as_object_mut().unwrap().remove("unresolved_action");
        persist(&report);
    }));
    if let Err(error) = result {
        report["fatal_error"] = json!(panic_message(error));
        report["fixture_retained_for_diagnosis"] = json!(true);
        std::mem::forget(fixture);
    } else {
        report["completed"] = json!(true);
        report["stage"] = json!("complete");
        report["fixture_retained_for_diagnosis"] = json!(false);
        report
            .as_object_mut()
            .unwrap()
            .remove("unresolved_request_json");
    }
    persist(&report);
    println!("{}", serde_json::to_string(&report).unwrap());
    assert_eq!(
        report["completed"],
        true,
        "bounded diagnostic incomplete; see {}",
        report_path.display()
    );
}

// Same 21-WorkPackage public fixture as collect, followed through its first natural rollover.
#[test]
fn ng003_task4_natural_rollover_cycle() {
    use crate::planning::service::CurrentPlanSourceV2;
    use crate::test_support::{planning as fixture_data, review as declarations};
    use crate::work_package_spec::live_candidate_contract::Fixture;
    use keelume_model::DeclarationState;

    const MAX_PUBLIC_SAVES: usize = 64;
    require_release_environment();
    let directory = PathBuf::from(
        env::var_os("KEELUME_NG003_BENCHMARK_DIRECTORY")
            .expect("explicit natural-rollover output directory"),
    );
    assert!(directory.is_absolute());
    let directory = fs::canonicalize(directory).unwrap();
    let checkout = fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
    assert!(!directory.starts_with(checkout));
    let path = directory.join("ng003-natural-rollover-cycle.json");
    assert!(!path.exists(), "do not overwrite an earlier observation");
    let persist = |report: &Value| {
        fs::write(&path, serde_json::to_vec_pretty(report).unwrap()).unwrap();
    };
    let mut report = json!({
        "schema_version":1,"kind":"ng003-natural-rollover-cycle",
        "diagnostic_only":true,"work_package_acceptance":false,"completed":false,
        "stage":"bootstrap_and_plan","fatal_error":null,"natural_rollover_observed":false,
        "maximum_public_saves":MAX_PUBLIC_SAVES,
        "fixture":{"work_packages":21,"frozen":20,"draft":1,"initial_draft_saves":1},
        "environment":{"profile":"release","app_configuration":"test/release",
            "os":env::consts::OS,"arch":env::consts::ARCH},
        "setup":{},"mutations":[],"queries":[],"positions":[],
        "unknown":{"physical_disk_bytes":null,"complete_hash_bytes":null,
            "complete_root_calculations":null,"rss_bytes":null,"cross_run_noise":null},
        "limitations":[
            "One legal 21-WorkPackage fixture and its first natural rollover after setup; not percentiles, a paired speedup, RF comparison or WorkPackage acceptance.",
            "Public App endpoints in a release libtest, not installed CLI startup or OS-cache cold. Every query encodes its complete necessary output.",
            "The mutation timer includes all normal snapshot, locator, sync and publication work. Complete output encoding is separate; endpoint_plus_output_ns includes both. Read-after is a separately observed public call. mutation_read_after_endpoint_ns sums the two endpoint/output observations, not intervening diagnostic waits.",
            "Proposal, synced original-request files, diagnostic source/pointer/tail observations and report writes are outside endpoint timers. Their interference with caches and filesystem scheduling is not isolated.",
            "Store probes observe their same-thread transfers/work, not physical I/O. Acquisition and transaction phases overlap; do not add nested streams.",
            "The fixed 64-save limit bounds this diagnostic only. Failure to reach unchanged natural thresholds is incomplete evidence, not permission to generate events or alter thresholds.",
            "Original requests for every WorkPackage mutation after Fixture construction are synced before dispatch. Bootstrap/initial Plan construction precedes this catch boundary and cannot retain its temporary root if construction panics.",
            "Complete mutation responses and structured errors are retained; successful queries retain prefix/metrics/errors, while full output encoding and facts equality are checked during execution. A panic or interruption may leave only the last original request and retained fixture. Report writes are not crash-atomic and no fault-recovery coverage is claimed.",
            "Success retires the temporary fixture; external requests and this diagnostic remain for current review. No per-event owner snapshots or new runner are introduced."
        ]
    });
    persist(&report);
    let bootstrap_started = Instant::now();
    let prepared = std::panic::catch_unwind(|| {
        let mut plan = declarations::plan_with_work_packages(21, None, Vec::new());
        plan.execution_dependencies.clear();
        plan.selected_frontier = (0..21).map(declarations::work_package_id).collect();
        Fixture::with_plan(fixture_data::with_responsibilities(plan))
    });
    report["setup"]["bootstrap_and_plan_wall_ns"] = json!(bootstrap_started.elapsed().as_nanos());
    let fixture = match prepared {
        Ok(fixture) => fixture,
        Err(error) => {
            report["fatal_error"] = json!(panic_message(error));
            report["fixture_retained_for_diagnosis"] = json!(false);
            persist(&report);
            panic!(
                "initial fixture construction failed; see {}",
                path.display()
            );
        }
    };
    report["fixture_root"] = json!(fixture.root.path());
    persist(&report);

    let call = |action: &str, bytes: &[u8]| {
        crate::read_view::acquisition::take_current_diagnostics();
        crate::mutation::take_current_plan_timings();
        let probe = StoreCostProbe::start(fixture.root.path());
        let started = Instant::now();
        let output = match action {
            "plan_query" => crate::query::current_owner_json(fixture.roots(), "plan", bytes),
            "work_package_query" => {
                crate::query::current_owner_json(fixture.roots(), "work_package", bytes)
            }
            _ => crate::work_package_spec::live::execute_json(fixture.roots(), action, bytes),
        };
        let endpoint_ns = started.elapsed().as_nanos();
        let encoding_started = Instant::now();
        let encoded = match &output {
            Ok(output) => serde_json::to_vec_pretty(output.as_json()).unwrap(),
            Err(error) => serde_json::to_vec_pretty(error).unwrap(),
        };
        let output_encoding_ns = encoding_started.elapsed().as_nanos();
        let endpoint_plus_output_ns = started.elapsed().as_nanos();
        let observed = json!({
            "endpoint_ns":endpoint_ns,"output_encoding_ns":output_encoding_ns,
            "endpoint_plus_output_ns":endpoint_plus_output_ns,"output_bytes":encoded.len(),
            "store_work":probe.snapshot(),
            "acquisition":crate::read_view::acquisition::take_current_diagnostics(),
            "transaction_phase_ns":crate::mutation::take_current_plan_timings()
        });
        drop(probe);
        let result = output
            .map(|output| output.as_json().clone())
            .map_err(|error| json!(error));
        (result, observed)
    };
    let position = |label: &str, report: &mut Value| {
        report["stage"] = json!(format!("position:{label}"));
        persist(report);
        crate::read_view::acquisition::take_current_diagnostics();
        let probe = StoreCostProbe::start(fixture.root.path());
        let started = Instant::now();
        let acquired = CurrentPlanSourceV2::open(&fixture.roots());
        let observation = json!({
            "label":label,"source_acquisition_ns":started.elapsed().as_nanos(),
            "store_work":probe.snapshot(),
            "acquisition":crate::read_view::acquisition::take_current_diagnostics(),
            "error":acquired.as_ref().err().map(|error|json!(error))
        });
        drop(probe);
        report["positions"]
            .as_array_mut()
            .unwrap()
            .push(observation);
        persist(report);
        let source = acquired.unwrap();
        source.view.require_settled().unwrap();
        let pointer = match fs::read(fixture.root.path().join(".keelume/current-v3/pointer.json")) {
            Ok(bytes) => serde_json::from_slice::<Value>(&bytes).unwrap(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Value::Null,
            Err(error) => panic!("pointer observation failed: {error}"),
        };
        let selected = if source.view.source.used_previous_base() {
            "previous"
        } else {
            "current"
        };
        let anchor = pointer["body"][selected]["anchor"].clone();
        let cut = source.view.source.cut();
        let owners = source.view.initialized().unwrap();
        let value = json!({
            "cut":cut,"pointer":pointer,"base_anchor":anchor,
            "used_previous_base":source.view.source.used_previous_base(),
            "tail_events":source.view.source.tail().len(),
            "tail_bytes":cut.byte_boundary.checked_sub(anchor["byte_boundary"].as_u64().unwrap_or(0)).unwrap(),
            "tail_body_bytes":current_tail_body_bytes(&source.view.source),
            "rollover_due":source.view.source.rollover_due(),
            "work_package_heads":owners.work_package.current_records().count(),
            "frozen_heads":owners.work_package.current_records()
                .filter(|row|row.candidate().state==DeclarationState::Frozen).count(),
            "draft_heads":owners.work_package.current_records()
                .filter(|row|row.candidate().state==DeclarationState::Draft).count()
        });
        let last = report["positions"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap();
        last["position"] = value.clone();
        last["diagnostic_total_wall_ns"] = json!(started.elapsed().as_nanos());
        persist(report);
        value
    };
    let mutate = |phase: &str, work_package: &WorkPackageId, freeze: bool, report: &mut Value| {
        let index = report["mutations"].as_array().unwrap().len();
        let action = if freeze { "freeze" } else { "save" };
        report["mutations"]
            .as_array_mut()
            .unwrap()
            .push(json!({"phase":phase,"work_package_id":work_package,"action":action,"status":"preparing"}));
        report["stage"] = json!(format!("{phase}:proposal"));
        persist(report);
        crate::read_view::acquisition::take_current_diagnostics();
        let probe = StoreCostProbe::start(fixture.root.path());
        let started = Instant::now();
        let request = fixture.next_work_package_for(work_package, freeze);
        let bytes = Fixture::bytes(&request);
        let proposal = json!({
            "wall_ns":started.elapsed().as_nanos(),"request_bytes":bytes.len(),
            "store_work":probe.snapshot(),
            "acquisition":crate::read_view::acquisition::take_current_diagnostics()
        });
        drop(probe);
        let original = directory.join(format!("ng003-natural-rollover-request-{index:03}.json"));
        report["mutations"][index]["proposal"] = proposal;
        report["mutations"][index]["request_path"] = json!(original);
        report["stage"] = json!(format!("{phase}:persist_original"));
        persist(report);
        let started = Instant::now();
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&original)
            .unwrap();
        file.write_all(&bytes).unwrap();
        file.sync_all().unwrap();
        report["mutations"][index]["request_persist_ns"] = json!(started.elapsed().as_nanos());
        report["mutations"][index]["status"] = json!("dispatching");
        report["stage"] = json!(format!("{phase}:{action}"));
        persist(report);
        let (result, observed) = call(action, &bytes);
        report["mutations"][index]["call"] = observed;
        report["mutations"][index]["status"] =
            json!(if result.is_ok() { "returned" } else { "error" });
        report["mutations"][index]["response"] =
            result.as_ref().ok().cloned().unwrap_or(Value::Null);
        report["mutations"][index]["error"] = result.as_ref().err().cloned().unwrap_or(Value::Null);
        persist(report);
        let saved = result.unwrap();
        assert_eq!(saved["commit"], "committed");
        assert!(saved["receipt"].is_object());
        (index, request)
    };
    let query = |label: &str, action: &str, selector: &Value, report: &mut Value| {
        report["stage"] = json!(label);
        persist(report);
        let (result, observed) = call(action, &Fixture::bytes(selector));
        report["queries"].as_array_mut().unwrap().push(json!({
            "label":label,"action":action,"call":observed,
            "read_prefix":result.as_ref().ok().map(|value|value["read_prefix"].clone()),
            "error":result.as_ref().err()
        }));
        persist(report);
        result.unwrap()
    };
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let initial = position("before_work_package_setup", &mut report);
        let setup_started = Instant::now();
        let draft_work_package = declarations::work_package_id(20);
        mutate("setup_draft", &draft_work_package, false, &mut report);
        for index in 0..20 {
            let work_package = declarations::work_package_id(index);
            mutate(
                "setup_review_work_package",
                &work_package,
                false,
                &mut report,
            );
            mutate(
                "setup_review_work_package",
                &work_package,
                true,
                &mut report,
            );
        }
        report["setup"]["public_work_packages_wall_ns"] = json!(setup_started.elapsed().as_nanos());
        let mut before = position("setup_complete", &mut report);
        assert_eq!(before["work_package_heads"], 21);
        assert_eq!(before["frozen_heads"], 20);
        assert_eq!(before["draft_heads"], 1);
        assert_eq!(
            initial["pointer"], before["pointer"],
            "rollover occurred during setup; this run did not observe its complete cycle"
        );
        report["setup"]["position"] = before.clone();
        let plan_selector = json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "generation_id":before["cut"]["generation_id"],"project_id":"PROJECT","plan_id":"P"
        });
        let work_package_selector = json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "generation_id":before["cut"]["generation_id"],"project_id":"PROJECT","work_package_id":draft_work_package
        });
        for index in 0..MAX_PUBLIC_SAVES {
            let pre_query = if before["rollover_due"] == true {
                let value = query(
                    "pre_rollover_plan_query",
                    "plan_query",
                    &plan_selector,
                    &mut report,
                );
                assert_eq!(value["read_prefix"], before["cut"]);
                Some(value)
            } else {
                None
            };
            report["pending_before"] = before.clone();
            persist(&report);
            let (mutation_index, request) =
                mutate("cycle", &draft_work_package, false, &mut report);
            let after_read = query(
                "work_package_read_after",
                "work_package_query",
                &work_package_selector,
                &mut report,
            );
            assert_eq!(
                after_read["facts"]["candidate"]["candidate"],
                request["candidate"]
            );
            let after = position("after_public_save_and_read", &mut report);
            report["mutations"][mutation_index]["before"] = before.clone();
            report["mutations"][mutation_index]["mutation_read_after_endpoint_ns"] = json!(
                report["mutations"][mutation_index]["call"]["endpoint_plus_output_ns"]
                    .as_u64()
                    .unwrap() as u128
                    + report["queries"].as_array().unwrap().last().unwrap()["call"]
                        ["endpoint_plus_output_ns"]
                        .as_u64()
                        .unwrap() as u128
            );
            report["mutations"][mutation_index]["after"] = after.clone();
            report["cycle_public_saves_completed"] = json!(index + 1);
            report.as_object_mut().unwrap().remove("pending_before");
            persist(&report);
            assert_eq!(after_read["read_prefix"], after["cut"]);
            assert_eq!(
                after["cut"]["last_sequence"].as_u64().unwrap(),
                before["cut"]["last_sequence"].as_u64().unwrap() + 1
            );
            if after["pointer"] != before["pointer"] {
                assert_eq!(before["rollover_due"], true);
                assert_eq!(after["used_previous_base"], false);
                assert_eq!(
                    after["base_anchor"]["sequence"],
                    before["cut"]["last_sequence"]
                );
                assert_eq!(
                    after["base_anchor"]["event_digest"],
                    before["cut"]["last_digest"]
                );
                assert_eq!(
                    after["base_anchor"]["byte_boundary"],
                    before["cut"]["byte_boundary"]
                );
                assert_eq!(after["tail_events"], 1);
                assert_eq!(
                    after["tail_bytes"].as_u64().unwrap(),
                    after["cut"]["byte_boundary"].as_u64().unwrap()
                        - before["cut"]["byte_boundary"].as_u64().unwrap()
                );
                assert_eq!(after["rollover_due"], false);
                assert!(
                    before["tail_bytes"]
                        .as_u64()
                        .unwrap()
                        .checked_add(before["tail_body_bytes"].as_u64().unwrap())
                        .unwrap()
                        >= 4 * 1024 * 1024
                        || before["tail_events"].as_u64().unwrap() >= 1024
                );
                let following = query(
                    "post_rollover_plan_query",
                    "plan_query",
                    &plan_selector,
                    &mut report,
                );
                assert_eq!(following["read_prefix"], after["cut"]);
                assert_eq!(following["facts"], pre_query.unwrap()["facts"]);
                report["natural_rollover_observed"] = json!(true);
                report["trigger_mutation_index"] = json!(mutation_index);
                report["rollover_before"] = before;
                report["rollover_after"] = after;
                break;
            }
            assert_eq!(
                before["rollover_due"], false,
                "due mutation did not roll over"
            );
            before = after;
        }
        assert_eq!(
            report["natural_rollover_observed"], true,
            "bounded public saves did not reach natural rollover; retain incomplete observation"
        );
    }));
    report["setup_operations"] = json!(fixture.setup_operations.borrow().clone());
    report["total_fixture_wall_ns"] = json!(fixture.setup_origin.elapsed().as_nanos());
    if let Err(error) = outcome {
        report["fatal_error"] = json!(panic_message(error));
        report["fixture_retained_for_diagnosis"] = json!(true);
        std::mem::forget(fixture);
    } else {
        report["completed"] = json!(true);
        report["stage"] = json!("complete");
        report["fixture_retained_for_diagnosis"] = json!(false);
    }
    persist(&report);
    println!("{}", serde_json::to_string(&report).unwrap());
    assert_eq!(
        report["completed"],
        true,
        "natural-rollover diagnostic incomplete; see {}",
        path.display()
    );
}

// A bounded structural witness, separate from the existing latency matrix.
// The sparse case grows unrelated WorkPackages while keeping T0000's own declaration
// fixed. The dense control deliberately grows its responsibilities too.
#[test]
fn ng003_task4_representation_growth() {
    use crate::test_support::{planning as fixture_data, review as declarations};
    use crate::work_package_spec::live_candidate_contract::Fixture;
    use keelume_model::current::profile::CurrentOwner;
    require_release_environment();
    let directory = PathBuf::from(
        env::var_os("KEELUME_NG003_BENCHMARK_DIRECTORY").expect("explicit growth output directory"),
    );
    assert!(directory.is_absolute());
    let directory = fs::canonicalize(directory).unwrap();
    let checkout = fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
    assert!(!directory.starts_with(checkout));
    let path = directory.join("ng003-task4-growth.json");
    assert!(!path.exists(), "do not overwrite a prior observation");
    let persist = |report: &Value| {
        fs::write(&path, serde_json::to_vec_pretty(report).unwrap()).unwrap();
    };
    let bytes = |value: &Value| {
        keelume_model::canonicalize_json_value_v1(value)
            .unwrap()
            .len()
    };
    let mut report = json!({"schema_version":1,"kind":"ng003-task4-representation-growth",
    "diagnostic_only":true,"work_package_acceptance":false,"completed":false,"rows":[],
    "limitations":[
        "All fixture writes use public App admission and transactions, not an owner-only builder or padding.",
        "Sparse cases retain T Draft tracks; dense controls retain one Draft track with growing responsibilities. Neither is an RF or cumulative-small-Plan fixture.",
        "One endpoint observation per case, not percentiles, fresh CLI, OS-cold or a paired speedup.",
        "Physical tail and rollover are observed, not held constant. Full semantic derivation and necessary output may still grow quadratically.",
        "Byte sizes are canonical representation sizes, not disk traffic, Git history size, RSS or hash-work counters."
    ]});
    persist(&report);
    let mut sparse_sizes = None;
    let mut sparse_candidate = None;
    let mut dense_head_bytes = 0;
    for dense in [false, true] {
        for count in [21, 42, 84] {
            let shape = if dense {
                "all_work_packages_responsibility"
            } else {
                "unrelated_work_packages"
            };
            report["progress"] =
                json!({"shape":shape,"work_packages":count,"saved":0,"stage":"setup"});
            persist(&report);
            let mut plan = declarations::plan_with_work_packages(count, None, Vec::new());
            plan.execution_dependencies.clear();
            plan.selected_frontier = (0..count).map(declarations::work_package_id).collect();
            let mut plan = json!(fixture_data::with_responsibilities(plan));
            if !dense {
                let all = plan["responsibility_contract"]["definitions"][0]["source_refs"]
                    .as_array()
                    .unwrap();
                let mut definitions = Vec::new();
                for index in 0..count {
                    let requirement = json!({"kind":"requirement","requirement_id":declarations::requirement_id(index)});
                    let mut refs = vec![requirement];
                    if index == 0 {
                        refs.extend(
                            all.iter()
                                .filter(|row| row["kind"] != "requirement")
                                .cloned(),
                        );
                    }
                    definitions.push(json!({"id":format!("own-{index:04}"),"source_refs":refs,
                        "owner_work_package_id":declarations::work_package_id(index),"required_support":{"kind":"work_packages","work_package_ids":[]}}));
                }
                plan["responsibility_contract"]["definitions"] = json!(definitions);
            }
            let fixture = Fixture::with_plan(
                keelume_model::PlanRevision::from_json_v1(&Fixture::bytes(&plan)).unwrap(),
            );
            let retained = if dense { 1 } else { count };
            for index in 0..retained {
                let request =
                    fixture.next_work_package_for(&declarations::work_package_id(index), false);
                fixture.work_package("save", &request).unwrap();
                report["progress"] =
                    json!({"shape":shape,"work_packages":count,"saved":index+1,"stage":"setup"});
                persist(&report);
            }
            let setup_ns = fixture.setup_origin.elapsed().as_nanos();
            let work_package = declarations::work_package_id(0);
            let proposal_started = Instant::now();
            let request = fixture.next_work_package_for(&work_package, false);
            let request_bytes = Fixture::bytes(&request);
            let proposal_ns = proposal_started.elapsed().as_nanos();
            let selector = Fixture::bytes(
                &json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                "generation_id":request["generation_id"],"project_id":"PROJECT","work_package_id":work_package}),
            );
            report["progress"]["stage"] = json!("mutation_read_after");
            persist(&report);
            crate::read_view::acquisition::take_current_diagnostics();
            crate::mutation::take_current_plan_timings();
            let probe = StoreCostProbe::start(fixture.root.path());
            let started = Instant::now();
            let saved = crate::work_package_spec::live::execute_json(
                fixture.roots(),
                "save",
                &request_bytes,
            )
            .unwrap();
            let mutation_ns = started.elapsed().as_nanos();
            let mutation_work = probe.snapshot();
            let mutation_acquisition = crate::read_view::acquisition::take_current_diagnostics();
            let transaction_phases = crate::mutation::take_current_plan_timings();
            drop(probe);
            assert_eq!(saved.as_json()["commit"], "committed");
            let started = Instant::now();
            let after =
                crate::query::current_owner_json(fixture.roots(), "work_package", &selector)
                    .unwrap();
            let query_ns = started.elapsed().as_nanos();
            assert_eq!(
                after.as_json()["facts"]["candidate"]["candidate"],
                request["candidate"]
            );
            let started = Instant::now();
            let output = serde_json::to_vec_pretty(
                &json!({"mutation":saved.as_json(),"read_after":after.as_json()}),
            )
            .unwrap();
            let output_ns = started.elapsed().as_nanos();
            let cut = fixture.cut();
            let owners = cut.view.initialized().unwrap();
            let state = owners.work_package.owner_state().unwrap();
            let value = state.payload.as_value();
            assert_eq!(state.state_version, 8);
            assert_eq!(value["work_packages"].as_array().unwrap().len(), retained);
            assert_eq!(value["plan_facts"].as_array().unwrap().len(), 1);
            let head = &value["work_packages"][0]["head"];
            let facts = &value["plan_facts"][0];
            let rows = after.as_json()["facts"]["candidate"]["sources"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row["key"]["kind"] == "plan")
                .collect::<Vec<_>>();
            assert_eq!(
                rows.len(),
                facts["facts"]["commitment_sources"]
                    .as_array()
                    .unwrap()
                    .len()
            );
            assert!(rows.iter().any(|row| row["relevant"] == false));
            let descriptor = &head["sources"]["plan_sources"];
            assert_eq!(descriptor["facts_ref"], facts["facts_root"]);
            assert_eq!(descriptor["work_package_id"], json!(work_package));
            assert_eq!(descriptor["rules_version"], 3);
            assert_eq!(descriptor.as_object().unwrap().len(), 4);
            let operation = keelume_model::event::OperationAddress::Public(
                keelume_model::event::OperationKey {
                    generation_id: cut.store.generation_id().clone(),
                    operation_epoch: keelume_model::OperationEpoch::new(
                        request["operation_epoch"].as_u64().unwrap(),
                    )
                    .unwrap(),
                    operation_id: keelume_model::Sha256Digest::new(
                        request["operation_id"].as_str().unwrap(),
                    )
                    .unwrap(),
                },
            );
            let event = cut
                .store
                .lookup_current_operation_v2(&cut.view.source, &operation)
                .unwrap()
                .unwrap();
            let payload = event.payload();
            let delta = payload
                .deltas
                .iter()
                .find(|delta| delta.owner == CurrentOwner::WorkPackage)
                .unwrap();
            let record = &delta.payload.as_value()["record"];
            assert_eq!(
                record, head,
                "candidate delta must use the same compact record"
            );
            assert!(
                delta.payload.as_value()["transition"]["plan_facts"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
            let sizes = (bytes(head), bytes(&head["sources"]), bytes(record));
            let row = json!({"shape":shape,"plan_work_packages":count,"retained_tracks":retained,
                "source_count":rows.len(),"responsibility_count":plan["responsibility_contract"]["definitions"].as_array().unwrap().len(),
                "facts_versions":1,"events":cut.view.source.cut().last_sequence,"tail_events":cut.view.source.tail().len(),
                "tail_wire_payload_bytes":cut.view.source.tail().iter().map(|event|event.payload.as_bytes().len()).sum::<usize>(),
                "tail_body_bytes":cut.view.source.tail().iter().map(|event| keelume_model::current::CurrentEventEnvelopeV1::from_payload(&event.payload).unwrap().body.byte_length()).sum::<u64>(),
                "setup_ns":setup_ns,"proposal_ns":proposal_ns,"mutation_ns":mutation_ns,"query_ns":query_ns,"output_ns":output_ns,
                "mutation_read_after_output_ns":mutation_ns+query_ns+output_ns,"output_bytes":output.len(),
                "work_package_payload_bytes":state.payload.as_bytes().len(),"facts_bytes":bytes(facts),
                "head_bytes":sizes.0,"compact_sources_bytes":sizes.1,"candidate_delta_record_bytes":sizes.2,
                "event_wire_payload_bytes":event.event().payload.as_bytes().len(),
                "event_body_bytes":keelume_model::current::CurrentEventEnvelopeV1::from_payload(&event.event().payload).unwrap().body.byte_length(),
                "ledger_bytes":current_encoded_wire_bytes(fixture.root.path()),
                "selection_bytes":bytes(&value["selection"]),"decision_authority_bytes":bytes(&value["decision_authority"]),
                "mutation_work":mutation_work,"mutation_acquisition":mutation_acquisition,"transaction_phase_ns":transaction_phases});
            report["rows"].as_array_mut().unwrap().push(row);
            persist(&report);
            if dense {
                assert!(
                    sizes.0 > dense_head_bytes,
                    "growing own obligations remain real bytes"
                );
                dense_head_bytes = sizes.0;
            } else {
                if let Some(previous) = sparse_sizes {
                    assert_eq!(
                        sizes, previous,
                        "unrelated Plan universe must not expand the record/delta"
                    );
                }
                if let Some(previous) = &sparse_candidate {
                    assert_eq!(
                        &request["candidate"], previous,
                        "control must keep WorkPackage commitments fixed"
                    );
                }
                sparse_sizes = Some(sizes);
                sparse_candidate = Some(request["candidate"].clone());
            }
        }
    }
    report["completed"] = json!(true);
    report["progress"] = json!({"stage":"complete"});
    persist(&report);
    println!("{}", serde_json::to_string(&report).unwrap());
}

// Closed named consumer/diagnostic workloads. None is a performance comparison
// or a generic scale-parameter interface; existing report contracts stay distinct.
enum Ng003GeneratedWitness {
    Small,
    BoundedRollover,
    TwoWorkPackageAccumulation,
    ReviewCorrections,
    ReviewScale,
    RfDeclarationProbe,
    RfReviewHistory,
    RfCountPrefix {
        target: u64,
        final_work_packages: usize,
    },
    RfFirstFeedback,
    RfFirstFeedbackSmall,
}

// Two closed cases: the diagnostic uses T1000; the direct branch witness uses
// T4. Neither permits a numeric scale knob or starts generated history.
fn ng003_rf_first_feedback(small_witness: bool) -> Value {
    require_release_environment();
    let binary = require_fixed_keelume_binary();
    let directory = PathBuf::from(
        env::var_os("KEELUME_NG003_BENCHMARK_DIRECTORY").expect("first-feedback output directory"),
    );
    let directory = benchmark_run_directory(&directory).expect("runner-approved benchmark output");
    let work_packages = if small_witness { 4 } else { SCALE_TASKS };
    let run_path = directory.join("ng003-rf-first-feedback-run.json");
    assert!(!run_path.exists());
    let declaration = ng003_rf_original(
        &directory,
        "declaration",
        &scale_plan(1, "draft", work_packages),
        true,
    );
    let mut report = json!({
        "schema_version":1,"kind":"ng003-rf-first-feedback","mode":"collect",
        "completed":false,"stage":"public_seed_and_first_correction","fatal_error":null,
        "diagnostic_only":true,"work_package_acceptance":false,"performance_comparison":"not_evaluated",
        "readable_sampling":"first-only-v1","timing_contract":NG003_RF_HISTORY_TIMING_CONTRACT,
        "fixture":{"kind":if small_witness {"rf-first-feedback-t4-m1-v1"} else {"rf-first-feedback-t1000-m1-v1"},
            "plan_work_packages":work_packages,"retained_tracks":1,"generated_events":0,"public_corrections":1,
            "mutation_exact_retries":1,"history_route":"work_package_review_correct","history_work_package":"T-1",
            "history_slot":"verification_primary","sample_events":0},
        "environment":{"profile":"release","app_configuration":"test/release",
            "keelume_binary":binary,"keelume_binary_digest":sha256_file(&binary),"os":env::consts::OS,"arch":env::consts::ARCH},
        "declaration_original":declaration,"witness_original":null,
        "limitations":[
            "One retained public RF-shaped seed, one true correction with full fresh review-packet and borrowed pretty serialization, then the original mutation Exact and cold four-owner comparison. No generated chunk or target-cut sampling is entered.",
            "The T4 direct witness exercises this same retained transport/serializer branch; it is not T1000 RSS, latency or resource feasibility evidence. Neither case completes V15, 10k/100k history, RF comparison or WorkPackage acceptance.",
            "Retained Plan consumers move the raw wire value and complete request templates, release full packets/facts before the next call, and do not pretty-serialize decisions solely to count bytes. Full public output construction and synced originals remain; setup timing differs from the former expanded+pretty scope and is not an endpoint speedup.",
            "Complete requests and known returns remain synced outside endpoint timing. Failure keeps originals and the disposable fixture; a request without a return remains unknown. Cold means a fresh App/Store acquisition, not OS-cache cold."
        ]
    });
    fs::write(&run_path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ng003_task4_generated_chunks(if small_witness {
            Ng003GeneratedWitness::RfFirstFeedbackSmall
        } else {
            Ng003GeneratedWitness::RfFirstFeedback
        })
    })) {
        Ok(witness) => {
            let path = directory.join("ng003-generated-rf-first-feedback.json");
            report["witness_original"] = json!({"path":path,
                "bytes":fs::metadata(&path).unwrap().len(),"digest":sha256_file(&path)});
            for key in ["completed", "stage", "fatal_error"] {
                report[key] = witness[key].clone();
            }
        }
        Err(error) => {
            report["fatal_error"] = json!(panic_message(error));
            report["stage"] = json!("first_feedback_incomplete");
        }
    }
    fs::write(&run_path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    println!("{}", serde_json::to_string(&report).unwrap());
    assert_eq!(
        report["completed"],
        true,
        "first feedback incomplete; see {}",
        run_path.display()
    );
    report
}

#[test]
fn ng003_task4_rf_first_feedback_small() {
    ng003_rf_first_feedback(true);
}

// Closed RF-history sampling rule, also exercised by the existing small
// ReviewCorrections family. The producer supplies a real returned receipt
// sequence; the later cold/stored checks bind that receipt to the actual cut.
fn ng003_rf_history_readable_sample(phase: &str, returned_sequence: u64) -> bool {
    phase == "equivalence_0"
        || phase.ends_with("_bridge") && [10000, 100000].contains(&returned_sequence)
}

#[test]
fn ng003_task4_rf_history_readable_sampling_boundaries() {
    assert!(ng003_rf_history_readable_sample("equivalence_0", 21));
    assert!(!ng003_rf_history_readable_sample("equivalence_1", 22));
    for sequence in [10000, 100000] {
        assert!(ng003_rf_history_readable_sample("H00000_bridge", sequence));
        for phase in [
            "H00000_generated_exact_retry",
            "review_earliest_exact_retry",
            "review_latest_exact_retry",
        ] {
            assert!(!ng003_rf_history_readable_sample(phase, sequence));
        }
    }
    for sequence in [23, 9999, 10001, 99999, 100001] {
        assert!(!ng003_rf_history_readable_sample("H00000_bridge", sequence));
    }
}

#[test]
fn ng003_task4_generated_chunk_discriminator() {
    ng003_task4_generated_chunks(Ng003GeneratedWitness::Small);
}

#[test]
fn ng003_task4_generated_chunk_rollover() {
    ng003_task4_generated_chunks(Ng003GeneratedWitness::BoundedRollover);
}

#[test]
fn ng003_task4_generated_two_work_package_accumulation() {
    ng003_task4_generated_chunks(Ng003GeneratedWitness::TwoWorkPackageAccumulation);
}

#[test]
fn ng003_task4_generated_review_corrections() {
    ng003_task4_generated_chunks(Ng003GeneratedWitness::ReviewCorrections);
}

#[test]
fn ng003_task4_public_accumulation_obligations() {
    use crate::test_support::{planning as fixture_data, review as declarations};
    use crate::work_package_spec::live_candidate_contract::{
        Fixture, expand_work_package_facts_oracle,
    };
    use keelume_model::DeclarationState;
    use keelume_model::current::profile::CurrentOwner;

    require_release_environment();
    let directory = PathBuf::from(
        env::var_os("KEELUME_NG003_BENCHMARK_DIRECTORY")
            .expect("explicit public-accumulation output directory"),
    );
    assert!(directory.is_absolute());
    let directory = fs::canonicalize(directory).unwrap();
    let checkout = fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
    assert!(!directory.starts_with(checkout));
    let path = directory.join("ng003-public-accumulation-obligations.json");
    assert!(!path.exists(), "do not overwrite an earlier observation");
    let persist = |report: &Value| {
        fs::write(&path, serde_json::to_vec_pretty(report).unwrap()).unwrap();
    };
    let mut report = json!({
        "schema_version":1,"kind":"ng003-public-accumulation-obligations",
        "diagnostic_only":true,"work_package_acceptance":false,"completed":false,
        "samples_per_case":1,"fatal_error":null,"cases":[],
        "unknown":{"cross_run_noise":null,"physical_disk_bytes":null,
            "complete_hash_bytes":null,"rss_bytes":null},
        "limitations":[
            "Two bounded public App cases with identical approved P declaration bytes, not a slope, percentile, RF comparison or WorkPackage acceptance.",
            "U is a genuinely Approved WorkPackageSpec. U-to-D and U-to-F are actual Plan/coverage dependency declarations, not completed upstream Attempts or NG-004 execution gates.",
            "D/U/F are constructed last in both cost cases. Selection occurrences, old owner state and tails differ and are reported, not assumed controlled.",
            "Obligation retention is tested only after cost sampling. Open Finding and stale selection are separate facts; neither is presented as the sole reason for every refusal.",
            "Every measured endpoint reacquires current state. This is not fresh CLI startup, OS-cache cold or a paired speedup measurement.",
            "Setup journaling, preparation, position diagnostics, report flushes and assertions are outside endpoint timers. Their cache/scheduling interference is not isolated.",
            "Store probes observe same-thread work, not physical I/O. Acquisition and transaction phases overlap and must not be summed.",
            "Bootstrap/initial P construction precedes the returned Fixture and request journal. Constructor failure is reported but cannot retain that temporary root; later failure retains the fixture and original-request journal.",
            "Success retires temporary fixtures. No fault injection, previous-base recovery, long-term accumulation or 1k/100k qualification is added."
        ]
    });
    persist(&report);

    // Keep U at the fixture's existing default WorkPackage ID so its actual approval
    // producer is reused unchanged. No approval policy is copied here.
    let u = declarations::work_package_id(0);
    let d = declarations::work_package_id(1);
    let f = declarations::work_package_id(2);
    let mut declaration = json!(declarations::plan_with_work_packages(3, None, Vec::new()));
    declaration["selected_frontier"] = json!([u, d, f]);
    declaration["execution_dependencies"] = json!([
        {"upstream_work_package_id":u,"downstream_work_package_id":d,
            "intent":"The Draft consumer retains the provider obligation"},
        {"upstream_work_package_id":u,"downstream_work_package_id":f,
            "intent":"The Frozen consumer retains the provider obligation"}
    ]);
    let plan = fixture_data::with_responsibilities(
        keelume_model::PlanRevision::from_json_v1(&Fixture::bytes(&declaration)).unwrap(),
    );
    let publish_old_plans = |fixture: &Fixture| {
        for id in ["Q", "R"] {
            let work_package = keelume_model::WorkPackageId::new(format!("{id}-TASK")).unwrap();
            let mut old = declarations::plan_with_work_packages(1, None, Vec::new());
            old.id = keelume_model::PlanId::new(id).unwrap();
            old.requirements[0].id =
                keelume_model::RequirementId::new(format!("{id}-REQ")).unwrap();
            old.requirements[0].owner_work_package_id = work_package.clone();
            old.milestones[0].work_package_ids = vec![work_package.clone()];
            old.execution_dependencies.clear();
            old.selected_frontier = vec![work_package.clone()];
            fixture.publish_distinct_plan(&fixture_data::with_responsibilities(old));
            fixture.decide_named_plan(id, 3, true);
            assert_eq!(
                fixture
                    .work_package("save", &fixture.next_work_package_for(&work_package, false))
                    .unwrap()["commit"],
                "committed"
            );
        }
        fixture.decide_named_plan("P", 3, true);
    };
    let position = |fixture: &Fixture| {
        let source = fixture.cut();
        let owners = source.view.initialized().unwrap();
        let states = owners.owner_states().unwrap();
        let work_package = states
            .iter()
            .find(|row| row.owner == CurrentOwner::WorkPackage)
            .unwrap();
        let planning = states
            .iter()
            .find(|row| row.owner == CurrentOwner::Planning)
            .unwrap();
        let pointer = match fs::read(fixture.root.path().join(".keelume/current-v3/pointer.json")) {
            Ok(bytes) => serde_json::from_slice::<Value>(&bytes).unwrap(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Value::Null,
            Err(error) => panic!("pointer observation failed: {error}"),
        };
        let selected = if source.view.source.used_previous_base() {
            "previous"
        } else {
            "current"
        };
        let anchor = pointer["body"][selected]["anchor"].clone();
        let cut = source.view.source.cut();
        let selection = owners.planning.selection().unwrap();
        json!({
            "cut":cut,"base_anchor":anchor,
            "used_previous_base":source.view.source.used_previous_base(),
            "tail_events":source.view.source.tail().len(),
            "tail_bytes":cut.byte_boundary
                .checked_sub(anchor["byte_boundary"].as_u64().unwrap_or(0)).unwrap(),
            "tail_body_bytes":current_tail_body_bytes(&source.view.source),
            "rollover_due":source.view.source.rollover_due(),
            "selected_plan":selection.selected_plan(),
            "selection_operation":selection.coordinate().operation_id(),
            "selection_sequence":selection.coordinate().sequence(),
            "planning_records":planning.payload.as_value()["plans"].as_array().unwrap().len(),
            "planning_approvals":planning.payload.as_value()["approvals"].as_array().unwrap().len(),
            "work_package_tracks":owners.work_package.current_records().count(),
            "facts":work_package.payload.as_value()["plan_facts"].as_array().unwrap().iter()
                .map(|row|json!({
                    "facts_root":row["facts_root"],
                    "plan_ref":row["facts"]["plan_ref"],
                    "version":row["facts"]["facts_version"],
                    "source_count":row["facts"]["commitment_sources"].as_array().map(Vec::len),
                    "responsibility_count":row["facts"]["source_review_bindings"].as_array().map(Vec::len)
                })).collect::<Vec<_>>(),
            "owner_payload_bytes":states.iter()
                .map(|row|(format!("{:?}",row.owner),row.payload.as_bytes().len()))
                .collect::<BTreeMap<_,_>>()
        })
    };
    let mut fixed_plan_bytes = None::<Vec<u8>>;
    for old_plan_count in [0, 2] {
        let setup_started = Instant::now();
        let built = std::panic::catch_unwind(|| Fixture::with_plan(plan.clone()));
        let mut fixture = match built {
            Ok(fixture) => fixture,
            Err(error) => {
                report["fatal_error"] = json!(panic_message(error));
                persist(&report);
                panic!("initial public P setup failed; see {}", path.display());
            }
        };
        let index = report["cases"].as_array().unwrap().len();
        report["cases"].as_array_mut().unwrap().push(Value::Null);
        let mut case = json!({
            "old_plans_before_DUF":old_plan_count,"completed":false,
            "fixture_root":fixture.root.path(),"stage":"public_setup",
            "phases":{},"fatal_error":null
        });
        let flush = |case: &Value, report: &mut Value| {
            report["cases"][index] = case.clone();
            persist(report);
        };
        flush(&case, &mut report);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let journal =
                directory.join(format!("ng003-public-accumulation-{old_plan_count}.jsonl"));
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&journal)
                .unwrap()
                .sync_all()
                .unwrap();
            case["setup_request_journal"] = json!(journal);
            flush(&case, &mut report);
            fixture.setup_request_journal = Some(journal.clone());
            if old_plan_count != 0 {
                publish_old_plans(&fixture);
            }
            let selected = fixture.cut();
            let p_bytes = keelume_model::canonicalize_json_value_v1(&json!(
                selected
                    .view
                    .initialized()
                    .unwrap()
                    .planning
                    .selected_approved()
                    .unwrap()
                    .approval()
                    .candidate()
                    .unwrap()
            ))
            .unwrap();
            if let Some(expected) = &fixed_plan_bytes {
                assert_eq!(&p_bytes, expected, "P commitments must be byte-identical");
            } else {
                fixed_plan_bytes = Some(p_bytes.clone());
            }
            case["approved_P_json"] = json!(String::from_utf8(p_bytes).unwrap());
            drop(selected);

            // All three current-P tracks are created after unrelated history.
            for work_package in [&d, &u, &f] {
                assert_eq!(
                    fixture
                        .work_package("save", &fixture.next_work_package_for(work_package, false))
                        .unwrap()["commit"],
                    "committed"
                );
                if work_package != &d {
                    assert_eq!(
                        fixture
                            .work_package(
                                "freeze",
                                &fixture.next_work_package_for(work_package, true)
                            )
                            .unwrap()["commit"],
                        "committed"
                    );
                }
            }
            fixture.pass_work_package_reviews_for(&u);
            let approval = fixture.work_package_approval(
                "human-work_package-owner",
                fixture.human_work_package_decision(
                    "human-work_package-owner",
                    "direct",
                    Value::Null,
                ),
            );
            let approved = fixture.work_package("approve", &approval).unwrap();
            assert_eq!(approved["commit"], "committed");
            fixture.pass_work_package_reviews_for(&f);
            let mut proposal = fixture.review_proposal_for(
                &f,
                "decomposition_primary",
                "work_package-reviewer-decomposition_primary",
                true,
            );
            let questioned = proposal["passed_obligations"]
                .as_array_mut()
                .unwrap()
                .remove(0);
            proposal["verdict"] = json!("changes_requested");
            proposal["findings"] = json!([{
                "obligation_key":questioned["obligation_key"],
                "obligation_root":questioned["obligation_root"],
                "severity":"major",
                "summary":"Retain this unresolved consumer obligation across unrelated Plan history",
                "required_risk_flags":["false_green"]
            }]);
            let (finding_request, finding_result) = fixture.record_work_package_review(&proposal);
            let frozen_selector = fixture.work_package_selector_for(&f, true);
            let readiness = fixture.work_package("readiness", &frozen_selector).unwrap();
            assert_eq!(readiness["facts"]["state"], "frozen");
            assert_eq!(readiness["facts"]["current_selection"], true);
            assert_eq!(readiness["facts"]["ready"], false);
            assert_eq!(
                readiness["facts"]["missing_required_review_slots"],
                json!([])
            );
            assert_eq!(
                readiness["facts"]["open_findings"]
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );
            let findings = readiness["facts"]["open_findings"].clone();
            let preparation = fixture
                .work_package(
                    "preparation-context",
                    &fixture.work_package_selector_for(&d, false),
                )
                .unwrap();
            for consumer in [&d, &f] {
                assert!(
                    preparation["facts"]["required_sources"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|row| row["key"]["source_ref"]
                            == json!({
                                "kind":"dependency","upstream_work_package_id":u,
                                "downstream_work_package_id":consumer
                            }))
                );
            }
            {
                let cut = fixture.cut();
                let work_packages = &cut.view.initialized().unwrap().work_package;
                assert_eq!(
                    work_packages.latest(&d).unwrap().candidate().state,
                    DeclarationState::Draft
                );
                assert_eq!(
                    work_packages.latest(&u).unwrap().candidate().state,
                    DeclarationState::Approved
                );
                assert!(
                    work_packages
                        .latest(&u)
                        .unwrap()
                        .reviewed_frozen_ref()
                        .is_some()
                );
                assert_eq!(
                    work_packages.latest(&f).unwrap().candidate().state,
                    DeclarationState::Frozen
                );
            }
            case["approval_original"] = approval.clone();
            case["approval_receipt"] = approved["receipt"].clone();
            case["finding_original"] = finding_request.clone();
            case["finding_receipt"] = finding_result["receipt"].clone();
            case["readiness_before_sampling"] = readiness["facts"].clone();
            case["setup_wall_ns"] = json!(setup_started.elapsed().as_nanos());
            fixture.setup_request_journal = None;
            case["before"] = position(&fixture);
            assert_eq!(
                case["before"]["work_package_tracks"],
                json!(3 + old_plan_count)
            );
            case["stage"] = json!("proposal");
            flush(&case, &mut report);

            let started = Instant::now();
            let original = fixture.next_work_package_for(&d, false);
            let bytes = Fixture::bytes(&original);
            let selector = Fixture::bytes(&json!({
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                "generation_id":original["generation_id"],"project_id":"PROJECT","work_package_id":d
            }));
            case["phases"]["proposal"] = json!({"wall_ns":started.elapsed().as_nanos()});
            case["mutation_request_json"] = json!(String::from_utf8(bytes.clone()).unwrap());
            let call = |lane: &str, bytes: &[u8]| {
                crate::read_view::acquisition::take_current_diagnostics();
                crate::mutation::take_current_plan_timings();
                let probe = StoreCostProbe::start(fixture.root.path());
                let started = Instant::now();
                let output = match lane {
                    "mutation" | "exact" => {
                        crate::work_package_spec::live::execute_json(fixture.roots(), "save", bytes)
                    }
                    "read_after" => {
                        crate::query::current_owner_json(fixture.roots(), "work_package", bytes)
                    }
                    _ => unreachable!(),
                };
                let observed = json!({
                    "wall_ns":started.elapsed().as_nanos(),
                    "error":output.as_ref().err().map(|error|format!("{error:?}")),
                    "store_work":probe.snapshot(),
                    "acquisition":crate::read_view::acquisition::take_current_diagnostics(),
                    "transaction_phase_ns":crate::mutation::take_current_plan_timings()
                });
                drop(probe);
                (output, observed)
            };
            case["stage"] = json!("mutation");
            flush(&case, &mut report);
            let (saved, observation) = call("mutation", &bytes);
            case["phases"]["mutation"] = observation;
            flush(&case, &mut report);
            let saved = saved.unwrap();
            assert_eq!(saved.as_json()["commit"], "committed");
            case["mutation_response"] = saved.as_json().clone();
            case["stage"] = json!("read_after");
            flush(&case, &mut report);
            let (after, observation) = call("read_after", &selector);
            case["phases"]["read_after"] = observation;
            flush(&case, &mut report);
            let after = after.unwrap();
            assert_eq!(
                after.as_json()["facts"]["candidate"]["candidate"],
                original["candidate"]
            );
            let started = Instant::now();
            let output = serde_json::to_vec_pretty(&json!({
                "mutation":saved.as_json(),"read_after":after.as_json()
            }))
            .unwrap();
            case["phases"]["output"] =
                json!({"wall_ns":started.elapsed().as_nanos(),"bytes":output.len()});
            case["stage"] = json!("exact");
            flush(&case, &mut report);
            let (exact, observation) = call("exact", &bytes);
            case["phases"]["exact"] = observation;
            flush(&case, &mut report);
            let exact = exact.unwrap();
            assert_eq!(exact.as_json()["receipt"], saved.as_json()["receipt"]);
            assert_eq!(
                exact.as_json()["publication"],
                json!({"status":"historical"})
            );
            case["mutation_read_after_output_ns"] = json!(
                ["mutation", "read_after", "output"]
                    .iter()
                    .map(|phase| case["phases"][*phase]["wall_ns"].as_u64().unwrap())
                    .sum::<u64>()
            );
            case["after_sampling"] = position(&fixture);

            // Different question, outside the fixed-P sample: old candidates
            // and unresolved Findings must survive a new selection occurrence.
            case["stage"] = json!("obligation_retention");
            flush(&case, &mut report);
            let retained = {
                let cut = fixture.cut();
                let owners = cut.view.initialized().unwrap();
                [&d, &u, &f]
                    .into_iter()
                    .map(|work_package| {
                        let facts = owners
                            .work_package
                            .query_facts(&owners.planning, work_package)
                            .unwrap();
                        (
                            work_package.clone(),
                            expand_work_package_facts_oracle(&facts)["candidate"].clone(),
                        )
                    })
                    .collect::<Vec<_>>()
            };
            fixture.setup_request_journal = Some(journal);
            if old_plan_count == 0 {
                publish_old_plans(&fixture);
            } else {
                fixture.decide_named_plan("Q", 3, true);
                fixture.decide_named_plan("R", 3, true);
                fixture.decide_named_plan("P", 3, true);
            }
            fixture.setup_request_journal = None;
            let current = fixture
                .work_package(
                    "preparation-context",
                    &fixture.work_package_selector_for(&d, false),
                )
                .unwrap();
            assert_eq!(
                current["facts"]["plan_ref"],
                preparation["facts"]["plan_ref"]
            );
            assert_ne!(
                current["facts"]["selection_event_digest"],
                preparation["facts"]["selection_event_digest"]
            );
            let cut = fixture.cut();
            let owners = cut.view.initialized().unwrap();
            for (work_package, original_row) in &retained {
                let facts = owners
                    .work_package
                    .query_facts(&owners.planning, work_package)
                    .unwrap();
                assert_eq!(
                    &expand_work_package_facts_oracle(&facts)["candidate"],
                    original_row
                );
            }
            drop(cut);
            let stale = fixture.work_package("readiness", &frozen_selector).unwrap();
            assert_eq!(stale["facts"]["open_findings"], findings);
            assert_eq!(stale["facts"]["current_revision"], true);
            assert_eq!(stale["facts"]["current_selection"], false);
            assert_eq!(stale["facts"]["ready"], false);
            assert_eq!(stale["facts"]["execution_ready"], false);
            assert_eq!(
                stale["facts"]["execution_blockers"],
                json!(["attempt_eligibility_not_evaluated"])
            );
            for (request, receipt) in [
                (&approval, &approved["receipt"]),
                (&finding_request, &finding_result["receipt"]),
                (&original, &saved.as_json()["receipt"]),
            ] {
                let exact = crate::planning::api::query_operation_json(
                    fixture.roots(),
                    &Fixture::bytes(request),
                )
                .unwrap();
                assert_eq!(exact.as_json()["outcome"], "exact");
                assert_eq!(&exact.as_json()["receipt"], receipt);
            }
            case["retention"] = json!({
                "readiness":stale["facts"],"position":position(&fixture),
                "same_plan_ref_new_selection":true,"unchanged_DUF_records":true,
                "original_approval_finding_and_mutation_receipts_exact":true,
                "same_plan_rebase_attempted":false
            });
        }));
        case["setup_operations"] = json!(fixture.setup_operations.borrow().clone());
        case["total_fixture_wall_ns"] = json!(fixture.setup_origin.elapsed().as_nanos());
        match outcome {
            Ok(()) => {
                case["completed"] = json!(true);
                case["stage"] = json!("complete");
                case["fixture_retained_for_diagnosis"] = json!(false);
            }
            Err(error) => {
                case["fatal_error"] = json!(panic_message(error));
                case["fixture_retained_for_diagnosis"] = json!(true);
                std::mem::forget(fixture);
                flush(&case, &mut report);
                panic!(
                    "public accumulation case incomplete; see {}",
                    path.display()
                );
            }
        }
        flush(&case, &mut report);
    }
    report["completed"] = json!(true);
    persist(&report);
    println!("{}", serde_json::to_string(&report).unwrap());
}

fn ng003_rf_history_original(directory: &Path, label: &str, value: &Value) -> Value {
    ng003_rf_original(directory, label, value, false)
}

fn ng003_rf_original(directory: &Path, label: &str, value: &Value, first_only: bool) -> Value {
    let prefix = if first_only {
        "ng003-rf-first-feedback"
    } else {
        "ng003-rf-review-history"
    };
    ng003_named_original(directory, prefix, label, value)
}

fn ng003_named_original(directory: &Path, prefix: &str, label: &str, value: &Value) -> Value {
    let path = directory.join(format!("{prefix}-{label}.json"));
    let bytes = serde_json::to_vec_pretty(value).unwrap();
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    file.write_all(&bytes).unwrap();
    file.sync_all().unwrap();
    json!({"path":path,"bytes":bytes.len(),"digest":format!("sha256:{:x}", Sha256::digest(&bytes))})
}

// Complete public wire, narrowly consumed obligation identities. No recursive
// basis expansion or second admission policy is needed to author this judgment.
fn ng003_rf_history_review_proposal(
    fixture: &crate::work_package_spec::live_candidate_contract::Fixture,
    work_package: &WorkPackageId,
    correct: bool,
) -> Value {
    ng003_rf_review_proposal(fixture, work_package, correct, false)
}

fn ng003_rf_review_proposal(
    fixture: &crate::work_package_spec::live_candidate_contract::Fixture,
    work_package: &WorkPackageId,
    correct: bool,
    evolved: bool,
) -> Value {
    let output = fixture
        .work_package_wire(
            "review-packet",
            &fixture.work_package_selector_for(work_package, true),
        )
        .unwrap();
    let bundle = &output.as_json()["facts"];
    let facts = bundle["packets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|facts| facts["packet"]["slot"] == "verification_primary")
        .unwrap();
    let packet = &facts["packet"];
    assert_eq!(facts["predecessor_findings"], json!([]));
    assert_eq!(
        packet
            .get("evolution")
            .is_some_and(|value| !value.is_null()),
        evolved
    );
    let passed = packet["obligations"].as_array().unwrap().iter().map(|row| {
        let pointer = row["$ref"].as_str().expect("documented public obligation reference");
        assert_eq!(row.as_object().unwrap().len(), 1);
        assert!(pointer.starts_with("/common/obligations/"));
        let obligation = bundle.pointer(pointer).unwrap();
        assert!(!obligation["key"].is_null() && !obligation["obligation_root"].is_null());
        json!({"obligation_key":obligation["key"],"obligation_root":obligation["obligation_root"]})
    }).collect::<Vec<_>>();
    let mut proposal = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "operation_epoch":output.as_json()["operation_epoch"],
        "generation_id":output.as_json()["generation_id"],"project_id":"PROJECT",
        "operation_id":fixture.operation(),"route":if correct {"work_package_review_correct"} else {"work_package_review_record"},
        "workspace_binding_digest":null,"candidate_ref":packet["candidate_ref"],"candidate_root":null,
        "participant_basis_root":null,"coverage_root":null,"packet_root":packet["packet_root"],
        "slot":"verification_primary","reviewer_reference":"generated-reviewer","courier_reference":"work_package-review-courier",
        "expected_planning_root":null,"expected_work_package_root":null,"predecessor_batch_root":null,
        "verdict":"pass","summary":"Synthetic complete-slot judgment of this exact initial Frozen candidate",
        "passed_obligations":passed,"findings":[],"predecessor_dispositions":[],"supporting_originals":[]});
    if evolved {
        assert_eq!(
            packet["evolution"]["interactions"],
            json!({"$ref":"/common/evolution/interactions"})
        );
        let impacts = output.as_json()["facts"]
            .pointer("/common/evolution/interactions")
            .unwrap()
            .as_array()
            .unwrap();
        proposal["summary"] =
            json!("Complete fresh review of the genuine RF successor, without carry shortcuts");
        proposal["review_strategy"] = json!({"mode":"full","interaction_dispositions":
            impacts.iter().map(|impact| json!({
                "impact_root":impact["impact_root"],"judgment":"unknown",
                "reason":"Full fresh review does not infer locality from equal guarantees"
            })).collect::<Vec<_>>()});
    }
    if correct {
        proposal["previous_result_root"] = facts["current_result"]["result"]["result_root"].clone();
        assert!(!proposal["previous_result_root"].is_null());
        proposal["correction_reason"] = json!("Exercise a legal complete-slot correction chain");
    }
    proposal
}

// Eight Plan mutations, one actual Frozen rebase, one fresh record, one final correction.
// The small public witness must confirm this reserve before authorizing a large run.
// Every case independently checks its actual increment; mismatch fails, never pads a cut.
const NG003_COUNT_TRANSITION_RESERVE: u64 = 11;

fn ng003_count_retained_storage(store: &Store, generation: &keelume_model::GenerationId) -> Value {
    // Reuse the already acquired current Store identity; boundary diagnostics
    // must not select legacy opening or add another source acquisition.
    assert_eq!(store.generation_id(), generation);
    fn inventory(path: &Path, base_only: bool) -> (bool, u64, u64) {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if base_only && error.kind() == std::io::ErrorKind::NotFound => {
                return (false, 0, 0);
            } // No current base directory before a natural rollover.
            Err(error) => panic!("retained storage directory {}: {error}", path.display()),
        };
        assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
        let mut total = (true, 0, 0);
        // Current bases are flat. The v3 locator adds exactly one level of
        // generation directories containing page files; never follow aliases.
        for entry in fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            let metadata = fs::symlink_metadata(entry.path()).unwrap();
            assert!(!metadata.file_type().is_symlink());
            if metadata.is_dir() {
                assert!(!base_only, "current base directory must remain flat");
                let name = entry.file_name();
                let generation = name.to_str().unwrap().strip_prefix("generation-").unwrap();
                assert_eq!(generation.len(), 20);
                assert!(generation.bytes().all(|byte| byte.is_ascii_digit()));
                for page in fs::read_dir(entry.path()).unwrap() {
                    let page = page.unwrap();
                    let metadata = fs::symlink_metadata(page.path()).unwrap();
                    assert!(metadata.is_file() && !metadata.file_type().is_symlink());
                    assert_eq!(page.path().extension().unwrap(), "jsonl");
                    total.1 += 1;
                    total.2 += metadata.len();
                }
            } else {
                assert!(metadata.is_file());
                if !base_only || entry.file_name().to_string_lossy().starts_with("base-") {
                    total.1 += 1;
                    total.2 += metadata.len();
                }
            }
        }
        total
    }
    let authority = store.root().authority_path();
    let base_path = authority.join("current-v3");
    let locator_path = authority.join(".runtime/operations-v3");
    let bases = inventory(&base_path, true);
    let locator = inventory(&locator_path, false);
    json!({"generation_id":generation,"base_path":base_path,"locator_path":locator_path,
        "base_directory_exists":bases.0,"base_files":bases.1,"base_bytes":bases.2,
        "locator_directory_exists":locator.0,"locator_files":locator.1,"locator_bytes":locator.2,
        "scope":"metadata inventory of current base files and all retained operations-v3 manifest/generation page files at a chunk/transition boundary; not physical I/O"})
}

fn ng003_rf_count_transition(
    fixture: &mut crate::work_package_spec::live_candidate_contract::Fixture,
    directory: &Path,
    prefix: &Value,
    target: u64,
    final_work_packages: usize,
) -> Value {
    use crate::work_package_spec::live_candidate_contract::Fixture;
    let work_package = WorkPackageId::new("T-1").unwrap();
    let before = fixture.cut().view.source.cut().clone();
    assert_eq!(
        before.last_sequence + NG003_COUNT_TRANSITION_RESERVE,
        target
    );
    let setup_count = fixture.setup_operations.borrow().len();
    for name in ["requests", "outcomes"] {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.join(format!("count-transition-{name}.jsonl")))
            .unwrap()
            .sync_all()
            .unwrap();
    }
    fixture.setup_request_journal = Some(directory.join("count-transition-requests.jsonl"));
    fixture.setup_outcome_journal = Some(directory.join("count-transition-outcomes.jsonl"));
    let transition = fixture.rf_count_history_rebase(scale_plan(1, "draft", final_work_packages));
    let proposal = ng003_rf_review_proposal(fixture, &work_package, false, true);
    let (_, recorded) = fixture.record_work_package_review(&proposal);
    assert_eq!(recorded["commit"], "committed");
    let after_record = fixture.cut().view.source.cut().clone();
    assert_eq!(after_record.last_sequence - before.last_sequence, 10);
    let proposal = ng003_rf_review_proposal(fixture, &work_package, true, true);
    let request = fixture.prepare_work_package_review(&proposal);
    let started = Instant::now();
    // work_package_wire retains the original and known return. This endpoint wall therefore
    // explicitly includes that diagnostic I/O; it is not the old mutation-only wall.
    let corrected = fixture
        .work_package_wire("review-correct", &request)
        .unwrap();
    let after = fixture
        .work_package_wire(
            "review-packet",
            &fixture.work_package_selector_for(&work_package, true),
        )
        .unwrap();
    let visible = after.as_json()["facts"]["packets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["packet"]["slot"] == "verification_primary")
        .unwrap();
    assert_eq!(
        visible["current_result"]["result"]["result_root"],
        corrected.as_json()["receipt"]["result_root"]
    );
    assert_eq!(
        visible["current_result"]["conclusion"]["operation_id"],
        request["operation_id"]
    );
    #[derive(serde::Serialize)]
    struct Readable<'a> {
        mutation: &'a Value,
        read_after: &'a Value,
    }
    let readable = serde_json::to_vec_pretty(&Readable {
        mutation: corrected.as_json(),
        read_after: after.as_json(),
    })
    .unwrap();
    let endpoint_wall_ns = started.elapsed().as_nanos();
    let receipt = corrected.as_json()["receipt"].clone();
    let packet_obligations = visible["packet"]["obligations"].as_array().unwrap().len();
    assert!(!visible["packet"]["evolution"].is_null());
    drop(after);
    drop(corrected);
    let readable_path = directory.join("ng003-rf-count-history-final-readable.json");
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&readable_path)
        .unwrap();
    output.write_all(&readable).unwrap();
    output.sync_all().unwrap();
    let readable_original = json!({"path":readable_path,"bytes":readable.len(),
        "digest":format!("sha256:{:x}",Sha256::digest(&readable))});
    drop(readable);
    let current = fixture.cut();
    let final_cut = current.view.source.cut().clone();
    assert_eq!(final_cut.last_sequence, target);
    assert_eq!(
        final_cut.last_sequence - before.last_sequence,
        NG003_COUNT_TRANSITION_RESERVE
    );
    let owners = current.view.initialized().unwrap();
    let expected_states = owners.owner_states().unwrap();
    let head = owners.work_package.latest(&work_package).unwrap();
    assert_eq!(head.reference().revision.get(), 3);
    assert_eq!(
        head.candidate().state,
        keelume_model::DeclarationState::Frozen
    );
    assert_eq!(head.plan_ref().revision.get(), 6);
    assert_eq!(owners.work_package.current_records().count(), 1);
    assert!(owners.work_package.latest_approved(&work_package).is_none());
    let work_package_state = expected_states
        .iter()
        .find(|row| row.owner == keelume_model::current::profile::CurrentOwner::WorkPackage)
        .unwrap()
        .payload
        .as_value();
    let evolution = &work_package_state["work_packages"][0]["head"]["evolution"];
    assert!(!evolution["lineage"].is_null() && !evolution["lineage_root"].is_null());
    let retained_plan_facts = work_package_state["plan_facts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| json!({"plan_ref":row["facts"]["plan_ref"],"facts_root":row["facts_root"]}))
        .collect::<Vec<_>>();
    assert!(
        retained_plan_facts
            .iter()
            .any(|row| row["plan_ref"] == json!({"plan_id":"P","revision":3}))
    );
    assert!(
        retained_plan_facts
            .iter()
            .any(|row| row["plan_ref"] == json!({"plan_id":"P","revision":6}))
    );
    let shape = json!({"current_plan_work_packages":final_work_packages,"work_package_tracks":1,"candidate_ref":head.reference(),
        "lineage":evolution["lineage"],"lineage_root":evolution["lineage_root"],"retained_plan_facts":retained_plan_facts,
        "plan_ref":head.plan_ref(),"first_frozen":false,"approved_work_package":false,"packet_obligations":packet_obligations,
        "owner_payload_bytes":expected_states.iter().map(|row|(format!("{:?}",row.owner),row.payload.as_bytes().len()))
            .collect::<BTreeMap<_,_>>()});
    // Retry an actual prefix original after candidate/Plan replacement, plus the
    // final dense original. Both use the same production mutation Exact endpoint.
    let first_original = {
        let raw =
            fs::read_to_string(prefix["request_journals"][0]["path"].as_str().unwrap()).unwrap();
        let row: Value = serde_json::from_str(raw.lines().next().unwrap()).unwrap();
        serde_json::from_str::<Value>(row["request_json"].as_str().unwrap()).unwrap()
    };
    let first_receipt = &prefix["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["phase"] == "equivalence_0")
        .unwrap()["output"]["receipt"];
    let mut exact = Vec::new();
    for (label, original, expected) in [
        ("prefix", &first_original, first_receipt),
        ("dense", &request, &receipt),
    ] {
        let result = fixture
            .work_package_wire("review-correct", original)
            .unwrap();
        assert_eq!(&result.as_json()["receipt"], expected);
        assert_eq!(
            result.as_json()["publication"],
            json!({"status":"historical"})
        );
        let cold = fixture.cut();
        assert_eq!(cold.view.source.cut(), &final_cut);
        assert_eq!(
            cold.view.initialized().unwrap().owner_states().unwrap(),
            expected_states
        );
        exact.push(json!({"label":label,"request":original,"receipt":expected,"publication":result.as_json()["publication"],
            "cut":cold.view.source.cut(),"four_owner_states_unchanged":true}));
    }
    let mut metrics = json!({});
    let read_inputs = directory.join("count-read-inputs.jsonl");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&read_inputs)
        .unwrap()
        .sync_all()
        .unwrap();
    let request_bytes = Fixture::bytes(&request);
    for lane in [
        "plan_query",
        "work_package_query",
        "preparation_context",
        "review_packet",
        "operation_exact",
        "operation_missing",
    ] {
        metrics[lane] = ng003_samples(
            fixture,
            lane,
            1,
            true,
            true,
            (&request_bytes, &receipt),
            |_| {
                let input = match lane {
                    "plan_query" => {
                        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                    "generation_id":final_cut.generation_id,"project_id":"PROJECT","plan_id":"P"})
                    }
                    "work_package_query" | "preparation_context" => {
                        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                    "generation_id":final_cut.generation_id,"project_id":"PROJECT","work_package_id":work_package})
                    }
                    "review_packet" => {
                        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                    "generation_id":final_cut.generation_id,"project_id":"PROJECT","work_package_spec_ref":request["candidate_ref"]})
                    }
                    "operation_exact" => request.clone(),
                    "operation_missing" => {
                        let mut missing = request.clone();
                        missing["operation_id"] = json!(fixture.operation());
                        missing
                    }
                    _ => unreachable!(),
                };
                let mut line = serde_json::to_vec(&json!({"lane":lane,"request_json":String::from_utf8(Fixture::bytes(&input)).unwrap()})).unwrap();
                line.push(b'\n');
                let mut journal = OpenOptions::new().append(true).open(&read_inputs).unwrap();
                journal.write_all(&line).unwrap();
                journal.sync_all().unwrap();
                input
            },
        );
        assert_eq!(metrics[lane]["status"], "measured");
        assert_eq!(metrics[lane]["errors"], json!([]));
        assert!(metrics[lane]["p95_ns"].is_null());
    }
    let cold = fixture.cut();
    assert_eq!(cold.view.source.cut(), &final_cut);
    assert_eq!(
        cold.view.initialized().unwrap().owner_states().unwrap(),
        expected_states
    );
    let operations = fixture.setup_operations.borrow_mut().split_off(setup_count);
    fixture.setup_request_journal = None;
    fixture.setup_outcome_journal = None;
    json!({"before":before,"transition":transition,"after_record":after_record,"final_cut":final_cut,"shape":shape,
        "reserved_events":NG003_COUNT_TRANSITION_RESERVE,"actual_events":final_cut.last_sequence-before.last_sequence,
        "sample_events":0,"metrics":metrics,"sample_request_journal":read_inputs,"historical_exact":exact,
        "dense_request":request,"dense_receipt":receipt,"readable_original":readable_original,
        "endpoint_wall_ns":endpoint_wall_ns,"endpoint_wall_scope":"mutation-read-after-pretty-including-fixture-request-return-journals",
        "request_journal":directory.join("count-transition-requests.jsonl"),
        "outcome_journal":directory.join("count-transition-outcomes.jsonl"),"setup_operations":operations,
        "retained_storage":ng003_count_retained_storage(&cold.store,&final_cut.generation_id)})
}

fn ng003_rf_count_history(small: bool) -> Value {
    require_release_environment();
    let binary = require_fixed_keelume_binary();
    let directory = PathBuf::from(env::var_os("KEELUME_NG003_BENCHMARK_DIRECTORY").unwrap());
    let directory = benchmark_run_directory(&directory).expect("runner-approved benchmark output");
    let targets = if small {
        vec![64, 96]
    } else {
        vec![10000, 100000]
    };
    let final_work_packages = 1000;
    let mut report = json!({"schema_version":1,"kind":"ng003-rf-count-history","mode":"collect",
    "completed":false,"stage":"prefix-and-public-transition","fatal_error":null,"diagnostic_only":true,
    "work_package_acceptance":false,"performance_comparison":"not_evaluated",
    "fixture":{"kind":if small {"rf-count-history-t4-to-t1000-m1-small-v1"} else {"rf-count-history-t4-to-t1000-m1-v1"},
        "targets":targets,"seed_plan_work_packages":4,
        "final_plan_work_packages":final_work_packages,"retained_tracks":1,"separate_generations":true,"transition_reserve":NG003_COUNT_TRANSITION_RESERVE},
    "environment":{"profile":"release","app_configuration":"test/release","keelume_binary":binary,
        "keelume_binary_digest":sha256_file(&binary),"os":env::consts::OS,"arch":env::consts::ARCH},
    "cases":[],"limitations":[
        "Named T4 correction histories followed by complete public same-Plan successors and genuine Frozen rebases; not dense history or first-Frozen endpoint equivalence.",
        "Two targets have independent genesis/generations, not one common increasing history prefix. Every event including seed, bridge and public transition counts toward exact N.",
        "Generated prefix omits per-event public transaction/crash guarantees; old RF comparison and dense distribution remain separate obligations.",
        "Small history targets still exercise the T1000 successor but are not 10k/100k execution evidence. Raw bytes, retained storage and actual transition increments remain observations, not performance PASS.",
        "Failure retains the affected disposable fixture and synced originals; no new recovery, retirement or resume platform."
    ]});
    let run = directory.join("ng003-rf-count-history-run.json");
    assert!(!run.exists());
    fs::write(&run, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    for target in targets {
        let root = directory.join(format!("rf-count-N{target}"));
        fs::create_dir(&root).unwrap();
        let declaration = ng003_named_original(
            &root,
            "ng003-rf-count-history-prefix",
            "declaration",
            &scale_plan(1, "draft", 4),
        );
        let witness = ng003_task4_generated_chunks_in(
            Ng003GeneratedWitness::RfCountPrefix {
                target: target - NG003_COUNT_TRANSITION_RESERVE,
                final_work_packages,
            },
            Some(&root),
        );
        let path = root.join("ng003-generated-rf-count-history-prefix.json");
        report["cases"]
            .as_array_mut()
            .unwrap()
            .push(json!({"target":target,"directory":root,
            "declaration_original":declaration,"witness_original":{"path":path,
                "bytes":fs::metadata(&path).unwrap().len(),"digest":sha256_file(&path)}}));
        fs::write(&run, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
        if witness["completed"] != true {
            report["fatal_error"] = witness["fatal_error"].clone();
            break;
        }
    }
    report["completed"] =
        json!(report["cases"].as_array().unwrap().len() == 2 && report["fatal_error"].is_null());
    report["stage"] = json!(if report["completed"] == true {
        "complete"
    } else {
        "incomplete"
    });
    fs::write(&run, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    println!("{}", serde_json::to_string(&report).unwrap());
    assert_eq!(report["completed"], true);
    report
}

#[test]
fn ng003_task4_rf_count_history_small() {
    ng003_rf_count_history(true);
}

fn ng003_task4_generated_chunks(witness: Ng003GeneratedWitness) -> Value {
    ng003_task4_generated_chunks_in(witness, None)
}

fn ng003_task4_generated_chunks_in(
    witness: Ng003GeneratedWitness,
    output_directory: Option<&Path>,
) -> Value {
    use crate::planning::service::CurrentPlanSourceV2;
    use crate::read_view::acquisition::CurrentOwnersV2;
    use crate::test_support::{planning as fixture_data, review as declarations};
    use crate::work_package_spec::live_candidate_contract::Fixture;
    use keelume_engine::work_package_spec::WorkPackageSpecPlanContextV1;
    use keelume_engine::work_package_spec::live::{
        WorkPackageAdmissionObservationV1, WorkPackageCandidateRequestV1,
        WorkPackageCandidateRouteV1, WorkPackageReviewRequestV1, WorkPackageReviewRouteV1,
    };
    use keelume_model::canonical::{CanonicalPayload, ContentRefV1};
    use keelume_model::current::{
        BeforeRoots, CurrentEventEnvelopeV1, CurrentEventPayload, OwnerRoot, profile::CurrentOwner,
    };
    use keelume_model::event::{EventReceipt, OperationAddress, OperationKey};
    use keelume_store::artifact::{ArtifactDraft, UncommittedArtifactPreview};
    use keelume_store::current_state::CurrentCutV2;
    use keelume_store::ledger::{EventDraft, UncommittedEventPreview};
    use std::io::{Read, Seek, SeekFrom};

    struct Preview {
        request: Value,
        request_bytes: Vec<u8>,
        before: CurrentCutV2,
        after: CurrentCutV2,
        event: UncommittedEventPreview,
        logical: CurrentEventPayload,
        body: CanonicalPayload,
        body_ref: ContentRefV1,
        artifact: Option<UncommittedArtifactPreview>,
        first_result: CanonicalPayload,
        roots: Vec<OwnerRoot>,
        preparation_ns: u64,
        review_result_root: Option<Value>,
        synthetic_range: Option<keelume_model::CanonicalSegmentEventRangeV1>,
    }

    // This writer constructs diagnostic fixture bytes only. It intentionally
    // leaves the current pointer and operation locator untouched. Production
    // rotation and crash ordering have separate Store witnesses.
    struct SyntheticSegmentWriter {
        directory: PathBuf,
        head: Value,
        ordinal: u64,
        length: u64,
        hash: Sha256,
        file: BufWriter<fs::File>,
    }
    impl SyntheticSegmentWriter {
        fn open(root: &Path, cut: &CurrentCutV2) -> Self {
            let directory = root.join(".keelume/segments-v1");
            let head: Value =
                serde_json::from_slice(&fs::read(directory.join("head.json")).unwrap()).unwrap();
            assert_eq!(head["schema_version"], 1);
            assert_eq!(head["protocol"], keelume_model::NG_PROTOCOL);
            assert_eq!(head["generation_id"], json!(cut.generation_id));
            let ordinal = head["active"]["ordinal"].as_u64().unwrap();
            // This is a healthy synthetic fixture, never interrupted rotation.
            assert!(!directory.join(format!("{ordinal:020}.seal.json")).exists());
            let path = directory.join(format!("{ordinal:020}.jsonl"));
            let bytes = fs::read(&path).unwrap();
            let length = u64::try_from(bytes.len()).unwrap();
            assert!(length <= keelume_model::canonical::CANONICAL_SEGMENT_MAX_BYTES);
            assert_eq!(
                head["active"]["before"]["encoded_byte_count"]
                    .as_u64()
                    .unwrap()
                    .checked_add(length)
                    .unwrap(),
                cut.byte_boundary,
            );
            let mut hash = Sha256::new();
            hash.update(&bytes);
            Self {
                directory,
                head,
                ordinal,
                length,
                hash,
                file: BufWriter::new(OpenOptions::new().append(true).open(path).unwrap()),
            }
        }
        fn append(
            &mut self,
            before: &CurrentCutV2,
            bytes: &[u8],
        ) -> (
            keelume_model::CanonicalSegmentEventRangeV1,
            u128,
            u128,
            u128,
        ) {
            let length = u64::try_from(bytes.len()).unwrap();
            assert!(length <= keelume_model::canonical::CANONICAL_CONTROL_MAX_BYTES);
            assert_eq!(bytes.last(), Some(&b'\n'));
            assert_eq!(
                self.head["active"]["before"]["encoded_byte_count"]
                    .as_u64()
                    .unwrap()
                    .checked_add(self.length)
                    .unwrap(),
                before.byte_boundary,
            );
            let mut rotation_ns = 0;
            if self.length.checked_add(length).unwrap()
                > keelume_model::canonical::CANONICAL_SEGMENT_MAX_BYTES
            {
                let started = Instant::now();
                assert!(self.length > 0);
                self.file.flush().unwrap();
                let seal = json!({
                    "schema_version":1, "protocol":keelume_model::NG_PROTOCOL,
                    "generation_id":before.generation_id,
                    "prefix":{
                        "start":self.head["active"],
                        "through":{
                            "sequence":before.last_sequence,
                            "event_digest":before.last_digest,
                            "encoded_byte_count":before.byte_boundary,
                        },
                        "byte_length":self.length,
                        "bytes_digest":format!("sha256:{:x}", self.hash.clone().finalize()),
                    },
                });
                let seal_bytes = keelume_model::canonicalize_json_value_v1(&seal).unwrap();
                assert!(
                    seal_bytes.len() as u64
                        <= keelume_model::canonical::CANONICAL_CONTROL_MAX_BYTES
                );
                let mut seal_file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(
                        self.directory
                            .join(format!("{:020}.seal.json", self.ordinal)),
                    )
                    .unwrap();
                seal_file.write_all(&seal_bytes).unwrap();
                self.ordinal = self.ordinal.checked_add(1).unwrap();
                self.file = BufWriter::new(
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(self.directory.join(format!("{:020}.jsonl", self.ordinal)))
                        .unwrap(),
                );
                self.head["active"] = json!({
                    "ordinal":self.ordinal,
                    "before":seal["prefix"]["through"],
                    "previous_seal_digest":format!("sha256:{:x}",Sha256::digest(&seal_bytes)),
                });
                let head_bytes = keelume_model::canonicalize_json_value_v1(&self.head).unwrap();
                assert!(
                    head_bytes.len() as u64
                        <= keelume_model::canonical::CANONICAL_CONTROL_MAX_BYTES
                );
                fs::write(self.directory.join("head.json"), head_bytes).unwrap();
                self.length = 0;
                self.hash = Sha256::new();
                rotation_ns = started.elapsed().as_nanos();
            }
            let range = keelume_model::CanonicalSegmentEventRangeV1 {
                ordinal: self.ordinal,
                byte_offset: self.length,
                byte_boundary: self.length.checked_add(length).unwrap(),
            };
            let started = Instant::now();
            self.file.write_all(bytes).unwrap();
            self.file.flush().unwrap();
            let wire_ns = started.elapsed().as_nanos();
            let hash_started = Instant::now();
            self.hash.update(bytes);
            let hash_ns = hash_started.elapsed().as_nanos();
            self.length = range.byte_boundary;
            (range, wire_ns, rotation_ns, hash_ns)
        }
    }

    let count_case = match &witness {
        Ng003GeneratedWitness::RfCountPrefix {
            target,
            final_work_packages,
        } => Some((*target, *final_work_packages)),
        _ => None,
    };
    let history_targets =
        count_case.map_or_else(|| vec![10000, 100000], |(target, _)| vec![target]);
    let rf_probe = matches!(&witness, Ng003GeneratedWitness::RfDeclarationProbe);
    let first_only = matches!(
        &witness,
        Ng003GeneratedWitness::RfFirstFeedback | Ng003GeneratedWitness::RfFirstFeedbackSmall
    );
    let first_small = matches!(&witness, Ng003GeneratedWitness::RfFirstFeedbackSmall);
    let rf_plan_work_packages = if first_small || count_case.is_some() {
        4
    } else {
        SCALE_TASKS
    };
    let rf_history = first_only
        || matches!(&witness, Ng003GeneratedWitness::RfReviewHistory)
        || count_case.is_some();
    let rf_prefix = if count_case.is_some() {
        "ng003-rf-count-history-prefix"
    } else if first_only {
        "ng003-rf-first-feedback"
    } else {
        "ng003-rf-review-history"
    };
    let small_history_sampling = matches!(&witness, Ng003GeneratedWitness::ReviewCorrections);
    let history_readable_sampling = rf_history || small_history_sampling;
    let rf_shape = rf_probe || rf_history;
    // Named diagnostics stream originals; only ReviewScale runs the
    // existing 32/480/32 schedule and final ten-lane sampling contract.
    let review_scale = matches!(
        &witness,
        Ng003GeneratedWitness::ReviewScale
            | Ng003GeneratedWitness::RfDeclarationProbe
            | Ng003GeneratedWitness::RfReviewHistory
            | Ng003GeneratedWitness::RfCountPrefix { .. }
            | Ng003GeneratedWitness::RfFirstFeedback
            | Ng003GeneratedWitness::RfFirstFeedbackSmall
    );
    let review_corrections = matches!(
        &witness,
        Ng003GeneratedWitness::ReviewCorrections
            | Ng003GeneratedWitness::ReviewScale
            | Ng003GeneratedWitness::RfDeclarationProbe
            | Ng003GeneratedWitness::RfReviewHistory
            | Ng003GeneratedWitness::RfCountPrefix { .. }
            | Ng003GeneratedWitness::RfFirstFeedback
            | Ng003GeneratedWitness::RfFirstFeedbackSmall
    );
    let history_slot = if review_scale {
        "verification_primary"
    } else {
        "decomposition_primary"
    };
    let public_action = if review_corrections {
        "review-correct"
    } else {
        "save"
    };
    let work_package_key = if review_corrections {
        "candidate_ref"
    } else {
        "candidate"
    };
    let (chunk_events, work_package_count, accumulate, filename, kind, require_rollover) =
        match witness {
            Ng003GeneratedWitness::Small => (
                1_usize,
                1_usize,
                false,
                "ng003-generated-chunk-discriminator.json",
                "ng003-generated-chunk-discriminator",
                false,
            ),
            Ng003GeneratedWitness::BoundedRollover => (
                64_usize,
                1_usize,
                false,
                "ng003-generated-chunk-rollover.json",
                "ng003-generated-chunk-rollover",
                true,
            ),
            Ng003GeneratedWitness::TwoWorkPackageAccumulation => (
                2_usize,
                2_usize,
                true,
                "ng003-generated-two-work_package-accumulation.json",
                "ng003-generated-two-work_package-accumulation",
                false,
            ),
            Ng003GeneratedWitness::ReviewCorrections => (
                2_usize,
                1_usize,
                false,
                "ng003-generated-review-corrections.json",
                "ng003-generated-review-corrections",
                false,
            ),
            Ng003GeneratedWitness::ReviewScale => (
                32_usize,
                4_usize,
                false,
                "ng003-generated-review-scale.json",
                "ng003-generated-review-scale",
                true,
            ),
            Ng003GeneratedWitness::RfDeclarationProbe => (
                8_usize,
                1_usize,
                false,
                "ng003-generated-rf-declaration-probe.json",
                "ng003-generated-rf-declaration-probe",
                false,
            ),
            Ng003GeneratedWitness::RfCountPrefix { target, .. } => (
                1024_usize,
                4_usize,
                false,
                "ng003-generated-rf-count-history-prefix.json",
                "ng003-generated-rf-count-history-prefix",
                target > 1000,
            ),
            Ng003GeneratedWitness::RfReviewHistory => (
                1024_usize,
                1000_usize,
                false,
                "ng003-generated-rf-review-history.json",
                "ng003-generated-rf-review-history",
                true,
            ),
            Ng003GeneratedWitness::RfFirstFeedback
            | Ng003GeneratedWitness::RfFirstFeedbackSmall => (
                0_usize,
                rf_plan_work_packages,
                false,
                "ng003-generated-rf-first-feedback.json",
                "ng003-generated-rf-first-feedback",
                false,
            ),
        };
    require_release_environment();
    let directory = output_directory.map(Path::to_path_buf).unwrap_or_else(|| {
        PathBuf::from(
            env::var_os("KEELUME_NG003_BENCHMARK_DIRECTORY")
                .expect("explicit generated-witness output directory"),
        )
    });
    let directory = benchmark_run_directory(&directory).expect("runner-approved benchmark output");
    let path = directory.join(filename);
    assert!(!path.exists(), "do not overwrite a prior observation");
    let observation_path = directory.join(if count_case.is_some() {
        "ng003-rf-count-history-prefix-observations.jsonl"
    } else if first_only {
        "ng003-rf-first-feedback-observations.jsonl"
    } else if rf_history {
        "ng003-rf-review-history-observations.jsonl"
    } else if rf_probe {
        "ng003-rf-declaration-probe-observations.jsonl"
    } else {
        "ng003-review-scale-observations.jsonl"
    });
    let observation_cursor = std::cell::Cell::new(0_usize);
    let chunk_cursor = std::cell::Cell::new(0_usize);
    let diagnostic_bytes = std::cell::Cell::new(0_u64);
    let diagnostic_ns = std::cell::Cell::new(0_u128);
    if review_scale {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&observation_path)
            .unwrap()
            .sync_all()
            .unwrap();
    }
    let persist = |report: &Value| {
        if !review_scale {
            fs::write(&path, serde_json::to_vec_pretty(report).unwrap()).unwrap();
            return;
        }
        let started = Instant::now();
        let mut journal = OpenOptions::new()
            .append(true)
            .open(&observation_path)
            .unwrap();
        // Visit only new rows, not every earlier chunk observation.
        for (key, cursor) in [
            ("observations", &observation_cursor),
            ("chunks", &chunk_cursor),
        ] {
            let rows = report[key].as_array().unwrap();
            for row in &rows[cursor.get()..] {
                let mut bytes = serde_json::to_vec(&json!({"kind":key,"observation":row})).unwrap();
                bytes.push(b'\n');
                journal.write_all(&bytes).unwrap();
                diagnostic_bytes.set(diagnostic_bytes.get() + bytes.len() as u64);
            }
            cursor.set(rows.len());
        }
        journal.flush().unwrap();
        // Bounded progress, never a completed benchmark report.
        let mut progress = json!({
            "schema_version":1,"kind":if first_only {"ng003-rf-first-feedback-progress"} else if rf_history {"ng003-rf-review-history-progress"} else if rf_probe {"ng003-rf-declaration-probe-progress"} else {"ng003-review-scale-progress"},
            "diagnostic_only":true,"work_package_acceptance":false,
            "stage":report["stage"],"completed":report["completed"],
            "fatal_error":report["fatal_error"],"actual":report["actual"],
            "request_journal":report["request_journal"],
            "last_request_journal":report["request_journals"].as_array().and_then(|rows|rows.last()),
            "unresolved_request_json":report["unresolved_request_json"],
            "observation_rows":observation_cursor.get(),"chunk_rows":chunk_cursor.get(),
            "observation_path":observation_path,"fixture_root":report["fixture_root"],
            "seed_cut":report["seed_cut"],"first_correction":report["first_correction"],
            "target_cuts":report["target_cuts"],"last_chunk":report["chunks"].as_array().and_then(|rows|rows.last())
        });
        if rf_history {
            progress["readable_sampling"] = report["readable_sampling"].clone();
            progress["timing_contract"] = report["timing_contract"].clone();
        }
        let bytes = serde_json::to_vec(&progress).unwrap();
        fs::write(&path, &bytes).unwrap();
        diagnostic_bytes.set(diagnostic_bytes.get() + bytes.len() as u64);
        diagnostic_ns.set(diagnostic_ns.get() + started.elapsed().as_nanos());
    };
    let add = |report: &mut Value, key: &str, amount: u64| {
        let previous = report["actual"][key].as_u64().unwrap();
        report["actual"][key] = json!(previous.checked_add(amount).unwrap());
    };
    let mut report = json!({
        "schema_version":1,
        "kind":kind,
        "diagnostic_only":true,"work_package_acceptance":false,
        "completed":false,"stage":"public_seed","fatal_error":null,
        "planned_generated_events":2 * chunk_events,
        "planned_public_new_work_package_events":4,
        "chunk_events":chunk_events,
        "natural_rollover_required":require_rollover,
        "actual_counter_scope":"WorkPackage-owner mutation witness after seed_cut; setup events reported separately",
        "wire_body_measurement_scope":{
            "event_tail_uncovered_bytes":"canonical JSONL wire bytes only",
            "body_bytes":"complete logical referenced body bytes; not unique content, physical I/O or disk growth",
            "body_disk_growth_bytes":null,
            "publication_counts":"Store-confirmed published/reused chunks; no inferred allocation-byte delta",
            "raw_write_wall_ns":"artifact write plus wire append/flush and synthetic rotation; excludes body publication and writer-open observation",
            "synthetic_writer_open_wall_ns":"one bounded active-segment hash initialization per chunk",
            "synthetic_hash_wall_ns":"incremental fixture-only seal digest work per generated event, separate from wire writes",
            "synthetic_rotation_wall_ns":"diagnostic seal/head and next-segment construction, separate from wire append; not production rotation evidence",
            "body_publication_wall_ns":"separate Store staging/hash/durability work before wire append",
            "verification_cost":"complete logical and streamed body comparisons at existing check_step boundaries; additional diagnostic verification, outside public endpoint timers",
            "transaction_scope":"synthetic raw append after body publication; not per-event public admission or crash-equivalent transaction"
        },
        "distribution":{
            "current_plan_work_packages":work_package_count,
            "old_selected_plans":if accumulate {2} else {0},
            "old_draft_tracks":if accumulate {2} else {0},
            "kind":if review_corrections {
                "repeated complete corrections of one actual Frozen WorkPackage and one recorded review slot"
            } else if accumulate {
                "two current-frontier WorkPackages with round-robin Draft successors; two previously selected Plans each retain one real Draft"
            } else {
                "repeated Draft successors of one real current-frontier WorkPackage"
            },
            "event_route":if review_corrections {"work_package_review_correct"} else {"work_package_save_draft"},
            "commitments":if review_corrections {
                "fixed candidate, participation, obligations and reviewer; genuine correction-result chain"
            } else {
                "unchanged; genuine successor coordinates and cumulative participation"
            }
        },
        "actual":{
            "generated_events":0,
            "generated_event_bytes":0,
            "generated_body_bytes":0,
            "generated_body_published_chunks":0,
            "generated_body_reused_chunks":0,
            "generated_artifact_bytes":0,
            "public_save_calls_started":0,
            "public_review_calls_started":0,
            "public_new_work_package_events":0,
            "public_event_bytes":0,
            "public_body_bytes":0,
            "public_artifact_bytes":0,
            "public_exact_retries":0,
            "preview_calls":0,
            "production_preparation_wall_ns":0,
            "full_owner_comparisons":0
        },
        "observations":[],"chunks":[],"unresolved_request_json":[],
        "setup_old_drafts":[],
        "large_generator_ready":false,
        "all_historical_prefix_reads_observed":false,
        "unobserved_canonical_prefix_bytes":null,
        "limitations":[
            "Two same-root public equivalence mutations, then two fixed bounded generated chunks and genuine public bridges. The named distribution identifies the participating WorkPackages and route. No 1k/100k or growth-matrix claim.",
            "The fixture uses genuine public Bootstrap and Plan preparation/review/approval/selection. This witness does not add WorkPackage approval or fault-recovery coverage.",
            "Every generated mutation uses production parsing, owner admission/reduction and canonical encoders. Candidate saves also use dependency policy and full artifact preview; review corrections have no artifact. No staged completion or predicted receipt is used.",
            "Raw fixture writes publish the canonical event body through Store under the existing writer lease before appending the wire line, but omit the normal per-event App transaction and locator publication continuation. They do not prove equivalent public transaction or crash histories.",
            "Event/tail/uncovered byte counts are JSONL wire bytes. Body bytes are complete logical referenced content, not unique retained bytes, disk growth or physical I/O; actual published/reused chunk counts are separate. Body publication, raw artifact writes and wire append/flush have disjoint timers. Body publication includes staging/hash/durability work, not public mutation latency.",
            "Generation retains current owners/cut, short-lived next owners and the last wire/body/logical preview only. Full owner-state serialization/comparison occurs at equivalence and chunk boundaries, not per generated event.",
            "All generated events are qualified through normal cold acquisition. Original mutation Exact after each bridge covers the last generated request of that chunk. Review mode also retries the earliest public correction and the final public bridge correction; not every generated request is retried.",
            "Distinct candidate source operation IDs accumulate participant rows. Review corrections replace the current slot result and do not add production participants. Neither distribution is equivalent to RF dependency-chain/inert history or a 1k-WorkPackage candidate-heavy workload.",
            "Review mode uses synthetic declared review judgments, not repeated human research. It retains complete slot obligations and each actual previous result; it is a state-changing correction history, not noop padding or proof of 100k public transactions.",
            "Complete originals are appended and synced to the external request journal before dispatch or raw append. unresolved_request_json is only the last-request shortcut; earlier unfinished originals remain in the journal. Journal/report work is diagnostic setup cost, not product latency.",
            "This generated accumulation variant retains unrelated Q/R Drafts only. The separate public-accumulation-obligations witness covers genuine Approved WorkPackageSpec/Plan dependencies and unresolved review Findings; neither is long-term accumulation or RF qualification.",
            "The accumulation variant is one fixed legal-state observation, not a measured slope or a paired zero-old-Plan performance comparison.",
            "The optional setup journal is synced test instrumentation included in setup costs, not product mutation latency. Existing Bootstrap/initial-P construction precedes this opt-in journal and catch boundary.",
            "Position serialization observes current/head/facts bytes only at boundaries. Its additional diagnostic cost is not a paired speedup measurement against earlier Small/Bounded runs.",
            "Public bridges include real append, locator, sync, candidate artifacts when applicable and possible rollover catch-up; omitted per-event setup effects are not free or solely semantic restoration.",
            "Cold means a new App/Store acquisition, not fresh CLI startup or OS-cache cold.",
            "Store probes count their documented same-thread work, not physical I/O. Raw fixture/report/assertion file reads and writes are outside those counters.",
            "History canonical-range counters do not cover every current-coverage suffix read. Advancing coverage is a necessary discriminator, not proof that all historical-prefix reads disappeared.",
            "Normal rollover is observed only if naturally due; no threshold is changed or padded. The bounded variant fails and retains its fixture if its fixed count does not reach rollover.",
            "Setup wall time includes diagnostic bookkeeping. Preparation/write/request-persistence and public transaction phases are separately observed; these are not an exhaustive mutually exclusive wall-time decomposition."
        ]
    });
    if history_readable_sampling {
        report["readable_sampling"] = json!(NG003_RF_HISTORY_READABLE_SAMPLING);
        report["timing_contract"] = json!(NG003_RF_HISTORY_TIMING_CONTRACT);
    }
    if small_history_sampling {
        report["limitations"].as_array_mut().unwrap().extend([
            json!("This existing small ReviewCorrections family exercises the shared public_mutation sampling dispatch: equivalence_0 includes complete read-after and pretty output; ordinary bridges are mutation-only inside that closure. check_step still performs its independent supplemental public read-after, so the complete small path is not zero-read-after."),
            json!("The small sample does not exercise RF-shaped retained-readable-original persistence. Fixed 10000/100000 and neighboring values are classification controls, not observations at those cuts. The unchanged 2+2 generated schedule retains normal rollover checks but does not require or promise a fresh natural rollover.")
        ]);
    }
    if review_scale {
        report["planned_generated_events"] = Value::Null;
        report["planned_public_new_work_package_events"] = Value::Null;
        report["generated_event_limit"] = json!(544);
        report["chunk_schedule"] = json!([32, 480, 32]);
        report["request_journals"] = json!([]);
        report["sample_events"] = json!(0);
        report["sample_lanes"] = json!([]);
        report["metrics"] = json!({});
        report["observation_journal"] = json!(observation_path);
        report["distribution"]["retained_work_package_tracks"] = json!(4);
        report["limitations"][0] = json!(
            "Scale mode reuses the fixed 08669ac small equivalence evidence instead of repeating its two preliminary public mutations. Each actual public bridge is checked against the production preview."
        );
        report["limitations"].as_array_mut().unwrap().extend([
            json!("The bounded schedule is 32, optionally 480 if rollover has not occurred, then 32 after a proved normal rollover. 544 is this diagnostic's generated-event budget, not a product threshold or performance gate."),
            json!("T=4 Plan-declared WorkPackages and M=4 retained tracks are fixed during history generation; N is the actual cut. Three Frozen WorkPackages leave decomposition_primary free for the final ten lanes, which add separately counted sample events."),
            json!("Scale progress is bounded, detailed observations append once, and complete originals append and sync in flat per-chunk journals. Final aggregate serialization/hashing still costs work."),
            json!("No 100k dispatcher configuration is enabled or qualified by this bounded observation.")
        ]);
    }
    persist(&report);
    if rf_probe {
        report["generated_event_limit"] = json!(8);
        report["chunk_schedule"] = json!([8]);
        report["distribution"]["current_plan_work_packages"] = json!(1000);
        report["distribution"]["retained_work_package_tracks"] = json!(1);
        report["generated_step_costs"] = json!([]);
        for key in ["sample_events", "sample_lanes", "metrics"] {
            report.as_object_mut().unwrap().remove(key);
        }
        report["limitations"] = json!([
            "The current scale_plan(1,draft,1000) producer expresses the RF chain, single frontier, non_goals and dense all_work_packages responsibility in current wire vocabulary; the fixture then maps project_id V01 to PROJECT.",
            "T=1000 declared WorkPackages, M=1 actual Frozen track, one recorded verification_primary slot; no Approved WorkPackageSpec/Attempt claim and no 1000-retained-WorkPackage claim.",
            "One eight-event production-admitted correction chunk, one true public readable bridge, and original generated/bridge Exact checks. Existing small equivalence and bounded-rollover evidence is reused, not rerun or promoted.",
            "Generated setup omits per-event App acquisition, locator publication and product transaction durability. Request originals still append and sync before effect. No crash-history, 100k qualification or performance PASS.",
            "Complete readable output is retained externally; bytes/digest only enter the diagnostic report. Output-file persistence/hashing is outside endpoint timing and separately reported.",
            "The short window does not isolate a history-growth slope. Current state, facts, sources, providers, tail, actual bytes, locator catch-up and natural rollover must remain distinct.",
            "The initial Fixture constructor remains outside retained-fixture recovery. The outer resource preflight precedes it; missing host-memory information remains unknown."
        ]);
    }
    if rf_history {
        report["generated_event_limit"] = Value::Null;
        report["chunk_schedule"] = Value::Null;
        report["history_targets"] = json!(history_targets);
        report["chunk_bounds"] = json!({"events":1024,"soft_bytes":4 * 1024 * 1024,
            "minimum_events":1,"product_threshold_changed":false});
        report["target_cuts"] = json!([]);
        report["distribution"]["current_plan_work_packages"] = json!(rf_plan_work_packages);
        report["distribution"]["retained_work_package_tracks"] = json!(1);
        report["seed_request_journal"] = json!(directory.join("fixture-seed-requests.jsonl"));
        report["seed_outcome_journal"] = json!(directory.join("fixture-seed-outcomes.jsonl"));
        report["seed_locator"] = json!(directory.join("fixture-seed-root.json"));
        let outcomes = directory.join(format!("{rf_prefix}-public-outcomes.jsonl"));
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&outcomes)
            .unwrap()
            .sync_all()
            .unwrap();
        report["public_outcome_journal"] = json!(outcomes);
        report["limitations"] = json!([
            "The current scale_plan producer retains the RF shape with 1000 requirements and declared WorkPackages, 999 chain edges, one frontier and dense all_work_packages responsibility. The fixture maps project_id V01 to PROJECT and retains one Frozen WorkPackage track.",
            "One public readable correction establishes immediate T1000 production equivalence. Subsequent generated corrections use the same public template, production parse/admission/reducer/encoder, cold acquisition, four-owner comparisons, genuine bridges and historical Exact.",
            "N=10000 and N=100000 are actual canonical cuts including public seed, generated events and bridges; six read-only single-sample lanes at each cut add zero events. No p95, RF endpoint-equivalent comparison, candidate-heavy or 100000-public-transaction claim.",
            "1024 events and 4MiB of wire plus successfully published body content are diagnostic chunk limits, not changed product rollover thresholds. A single larger event still advances. Frequent bridges can dominate cost; actual per-chunk prep/write/sync/bridge work and cumulative ledger/journal bytes are reported, not a speedup guarantee.",
            "Generated setup omits per-event App acquisition, normal locator publication and transaction effects; it is not a public transaction or crash-history witness.",
            "Full review-packet and pretty output are computed and retained only at the first correction and actual N=10000/N=100000 bridges. Other bridges explicitly report mutation-only timing and null readable/read-after fields; this loses nonsample-cut public packet, serializer and visibility coverage. Historical Exact has its own timing scope. These different scopes are not an equivalent-endpoint speedup.",
            "Original-request persistence precedes endpoint timing. Known-return persistence is separately measured and excluded from the declared endpoint wall; retained-readable persistence and hashing follow it. Other seed output sizes may remain unknown; complete original requests and returned outcomes remain separately synced.",
            "Started requests without returns remain unknown. Failure retains the disposable fixture and originals; stopping this run is incomplete and does not waive V15. No new pause/recovery workflow or unbounded continuation promise is introduced.",
            "Existing small generation-equivalence and zero/two-old-Plan accumulation witnesses remain separate evidence; this run adds no accumulation matrix or WorkPackage approval/Attempt premise.",
            "Cold means fresh public App/Store acquisition, not CLI startup or OS-cache cold. Historical-prefix coverage and omitted effects remain explicitly limited."
        ]);
        persist(&report);
    }
    if first_only {
        report["readable_sampling"] = json!("first-only-v1");
        report["stop_after"] = json!("first_public_correction_and_original_mutation_exact");
        report["generated_event_limit"] = json!(0);
        report["chunk_schedule"] = json!([]);
        report["chunk_bounds"] = Value::Null;
        report["history_targets"] = json!([]);
        report["planned_generated_events"] = json!(0);
        report["planned_public_new_work_package_events"] = json!(1);
        report["distribution"]["current_plan_work_packages"] = json!(rf_plan_work_packages);
        report["limitations"] = json!([
            "This first-only diagnostic completes one true public correction with full read-after and retained borrowed pretty output, followed by original-bytes mutation Exact and cold four-owner/invariant equality. The generated loop is never entered.",
            "The retained seed uses the current scale_plan producer for the RF chain/frontier/dense all_work_packages shape, then maps project_id. T4 exercises the same branch; T1000 resource feasibility, RSS, performance, 10k/100k history and V15 completion require their own observations.",
            "Retained Plan consumers use raw wire fields and short-lived full outputs; two decision byte counts are explicitly unmeasured without pretty serialization. T4 alone compares consumed fields against expansion of the same returned AppOutput, so its setup timing includes that correctness oracle. Neither setup scope establishes endpoint acceleration.",
            "No natural rollover is required or claimed by first-only completion. Original requests and known outcomes remain synced; a failure retains fixture/originals and a request without return remains unknown. Endpoint timing excludes original/result persistence; cold is fresh App/Store, not OS-cache cold."
        ]);
        persist(&report);
    }
    if count_case.is_some() {
        report["distribution"]["kind"] =
            json!("named T4 correction prefix before a public RF successor");
        report["limitations"] = json!([
            "This is only the T4 prefix of rf-count-history-t4-to-t1000-m1-v1, not dense T1000 history.",
            "All existing production generation, bounded chunks, full originals, bridges, cold owner checks and Exact remain required.",
            "The separately reported public transition preserves real lineage; prefix samples are T4 observations, not RF endpoint equivalence.",
            "No per-event public transaction, crash-history, p95, performance PASS, WorkPackage acceptance or release claim."
        ]);
    }
    let work_packages = if rf_shape {
        vec![keelume_model::WorkPackageId::new("T-1").unwrap()]
    } else {
        (0..work_package_count)
            .map(declarations::work_package_id)
            .collect::<Vec<_>>()
    };
    let mut plan = if rf_shape {
        let original = scale_plan(1, "draft", rf_plan_work_packages);
        let mut mapped = original.clone();
        mapped["project_id"] = json!("PROJECT");
        let mut restored = mapped.clone();
        restored["project_id"] = json!("V01");
        assert_eq!(
            restored, original,
            "only the declared project ID mapping is permitted"
        );
        assert_eq!(
            mapped["execution_dependencies"].as_array().unwrap().len(),
            rf_plan_work_packages - 1
        );
        assert_eq!(mapped["selected_frontier"], json!(["T-1"]));
        report["rf_declaration_shape"] = json!({
            "plan_work_packages":rf_plan_work_packages,"requirements":rf_plan_work_packages,"dependency_edges":rf_plan_work_packages - 1,
            "frontier":["T-1"],"non_goals":mapped["non_goals"],
            "responsibility_definitions":1,
            "source_refs":mapped["responsibility_contract"]["definitions"][0]["source_refs"].as_array().unwrap().len(),
            "required_support":mapped["responsibility_contract"]["definitions"][0]["required_support"],
            "only_project_id_mapped":true
        });
        mapped
    } else {
        let mut plan = declarations::plan_with_work_packages(work_package_count, None, Vec::new());
        plan.execution_dependencies.clear();
        plan.selected_frontier = work_packages.clone();
        json!(fixture_data::with_responsibilities(plan))
    };
    if accumulate {
        // Reuse the existing sparse responsibility shape. No dependency or
        // source is silently omitted from a pre-existing Approved declaration.
        let common = plan["responsibility_contract"]["definitions"][0]["source_refs"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["kind"] != "requirement")
            .cloned()
            .collect::<Vec<_>>();
        plan["responsibility_contract"]["definitions"] = json!(
            (0..work_package_count)
                .map(|index| {
                    let mut refs = vec![json!({
                        "kind":"requirement",
                        "requirement_id":declarations::requirement_id(index)
                    })];
                    if index == 0 {
                        refs.extend(common.clone());
                    }
                    json!({
                        "id":format!("own-{index:04}"),
                        "source_refs":refs,
                        "owner_work_package_id":work_packages[index],
                        "required_support":{"kind":"work_packages","work_package_ids":[]}
                    })
                })
                .collect::<Vec<_>>()
        );
    }
    let seed_started = Instant::now();
    let parsed_plan = keelume_model::PlanRevision::from_json_v1(&Fixture::bytes(&plan)).unwrap();
    if rf_history {
        drop(plan);
    }
    let mut fixture = if let Some((target, _)) = count_case {
        Fixture::with_plan_retained_count_case(
            parsed_plan,
            &directory,
            target + NG003_COUNT_TRANSITION_RESERVE,
        )
    } else if first_small {
        Fixture::with_plan_retained_small_consumer_oracle(parsed_plan, &directory)
    } else if rf_history {
        Fixture::with_plan_retained(parsed_plan, &directory)
    } else {
        Fixture::with_plan(parsed_plan)
    };
    report["public_seed_setup_wall_ns"] = json!(seed_started.elapsed().as_nanos());
    if rf_history {
        report["public_seed_setup_timing_scope"] =
            json!("retained-plan-wire-consumers-no-decision-pretty-v1");
        report["plan_seed_same_cut_consumer_actions"] = json!(
            fixture
                .plan_seed_consumer_checks
                .as_ref()
                .map(|checks| checks.borrow().clone())
        );
    }
    report["fixture_root"] = json!(fixture.root.path());
    report["setup_operations"] = json!(fixture.setup_operations.borrow().clone());
    persist(&report);

    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // Diagnostic serialization only at setup/chunk/equivalence boundaries.
        // No owner-state snapshots are retained for individual generated steps.
        let current_shape = |source: &CurrentPlanSourceV2| {
            let started = Instant::now();
            let owners = source.view.initialized().unwrap();
            let states = owners.owner_states().unwrap();
            let owner_bytes = states
                .iter()
                .map(|state| (format!("{:?}", state.owner), state.payload.as_bytes().len()))
                .collect::<BTreeMap<_, _>>();
            let work_package_state = states
                .iter()
                .find(|state| state.owner == CurrentOwner::WorkPackage)
                .unwrap();
            let planning_state = states
                .iter()
                .find(|state| state.owner == CurrentOwner::Planning)
                .unwrap();
            let tracks = work_package_state.payload.as_value()["work_packages"]
                .as_array()
                .unwrap();
            let facts = work_package_state.payload.as_value()["plan_facts"]
                .as_array()
                .unwrap();
            let planning = planning_state.payload.as_value();
            let plan_ids = planning["approvals"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| {
                    row["metadata"]["frozen_ref"]["plan_id"]
                        .as_str()
                        .unwrap()
                        .to_owned()
                })
                .collect::<BTreeSet<_>>();
            let work_package_rows = owners
                .work_package
                .current_records()
                .map(|row| {
                    let track = tracks
                        .iter()
                        .find(|track| track["work_package_id"] == json!(row.reference().work_package_id))
                        .unwrap();
                    let basis = row.participant_basis();
                    json!({
                        "work_package_id":row.reference().work_package_id,
                        "candidate_ref":row.reference(),"plan_ref":row.plan_ref(),
                        "participant_rows":basis.participants().len(),
                        "participants_compact_json_bytes":
                            serde_json::to_vec(basis.participants()).unwrap().len(),
                        "basis_compact_json_bytes":serde_json::to_vec(basis).unwrap().len(),
                        "head_canonical_bytes":
                            keelume_model::canonicalize_json_value_v1(&track["head"]).unwrap().len(),
                        "track_canonical_bytes":
                            keelume_model::canonicalize_json_value_v1(track).unwrap().len()
                    })
                })
                .collect::<Vec<_>>();
            json!({
                "selected_plan":owners.planning.selection().map(|row|row.selected_plan()),
                "approved_plan_ids":plan_ids,
                "planning_records":planning["plans"].as_array().unwrap().len(),
                "planning_approvals":planning["approvals"].as_array().unwrap().len(),
                "work_package_tracks":tracks.len(),"work_packages":work_package_rows,
                "facts_entries":facts.len(),
                "facts":facts.iter().map(|entry|json!({
                    "facts_root":entry["facts_root"],
                    "plan_ref":entry["facts"]["plan_ref"],
                    "format_version":entry["facts"]["facts_version"],
                    "source_count":entry["facts"]["commitment_sources"].as_array().map(Vec::len),
                    "responsibility_count":entry["facts"]["source_review_bindings"].as_array().map(Vec::len)
                })).collect::<Vec<_>>(),
                "owner_payload_bytes":owner_bytes,
                "total_owner_payload_bytes":states.iter()
                    .map(|state|state.payload.as_bytes().len()).sum::<usize>(),
                "diagnostic_serialization_wall_ns":started.elapsed().as_nanos()
            })
        };
        let initial = fixture.cut();
        report["initial_public_seed_cut"] = json!(initial.view.source.cut());
        report["initial_public_seed_shape"] = current_shape(&initial);
        let original_p = initial
            .view
            .initialized()
            .unwrap()
            .planning
            .selected_approved()
            .unwrap()
            .approval()
            .artifact()
            .unwrap()
            .reference
            .clone();
        drop(initial);
        let mut old_drafts = Vec::<(keelume_model::WorkPackageId, Vec<u8>, Value)>::new();
        if accumulate {
            let setup_started = Instant::now();
            let journal =
                directory.join("ng003-generated-two-work_package-accumulation-setup.jsonl");
            report["stage"] = json!("create_external_setup_journal");
            report["setup_request_journal"] = json!(journal);
            persist(&report);
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&journal)
                .expect("fresh external setup request journal")
                .sync_all()
                .expect("sync new setup request journal");
            fixture.setup_request_journal = Some(journal);
            for id in ["Q", "R"] {
                report["stage"] = json!(format!("{id}_public_setup"));
                persist(&report);
                let old_work_package =
                    keelume_model::WorkPackageId::new(format!("{id}-TASK")).unwrap();
                let mut old_plan = declarations::plan_with_work_packages(1, None, Vec::new());
                old_plan.id = keelume_model::PlanId::new(id).unwrap();
                old_plan.requirements[0].id =
                    keelume_model::RequirementId::new(format!("{id}-REQ")).unwrap();
                old_plan.requirements[0].owner_work_package_id = old_work_package.clone();
                old_plan.milestones[0].work_package_ids = vec![old_work_package.clone()];
                old_plan.execution_dependencies.clear();
                old_plan.selected_frontier = vec![old_work_package.clone()];
                let old_plan = fixture_data::with_responsibilities(old_plan);
                crate::read_view::acquisition::take_current_diagnostics();
                crate::mutation::take_current_plan_timings();
                let probe = StoreCostProbe::start(fixture.root.path());
                let started = Instant::now();
                let before = fixture.cut().view.source.cut().clone();
                fixture.publish_distinct_plan(&old_plan);
                fixture.decide_named_plan(id, 3, true);
                let request = fixture.next_work_package_for(&old_work_package, false);
                let bytes = Fixture::bytes(&request);
                let saved = fixture.work_package("save", &request).unwrap();
                assert_eq!(saved["commit"], "committed");
                let after = fixture.cut();
                let row = after
                    .view
                    .initialized()
                    .unwrap()
                    .work_package
                    .latest(&old_work_package)
                    .unwrap();
                assert_eq!(json!(row.candidate()), request["candidate"]);
                assert_eq!(row.plan_ref().plan_id.as_str(), id);
                assert_eq!(row.reference().revision.get(), 1);
                assert_eq!(row.participant_basis().participants().len(), 1);
                assert_eq!(
                    after
                        .view
                        .initialized()
                        .unwrap()
                        .planning
                        .selection()
                        .unwrap()
                        .selected_plan()
                        .plan_id
                        .as_str(),
                    id
                );
                let work = probe.snapshot();
                let wall_ns = started.elapsed().as_nanos();
                let acquisition = crate::read_view::acquisition::take_current_diagnostics();
                let last_transaction_phases = crate::mutation::take_current_plan_timings();
                drop(probe);
                report["observations"].as_array_mut().unwrap().push(json!({
                    "phase":format!("{id}_public_setup"),
                    "kind":"public_plan_lifecycle_and_first_work_package_draft",
                    "wall_ns":wall_ns,"work":work,
                    "acquisition":acquisition,
                    "last_transaction_phase_ns":last_transaction_phases,
                    "before":before,"after":after.view.source.cut(),
                    "event_delta":after.view.source.cut().last_sequence-before.last_sequence,
                    "byte_delta":after.view.source.cut().byte_boundary-before.byte_boundary,
                    "shape":current_shape(&after),
                    "includes_synced_test_request_journal":true
                }));
                report["setup_old_drafts"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({
                        "work_package_id":old_work_package,"plan_id":id,
                        "operation_id":request["operation_id"],"receipt":saved["receipt"]
                    }));
                old_drafts.push((old_work_package, bytes, saved["receipt"].clone()));
                persist(&report);
            }
            report["stage"] = json!("return_to_P");
            persist(&report);
            crate::read_view::acquisition::take_current_diagnostics();
            crate::mutation::take_current_plan_timings();
            let probe = StoreCostProbe::start(fixture.root.path());
            let started = Instant::now();
            fixture.decide_named_plan("P", 3, true);
            let returned = fixture.cut();
            let work = probe.snapshot();
            let wall_ns = started.elapsed().as_nanos();
            let acquisition = crate::read_view::acquisition::take_current_diagnostics();
            let phases = crate::mutation::take_current_plan_timings();
            drop(probe);
            assert_eq!(
                returned
                    .view
                    .initialized()
                    .unwrap()
                    .planning
                    .selected_approved()
                    .unwrap()
                    .approval()
                    .artifact()
                    .unwrap()
                    .reference,
                original_p
            );
            assert_eq!(
                returned
                    .view
                    .initialized()
                    .unwrap()
                    .work_package
                    .current_records()
                    .count(),
                2
            );
            report["observations"].as_array_mut().unwrap().push(json!({
                "phase":"return_to_P","kind":"public_plan_selection",
                "wall_ns":wall_ns,"work":work,"acquisition":acquisition,
                "transaction_phase_ns":phases,
                "cut":returned.view.source.cut(),"shape":current_shape(&returned),
                "includes_synced_test_request_journal":true
            }));
            report["public_accumulation_setup_wall_ns"] = json!(setup_started.elapsed().as_nanos());
            fixture.setup_request_journal = None;
        }
        let mut scale_original_save = None::<(Value, Vec<u8>, Value)>;
        if review_corrections {
            report["stage"] = json!("public_review_seed");
            let journal = if rf_history {
                directory.join("fixture-seed-requests.jsonl")
            } else {
                directory.join(format!("{kind}-setup.jsonl"))
            };
            report["review_setup_request_journal"] = json!(journal);
            persist(&report);
            if !rf_history {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&journal)
                    .unwrap()
                    .sync_all()
                    .unwrap();
            }
            fixture.setup_request_journal = Some(journal);
            let started = Instant::now();
            if rf_history {
                let save = fixture.next_work_package_for(&work_packages[0], false);
                assert_eq!(
                    fixture.work_package_wire("save", &save).unwrap().as_json()["commit"],
                    "committed"
                );
                let cut = fixture.cut();
                let owners = cut.view.initialized().unwrap();
                let mut freeze = save;
                freeze["operation_id"] = json!(fixture.operation());
                freeze["route"] = json!("work_package_freeze");
                freeze["previous"] = json!(
                    owners
                        .work_package
                        .latest(&work_packages[0])
                        .unwrap()
                        .reference()
                );
                freeze["expected_work_package_root"] = json!(owners.work_package.root());
                freeze["expected_planning_root"] = json!(owners.planning.root());
                freeze["workspace_binding_digest"] = json!(
                    crate::planning::service::declared_binding_digest(&cut.authority).unwrap()
                );
                freeze["candidate"]["revision"] = json!(2);
                freeze["candidate"]["state"] = json!("frozen");
                assert_eq!(
                    fixture
                        .work_package_wire("freeze", &freeze)
                        .unwrap()
                        .as_json()["commit"],
                    "committed"
                );
            } else {
                for work_package in work_packages.iter().take(if review_scale { 3 } else { 1 }) {
                    fixture
                        .work_package("save", &fixture.next_work_package_for(work_package, false))
                        .unwrap();
                    fixture
                        .work_package("freeze", &fixture.next_work_package_for(work_package, true))
                        .unwrap();
                }
            }
            if review_scale && !rf_shape {
                let original = fixture.next_work_package_for(&work_packages[3], false);
                let bytes = Fixture::bytes(&original);
                let saved = fixture.work_package("save", &original).unwrap();
                assert_eq!(saved["commit"], "committed");
                scale_original_save = Some((original, bytes, saved["receipt"].clone()));
            }
            let proposal = if rf_history {
                ng003_rf_history_review_proposal(&fixture, &work_packages[0], false)
            } else {
                fixture.review_proposal_for(
                    &work_packages[0],
                    history_slot,
                    "generated-reviewer",
                    false,
                )
            };
            let (original, result) = fixture.record_work_package_review(&proposal);
            assert_eq!(result["commit"], "committed");
            report["review_seed"] = json!({
                "request":original,"receipt":result["receipt"],
                "wall_ns":started.elapsed().as_nanos(),
                "includes_synced_test_request_journal":true
            });
            if !rf_history {
                fixture.setup_request_journal = None;
            }
        }
        report["setup_operations"] = json!(fixture.setup_operations.borrow().clone());
        // Each target gets its own genuine public preparation/declaration.
        // Candidate saves retain commitments and change successor coordinates.
        // Review mode starts from an actual recorded Frozen slot. Neither
        // branch synthesizes an Approved or time-dependent route.
        let preparation_started = Instant::now();
        let (templates, review_template) = if review_corrections {
            let mut proposal = if rf_history {
                ng003_rf_history_review_proposal(&fixture, &work_packages[0], true)
            } else {
                fixture.review_proposal_for(
                    &work_packages[0],
                    history_slot,
                    "generated-reviewer",
                    true,
                )
            };
            proposal["summary"] =
                json!("Synthetic complete-slot re-examination retains the declared conclusion");
            proposal["correction_reason"] =
                json!("Exercise a genuine correction-result chain without changing the candidate");
            (
                Vec::new(),
                Some(fixture.prepare_work_package_review(&proposal)),
            )
        } else {
            (
                work_packages
                    .iter()
                    .map(|work_package| fixture.next_work_package_for(work_package, false))
                    .collect::<Vec<_>>(),
                None,
            )
        };
        report["public_template_preparation_wall_ns"] =
            json!(preparation_started.elapsed().as_nanos());
        if rf_history {
            fixture.setup_request_journal = None;
            fixture.setup_outcome_journal = None;
        }
        let mut live = fixture.cut();
        live.view.require_settled().unwrap();
        let mut owners = live.view.initialized().unwrap().clone();
        let mut head = live.view.source.cut().clone();
        let profile = live.view.source.profile().clone();
        let binding = live.authority.binding().clone();
        let project = live.store.project_artifact().clone();
        let selected = owners.planning.selected_approved().unwrap();
        let plan = selected.approval().artifact().unwrap().clone();
        report["seed_cut"] = json!(head);
        report["seed_shape"] = current_shape(&live);
        // Bounded setup observation, not a production replay or per-event pass.
        let mut setup_bytes = Vec::new();
        for ordinal in 0..=live.view.source.active_segment_ordinal() {
            setup_bytes.extend(
                fs::read(
                    fixture
                        .root
                        .path()
                        .join(format!(".keelume/segments-v1/{ordinal:020}.jsonl")),
                )
                .unwrap(),
            );
        }
        assert_eq!(setup_bytes.len() as u64, head.byte_boundary);
        let mut setup_routes = BTreeMap::<String, u64>::new();
        for line in setup_bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
        {
            let event: Value = serde_json::from_slice(line).unwrap();
            *setup_routes
                .entry(event["action"].as_str().unwrap().to_owned())
                .or_default() += 1;
        }
        assert_eq!(setup_routes.values().sum::<u64>(), head.last_sequence);
        report["setup_events_by_action"] = json!(setup_routes);
        report["setup_ledger_bytes"] = json!(setup_bytes.len());
        drop(setup_bytes);
        if rf_history {
            report["seed_feedback"] = ng003_named_original(
                &directory,
                rf_prefix,
                "seed",
                &json!({
                    "schema_version":1,"stage":"public_seed_complete","cut":head,
                    "shape":report["seed_shape"],"setup_events_by_action":report["setup_events_by_action"],
                    "ledger_bytes":report["setup_ledger_bytes"],
                    "request_journal_bytes":fs::metadata(directory.join("fixture-seed-requests.jsonl")).unwrap().len(),
                    "outcome_journal_bytes":fs::metadata(directory.join("fixture-seed-outcomes.jsonl")).unwrap().len(),
                    "wall_ns":fixture.setup_origin.elapsed().as_nanos(),"complete_readable_bytes":null
                }),
            );
            assert!(
                first_only || head.last_sequence + 2 < history_targets[0],
                "seed must leave first correction and generated/public pair room"
            );
        }
        persist(&report);

        let request_journal = directory.join(format!("{kind}-requests.jsonl"));
        if !review_scale {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&request_journal)
                .unwrap()
                .sync_all()
                .unwrap();
        }
        report["request_journal"] = json!({
            "path":request_journal,"records":0,"bytes":0,
            "retention":"complete originals, including unfinished chunks; append-only diagnostic transport"
        });
        if review_scale {
            report["request_journal"]
                .as_object_mut()
                .unwrap()
                .remove("path");
            report["request_journal"]["layout"] = json!("flat-per-chunk-jsonl");
            report["request_journal"]["wall_ns"] = json!(0);
        }
        // Boundary-only diagnostics. The changed review result/root is
        // deliberately excluded; everything below must remain unchanged.
        let review_invariants = |owners: &CurrentOwnersV2| {
            let row = owners.work_package.latest(&work_packages[0]).unwrap();
            let state = owners.work_package.owner_state().unwrap();
            let track = state.payload.as_value()["work_packages"]
                .as_array()
                .unwrap()
                .iter()
                .find(|track| track["work_package_id"] == json!(work_packages[0]))
                .unwrap();
            let head = &track["head"];
            json!({
                "candidate_ref":row.reference(),
                "candidate":row.candidate(),
                "candidate_content_root":row.candidate_content_root(),
                "participant_basis":row.participant_basis(),
                "reviewer_occupancy":head["reviewer_occupancy"],
                "review_slots":head["reviews"].as_array().unwrap().iter()
                    .map(|review|json!({
                        "slot":review["conclusion"]["slot"],
                        "open_findings":review["result"]["open_findings"]
                    })).collect::<Vec<_>>(),
                "plan_facts":state.payload.as_value()["plan_facts"],
                "dependency_refs":owners.work_package.dependencies()
            })
        };
        let fixed_review = if review_corrections {
            let value = review_invariants(&owners);
            assert_eq!(value["candidate"]["state"], "frozen");
            assert_eq!(value["reviewer_occupancy"].as_array().unwrap().len(), 1);
            assert_eq!(value["review_slots"].as_array().unwrap().len(), 1);
            assert_eq!(value["review_slots"][0]["open_findings"], json!([]));
            report["fixed_review_invariants"] = value.clone();
            Some(value)
        } else {
            None
        };
        persist(&report);

        let mut previous_review_result = review_template.as_ref().map_or(Value::Null, |template| {
            template["previous_result_root"].clone()
        });
        let preview = |owners: &CurrentOwnersV2,
                       before: &CurrentCutV2,
                       work_package_index: usize,
                       previous_result: &Value| {
            let started = Instant::now();
            let work_package = &work_packages[work_package_index];
            let operation = fixture.operation();
            let mut review_result_root = None;
            let (
                request,
                request_bytes,
                next,
                artifact,
                request_fingerprint,
                operation_key,
                actor,
                action,
                subjects,
                artifacts,
                delta,
                first_result,
            ) = if let Some(template) = &review_template {
                let mut request = template.clone();
                request["operation_id"] = json!(operation);
                request["expected_work_package_root"] = json!(owners.work_package.root());
                request["expected_planning_root"] = json!(owners.planning.root());
                // Read the actual current slot conclusion, not a predicted
                // receipt or a separately maintained review-history model.
                if review_scale {
                    // Actual preceding admitted result, initialized by the
                    // public producer. Full admission still checks the chain.
                    request["previous_result_root"] = previous_result.clone();
                } else {
                    let current = owners.work_package.latest(work_package).unwrap();
                    let slot = current
                        .coverage()
                        .required_slots()
                        .iter()
                        .copied()
                        .find(|slot| json!(slot) == request["slot"])
                        .unwrap();
                    request["previous_result_root"] =
                        json!(current.current_review_result_root(slot).unwrap());
                }
                let request_bytes = Fixture::bytes(&request);
                let typed = WorkPackageReviewRequestV1::from_json(&request_bytes, &[]).unwrap();
                assert_eq!(typed.route(), WorkPackageReviewRouteV1::Correct);
                let admitted = owners
                    .work_package
                    .prepare_review(
                        &owners.planning,
                        &typed,
                        WorkPackageAdmissionObservationV1::new(
                            before.last_sequence,
                            before.last_digest.clone().unwrap(),
                            binding.clone(),
                        ),
                    )
                    .unwrap();
                if review_scale {
                    review_result_root = Some(
                        serde_json::to_value(admitted.result()).unwrap()["result_root"].clone(),
                    );
                }
                let mut next = owners.clone();
                next.work_package = admitted.next().clone();
                (
                    request,
                    request_bytes,
                    next,
                    None,
                    typed.request_digest().unwrap(),
                    typed.operation_key(),
                    typed.courier_reference().clone(),
                    admitted.event_action(),
                    admitted.event_subjects(),
                    Vec::new(),
                    admitted.delta().clone(),
                    admitted.first_result().clone(),
                )
            } else {
                let mut request = templates[work_package_index].clone();
                let latest = owners.work_package.latest(work_package);
                request["operation_id"] = json!(operation);
                request["route"] = json!("work_package_save_draft");
                request["expected_work_package_root"] = json!(owners.work_package.root());
                request["expected_planning_root"] = json!(owners.planning.root());
                request["previous"] = latest.map_or(Value::Null, |row| json!(row.reference()));
                request["candidate"]["revision"] =
                    json!(latest.map_or(1, |row| row.candidate().revision.get() + 1));
                request["candidate"]["state"] = json!("draft");
                let request_bytes = Fixture::bytes(&request);
                let typed = WorkPackageCandidateRequestV1::from_json(&request_bytes).unwrap();
                assert_eq!(typed.route(), WorkPackageCandidateRouteV1::SaveDraft);
                assert!(!typed.requires_decision_time());
                let selected = owners.planning.selected_approved().unwrap();
                let context =
                    WorkPackageSpecPlanContextV1::from_selected_current(&selected, &plan, &project)
                        .unwrap();
                assert!(
                    owners
                        .work_package
                        .candidate_source_dependency(&context, &typed)
                        .unwrap()
                        .is_none(),
                    "this fixture only generates current-frontier Draft successors"
                );
                let admitted = owners
                    .work_package
                    .prepare_candidate(
                        &owners.planning,
                        &plan,
                        &project,
                        &typed,
                        WorkPackageAdmissionObservationV1::new(
                            before.last_sequence,
                            before.last_digest.clone().unwrap(),
                            binding.clone(),
                        ),
                        None,
                    )
                    .unwrap();
                let draft = ArtifactDraft {
                    protocol: keelume_model::NG_PROTOCOL.into(),
                    generation_id: typed.generation_id().clone(),
                    plan_candidate_publication: None,
                    work_package_candidate_publication: Some(
                        admitted.publication_binding().unwrap(),
                    ),
                    project_init: None,
                    payload: admitted.declaration(),
                    semantic_json: admitted.semantic_json().clone(),
                    markdown_body: admitted.markdown_body().to_owned(),
                };
                // Full decode remains required for Engine binding.
                let full = draft.canonical_preview().unwrap();
                let artifact = draft.canonical_bytes_preview().unwrap();
                assert_eq!(&full.reference, artifact.anticipated_reference());
                let staged = admitted.bind_artifact(std::sync::Arc::new(full)).unwrap();
                let mut next = owners.clone();
                next.work_package = staged.next().clone();
                (
                    request,
                    request_bytes,
                    next,
                    Some(artifact),
                    typed.request_digest().unwrap(),
                    typed.operation_key(),
                    typed.actor_reference().clone(),
                    staged.event_action(),
                    staged.event_subjects(),
                    vec![staged.record().artifact().reference.clone()],
                    staged.delta().clone(),
                    staged.first_result().clone(),
                )
            };
            let previous_roots = owners.roots();
            let roots = next.roots();
            let payload = CurrentEventPayload {
                payload_version: 3,
                profile: profile.clone(),
                operation_address: OperationAddress::Public(operation_key),
                route: keelume_model::ValidatedText::new(if review_corrections {
                    "work_package_review_correct"
                } else {
                    "work_package_save_draft"
                })
                .unwrap(),
                request_fingerprint,
                before_roots: BeforeRoots::Initialized(previous_roots.clone()),
                after_roots: roots.clone(),
                deltas: vec![delta],
                first_result: first_result.clone(),
            };
            payload
                .validate_against(&profile, Some(&previous_roots))
                .unwrap();
            let body = payload.to_body_payload().unwrap();
            let body_ref = ContentRefV1::new(
                keelume_model::Sha256Digest::new(format!(
                    "sha256:{:x}",
                    Sha256::digest(body.as_bytes())
                ))
                .unwrap(),
                body.as_bytes().len() as u64,
            )
            .unwrap();
            let envelope = CurrentEventEnvelopeV1::new(&payload, body_ref.clone()).unwrap();
            let event = EventDraft {
                protocol: keelume_model::NG_PROTOCOL.into(),
                generation_id: before.generation_id.clone(),
                operation_id: operation,
                actor,
                action,
                subjects,
                artifacts,
                payload: envelope.to_payload().unwrap(),
            }
            .canonical_bytes_preview(
                before.last_sequence.checked_add(1).unwrap(),
                before.last_digest.clone(),
            )
            .unwrap();
            assert!(
                event.bytes().len() as u64 <= keelume_model::canonical::CANONICAL_CONTROL_MAX_BYTES
            );
            let after = CurrentCutV2 {
                generation_id: before.generation_id.clone(),
                last_sequence: before.last_sequence.checked_add(1).unwrap(),
                last_digest: Some(event.anticipated_event_digest().clone()),
                byte_boundary: before
                    .byte_boundary
                    .checked_add(event.bytes().len() as u64)
                    .unwrap(),
            };
            let preparation_ns = u64::try_from(started.elapsed().as_nanos()).unwrap();
            (
                Preview {
                    request,
                    request_bytes,
                    before: before.clone(),
                    after,
                    event,
                    logical: payload,
                    body,
                    body_ref,
                    artifact,
                    first_result,
                    roots,
                    preparation_ns,
                    review_result_root,
                    synthetic_range: None,
                },
                next,
            )
        };
        let record_preparation = |step: &Preview, report: &mut Value| {
            add(report, "preview_calls", 1);
            add(
                report,
                "production_preparation_wall_ns",
                step.preparation_ns,
            );
        };
        let record_public_event = |step: &Preview, report: &mut Value| {
            add(report, "public_new_work_package_events", 1);
            add(
                report,
                "public_event_bytes",
                step.event.bytes().len() as u64,
            );
            add(report, "public_body_bytes", step.body_ref.byte_length());
            add(
                report,
                "public_artifact_bytes",
                step.artifact
                    .as_ref()
                    .map_or(0, |artifact| artifact.bytes().len() as u64),
            );
        };
        let remember = |request_bytes: &[u8], report: &mut Value| {
            let started = Instant::now();
            let original = std::str::from_utf8(request_bytes).unwrap();
            let mut line = serde_json::to_vec(&json!({
                "schema_version":1,"stage":report["stage"],
                "request_json":original
            }))
            .unwrap();
            line.push(b'\n');
            let journal_path = if review_scale {
                PathBuf::from(
                    report["request_journals"]
                        .as_array()
                        .unwrap()
                        .last()
                        .unwrap()["path"]
                        .as_str()
                        .unwrap(),
                )
            } else {
                request_journal.clone()
            };
            let mut journal = OpenOptions::new().append(true).open(&journal_path).unwrap();
            journal.write_all(&line).unwrap();
            journal.sync_all().unwrap();
            if review_scale {
                let row = report["request_journals"]
                    .as_array_mut()
                    .unwrap()
                    .last_mut()
                    .unwrap();
                row["records"] = json!(row["records"].as_u64().unwrap() + 1);
                row["bytes"] = json!(row["bytes"].as_u64().unwrap() + line.len() as u64);
            }
            let records = report["request_journal"]["records"].as_u64().unwrap();
            let bytes = report["request_journal"]["bytes"].as_u64().unwrap();
            report["request_journal"]["records"] = json!(records.checked_add(1).unwrap());
            report["request_journal"]["bytes"] =
                json!(bytes.checked_add(line.len() as u64).unwrap());
            // Keep a bounded shortcut in the repeatedly written report.
            // The append-only journal retains every earlier pending original.
            report["unresolved_request_json"] = json!([original]);
            if !review_scale {
                persist(report);
            }
            let elapsed = started.elapsed().as_nanos();
            if review_scale {
                let previous = report["request_journal"]["wall_ns"].as_u64().unwrap();
                report["request_journal"]["wall_ns"] = json!(
                    previous
                        .checked_add(u64::try_from(elapsed).unwrap())
                        .unwrap()
                );
            }
            elapsed
        };
        let coverage = || {
            let document: Value = serde_json::from_slice(
                &fs::read(
                    fixture
                        .root
                        .path()
                        .join(".keelume/.runtime/operations-v3/manifest.json"),
                )
                .unwrap(),
            )
            .unwrap();
            let manifest = &document["manifest"];
            json!({
                "generation_id":manifest["generation_id"],
                "last_sequence":manifest["through"]["sequence"],
                "last_digest":manifest["through"]["event_digest"],
                "byte_boundary":manifest["through"]["encoded_byte_count"],
                "position":manifest["position"],
            })
        };
        let assert_coverage = |value: &Value, cut: &CurrentCutV2| {
            assert_eq!(value["generation_id"], json!(cut.generation_id));
            assert_eq!(value["last_sequence"], json!(cut.last_sequence));
            assert_eq!(value["last_digest"], json!(cut.last_digest));
            assert_eq!(value["byte_boundary"], json!(cut.byte_boundary));
        };
        // These raw documents are diagnostic observations only. Every source
        // passed here has first been acquired and qualified by the real App.
        let position = |source: &CurrentPlanSourceV2| {
            let pointer =
                match fs::read(fixture.root.path().join(".keelume/current-v3/pointer.json")) {
                    Ok(bytes) => serde_json::from_slice::<Value>(&bytes).unwrap(),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Value::Null,
                    Err(error) => panic!("pointer observation failed: {error}"),
                };
            let selected = if source.view.source.used_previous_base() {
                "previous"
            } else {
                "current"
            };
            let anchor = pointer["body"][selected]["anchor"].clone();
            let base_boundary = anchor["byte_boundary"].as_u64().unwrap_or(0);
            let cut = source.view.source.cut();
            let indexed = coverage();
            let participants = source
                .view
                .initialized()
                .unwrap()
                .work_package
                .latest(&work_packages[0])
                .map(|row| {
                    let basis = row.participant_basis();
                    json!({
                        "rows":basis.participants().len(),
                        "participants_compact_json_bytes":
                            serde_json::to_vec(basis.participants()).unwrap().len(),
                        "basis_compact_json_bytes":
                            serde_json::to_vec(basis).unwrap().len()
                    })
                });
            json!({
                "cut":cut,"locator_coverage":indexed,
                "work_package_participants":participants,
                "current_shape":current_shape(source),
                "uncovered_bytes":cut.byte_boundary
                    .checked_sub(indexed["byte_boundary"].as_u64().unwrap()).unwrap(),
                "pointer":pointer,"base_anchor":anchor,
                "used_previous_base":source.view.source.used_previous_base(),
                "tail_events":source.view.source.tail().len(),
                "tail_bytes":cut.byte_boundary.checked_sub(base_boundary).unwrap(),
                "tail_body_bytes":current_tail_body_bytes(&source.view.source),
                "rollover_due":source.view.source.rollover_due()
            })
        };
        let reopen = |phase: &str, report: &mut Value| {
            report["stage"] = json!(phase);
            persist(report);
            crate::read_view::acquisition::take_current_diagnostics();
            let probe = StoreCostProbe::start(fixture.root.path());
            let started = Instant::now();
            let result = CurrentPlanSourceV2::open(&fixture.roots());
            let observed = json!({
                "phase":phase,"kind":"fresh_app_acquisition",
                "wall_ns":started.elapsed().as_nanos(),"work":probe.snapshot(),
                "acquisition":crate::read_view::acquisition::take_current_diagnostics(),
                "error":result.as_ref().err().map(|error|format!("{error:?}"))
            });
            drop(probe);
            report["observations"]
                .as_array_mut()
                .unwrap()
                .push(observed);
            persist(report);
            result.unwrap()
        };
        let public_mutation = |request_bytes: &[u8], phase: &str, report: &mut Value| {
            report["stage"] = json!(phase);
            add(
                report,
                if review_corrections {
                    "public_review_calls_started"
                } else {
                    "public_save_calls_started"
                },
                1,
            );
            let request_persist_ns = remember(request_bytes, report);
            crate::read_view::acquisition::take_current_diagnostics();
            crate::mutation::take_current_plan_timings();
            let probe = StoreCostProbe::start(fixture.root.path());
            let started = Instant::now();
            let result = crate::work_package_spec::live::execute_json(
                fixture.roots(),
                public_action,
                request_bytes,
            );
            // Preserve a known public return before read-after/pretty-output.
            // Originals were synced before dispatch; this diagnostic sync is
            // excluded from this row's declared endpoint wall measurement.
            let outcome_persist_ns = if rf_history {
                let public_call_wall_ns = started.elapsed().as_nanos();
                let persisted = Instant::now();
                let mut line = serde_json::to_vec(&json!({
                    "schema_version":1,"phase":phase,
                    "request_digest":format!("sha256:{:x}", Sha256::digest(request_bytes)),
                    "public_call_wall_ns":public_call_wall_ns,
                    "output":result.as_ref().ok().map(|output| output.as_json()),
                    "error":result.as_ref().err().map(|error| format!("{error:?}"))
                }))
                .unwrap();
                line.push(b'\n');
                let mut file = OpenOptions::new()
                    .append(true)
                    .open(report["public_outcome_journal"].as_str().unwrap())
                    .unwrap();
                file.write_all(&line).unwrap();
                file.sync_all().unwrap();
                persisted.elapsed().as_nanos()
            } else {
                0
            };
            let readable_sample = history_readable_sampling
                && result.as_ref().ok().is_some_and(|output| {
                    let sequence = output.as_json()["receipt"]["event"]["sequence"]
                        .as_u64()
                        .expect("committed mutation receipt sequence");
                    if count_case.is_some() {
                        phase == "equivalence_0"
                            || phase.ends_with("_bridge") && history_targets.contains(&sequence)
                    } else {
                        ng003_rf_history_readable_sample(phase, sequence)
                    }
                });
            let include_readable = if history_readable_sampling {
                readable_sample
            } else {
                review_scale && phase.ends_with("_bridge")
            };
            let wall_scope = if phase.ends_with("_exact_retry") {
                "historical_exact"
            } else if readable_sample {
                "mutation_read_after_pretty"
            } else {
                "mutation_only"
            };
            let mut readable_output_bytes = None;
            let mut readable_original_bytes = None;
            let mut read_after_result = Value::Null;
            if include_readable {
                if let Ok(output) = &result {
                    let request: Value = serde_json::from_slice(request_bytes).unwrap();
                    let selector = Fixture::bytes(&json!({
                        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                        "generation_id":request["generation_id"],
                        "project_id":request["project_id"],
                        "work_package_spec_ref":request["candidate_ref"]
                    }));
                    let after = crate::work_package_spec::live::execute_json(
                        fixture.roots(),
                        "review-packet",
                        &selector,
                    )
                    .unwrap();
                    let visible = after.as_json()["facts"]["packets"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|row| row["packet"]["slot"] == request["slot"])
                        .unwrap();
                    assert_eq!(
                        visible["current_result"]["result"]["result_root"],
                        output.as_json()["receipt"]["result_root"]
                    );
                    assert_eq!(
                        visible["current_result"]["conclusion"]["operation_id"],
                        request["operation_id"]
                    );
                    read_after_result = json!({
                        "result_root":visible["current_result"]["result"]["result_root"],
                        "operation_id":visible["current_result"]["conclusion"]["operation_id"]
                    });
                    let bytes = if rf_shape {
                        #[derive(serde::Serialize)]
                        struct ReadableOutput<'a> {
                            mutation: &'a Value,
                            read_after: &'a Value,
                        }
                        serde_json::to_vec_pretty(&ReadableOutput {
                            mutation: output.as_json(),
                            read_after: after.as_json(),
                        })
                        .unwrap()
                    } else {
                        serde_json::to_vec_pretty(&json!({
                            "mutation":output.as_json(),"read_after":after.as_json()
                        }))
                        .unwrap()
                    };
                    readable_output_bytes = Some(bytes.len());
                    if rf_probe || rf_history && readable_sample {
                        readable_original_bytes = Some(bytes);
                    }
                }
            }
            let work = probe.snapshot();
            let wall_ns = started
                .elapsed()
                .as_nanos()
                .checked_sub(outcome_persist_ns)
                .unwrap();
            let acquisition = crate::read_view::acquisition::take_current_diagnostics();
            let transaction_phase_ns = crate::mutation::take_current_plan_timings();
            drop(probe);
            let readable_output_original = readable_original_bytes.map(|bytes| {
                let started = Instant::now();
                let path = if rf_history {
                    assert!(readable_sample);
                    if phase == "equivalence_0" {
                        directory.join(format!("{rf_prefix}-first-readable.json"))
                    } else {
                        let sequence = result.as_ref().unwrap().as_json()["receipt"]["event"]
                            ["sequence"]
                            .as_u64()
                            .unwrap();
                        directory.join(format!(
                            "{rf_prefix}-N{sequence}-readable.json"
                        ))
                    }
                } else {
                    assert_eq!(phase, "A_bridge");
                    directory.join("ng003-rf-declaration-probe-A-bridge-readable.json")
                };
                let mut file = OpenOptions::new().write(true).create_new(true).open(&path).unwrap();
                file.write_all(&bytes).unwrap();
                file.sync_all().unwrap();
                let digest = format!("sha256:{:x}", Sha256::digest(&bytes));
                json!({"path":path,"bytes":bytes.len(),"digest":digest,
                    "persist_and_digest_wall_ns":started.elapsed().as_nanos(),
                    "scope":"Complete pretty mutation plus fresh public review-packet; persistence, sync and digest excluded from endpoint wall, included in whole fixture/runtime."})
            });
            if history_readable_sampling {
                if let Ok(output) = &result {
                    assert_eq!(readable_output_bytes.is_some(), readable_sample);
                    if readable_sample {
                        assert!(readable_output_bytes.unwrap() > 0);
                        assert_eq!(
                            read_after_result,
                            json!({
                                "result_root":output.as_json()["receipt"]["result_root"],
                                "operation_id":output.as_json()["receipt"]["event"]["operation_id"]
                            })
                        );
                        assert_eq!(readable_output_original.is_some(), rf_history);
                    } else {
                        assert_eq!(readable_output_bytes, None);
                        assert_eq!(read_after_result, Value::Null);
                        assert!(readable_output_original.is_none());
                    }
                    if phase.ends_with("_exact_retry") {
                        assert!(!readable_sample);
                        assert_eq!(
                            output.as_json()["publication"],
                            json!({"status":"historical"})
                        );
                    }
                }
            }
            let mut observed = json!({
                "phase":phase,"kind":if review_corrections {"public_review_correct"} else {"public_save"},
                "original_request_persist_wall_ns":request_persist_ns,
                "known_outcome_persist_wall_ns":outcome_persist_ns,
                "wall_ns":wall_ns,"work":work,
                "acquisition":acquisition,"transaction_phase_ns":transaction_phase_ns,
                "output":result.as_ref().ok().map(|output|output.as_json()),
                "readable_output_bytes":readable_output_bytes,
                "readable_output_original":readable_output_original,
                "read_after_result":read_after_result,
                "read_after_and_pretty_serialization_included":readable_output_bytes.is_some(),
                "error":result.as_ref().err().map(|error|format!("{error:?}"))
            });
            if history_readable_sampling {
                observed["wall_scope"] = json!(wall_scope);
            }
            report["observations"]
                .as_array_mut()
                .unwrap()
                .push(observed);
            persist(report);
            let output = result.unwrap();
            let output = if rf_history {
                output.value
            } else {
                output.as_json().clone()
            };
            assert_eq!(output["commit"], "committed");
            if phase.ends_with("_bridge") {
                assert_eq!(
                    work["replay"]["full_authority_scans"],
                    json!(0),
                    "observed full-authority scanner in bridge; stop before scaling"
                );
            }
            output
        };
        let check_current = |step: &Preview,
                             expected: &CurrentOwnersV2,
                             source: &CurrentPlanSourceV2,
                             phase: &str,
                             report: &mut Value| {
            let started = Instant::now();
            assert_eq!(source.view.source.cut(), &step.after);
            let actual = source.view.initialized().unwrap();
            assert_eq!(actual.roots(), step.roots);
            assert_eq!(expected.roots(), step.roots);
            let states = actual.owner_states().unwrap();
            let expected_states = expected.owner_states().unwrap();
            assert_eq!(states, expected_states);
            for (actual, expected) in states.iter().zip(&expected_states) {
                assert_eq!(actual.payload.as_bytes(), expected.payload.as_bytes());
            }
            if let Some(fixed) = &fixed_review {
                assert_eq!(&review_invariants(actual), fixed);
            }
            add(report, "full_owner_comparisons", 1);
            report["observations"].as_array_mut().unwrap().push(json!({
                "phase":phase,"kind":"full_owner_boundary_comparison",
                "wall_ns":started.elapsed().as_nanos(),
                "owners":states.len(),
                "expected_owner_payload_bytes":expected_states.iter()
                    .map(|state|state.payload.as_bytes().len()).sum::<usize>(),
                "actual_owner_payload_bytes":states.iter()
                    .map(|state|state.payload.as_bytes().len()).sum::<usize>()
            }));
        };
        let check_step = |step: &Preview,
                          source: &CurrentPlanSourceV2,
                          phase: &str,
                          report: &mut Value| {
            if let Some(artifact) = &step.artifact {
                assert_eq!(
                    fs::read(
                        fixture
                            .root
                            .path()
                            .join(&artifact.anticipated_reference().path)
                    )
                    .unwrap(),
                    artifact.bytes()
                );
            }
            let probe = StoreCostProbe::start(fixture.root.path());
            let started = Instant::now();
            let operation = OperationAddress::Public(
                OperationKey::from_value(json!({
                    "generation_id":step.request["generation_id"],
                    "operation_epoch":step.request["operation_epoch"],
                    "operation_id":step.request["operation_id"],
                }))
                .unwrap(),
            );
            let actual = source
                .store
                .lookup_current_operation_v2(&source.view.source, &operation)
                .unwrap()
                .expect("real canonical event after qualified acquisition");
            let range = actual
                .event_range()
                .expect("unretired fixture events retain their physical segment range");
            if let Some(expected) = &step.synthetic_range {
                assert_eq!(
                    range, expected,
                    "Store must locate the independently written range"
                );
            }
            assert_eq!(
                range.byte_boundary - range.byte_offset,
                step.event.bytes().len() as u64
            );
            // Read only this Store-verified physical event range. The logical
            // cumulative counter is never used as a segment-local offset.
            let mut segment = fs::File::open(
                fixture
                    .root
                    .path()
                    .join(format!(".keelume/segments-v1/{:020}.jsonl", range.ordinal)),
            )
            .unwrap();
            segment.seek(SeekFrom::Start(range.byte_offset)).unwrap();
            let mut line = vec![0; step.event.bytes().len()];
            segment.read_exact(&mut line).unwrap();
            assert_eq!(line, step.event.bytes());
            assert_eq!(actual.event().sequence, step.after.last_sequence);
            assert_eq!(actual.event().previous_digest, step.before.last_digest);
            assert_eq!(
                &actual.event().event_digest,
                step.event.anticipated_event_digest()
            );
            assert_eq!(actual.event().generation_id, step.after.generation_id);
            assert_eq!(
                actual.event().artifacts,
                step.artifact
                    .iter()
                    .map(|artifact| artifact.anticipated_reference().clone())
                    .collect::<Vec<_>>()
            );
            let payload = actual.payload();
            assert_eq!(
                payload, &step.logical,
                "the complete logical original must survive wire resolution"
            );
            let envelope = CurrentEventEnvelopeV1::from_payload(&actual.event().payload).unwrap();
            assert_eq!(envelope.body, step.body_ref);
            let mut reader = source.store.read_content_v1(&step.body_ref).unwrap();
            let mut body_offset = 0_usize;
            let mut body_matches = true;
            while let Some(chunk) = reader.next_chunk().unwrap() {
                let bytes = chunk.unverified_bytes();
                let end = body_offset.checked_add(bytes.len()).unwrap();
                body_matches &= step.body.as_bytes().get(body_offset..end) == Some(bytes);
                body_offset = end;
            }
            let verified_body = reader.finish().unwrap();
            assert_eq!(verified_body.reference(), &step.body_ref);
            assert!(body_matches);
            assert_eq!(body_offset, step.body.as_bytes().len());
            source
                .store
                .check_resolved_current_event_v1(&source.view.source, &actual)
                .unwrap();
            assert_eq!(payload.after_roots, step.roots);
            assert_eq!(payload.first_result, step.first_result);
            if let Some(artifact) = &step.artifact {
                assert_eq!(
                    &source
                        .store
                        .read_artifact(artifact.anticipated_reference())
                        .unwrap()
                        .reference,
                    artifact.anticipated_reference()
                );
            }
            let exact =
                crate::planning::api::query_operation_json(fixture.roots(), &step.request_bytes)
                    .unwrap();
            assert_eq!(exact.as_json()["outcome"], "exact");
            let receipt = exact.as_json()["receipt"].clone();
            let mut result = receipt.as_object().unwrap().clone();
            // This receipt is compared with an actually acquired event,
            // never constructed from the uncommitted preview.
            assert_eq!(
                result.remove("event").unwrap(),
                json!(EventReceipt::from(actual.event()))
            );
            assert_eq!(Value::Object(result), step.first_result.as_value().clone());
            if review_corrections && !rf_shape {
                let selector = Fixture::bytes(&json!({
                    "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                    "generation_id":step.request["generation_id"],
                    "project_id":step.request["project_id"],
                    "work_package_spec_ref":step.request["candidate_ref"]
                }));
                let after = crate::work_package_spec::live::execute_json(
                    fixture.roots(),
                    "review-packet",
                    &selector,
                )
                .unwrap();
                let visible = after.as_json()["facts"]["packets"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|facts| facts["packet"]["slot"] == step.request["slot"])
                    .unwrap();
                assert_eq!(
                    visible["current_result"]["result"]["result_root"],
                    step.first_result.as_value()["result_root"]
                );
                assert_eq!(
                    visible["current_result"]["conclusion"]["operation_id"],
                    step.request["operation_id"]
                );
            } else if !review_corrections {
                let selector = Fixture::bytes(&json!({
                    "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                    "generation_id":step.request["generation_id"],
                    "project_id":step.request["project_id"],
                    "work_package_id":step.request["candidate"]["work_package_id"]
                }));
                let after =
                    crate::query::current_owner_json(fixture.roots(), "work_package", &selector)
                        .unwrap();
                assert_eq!(
                    after.as_json()["facts"]["candidate"]["candidate"],
                    step.request["candidate"]
                );
            }
            let observed = json!({
                "phase":phase,"kind":if rf_shape {"stored_event_artifact_exact"} else {"stored_event_artifact_exact_and_read_after"},
                "public_read_after_included":!rf_shape,
                "wall_ns":started.elapsed().as_nanos(),"work":probe.snapshot(),
                "receipt":receipt,"event_bytes":step.event.bytes().len(),
                "body_bytes":step.body_ref.byte_length(),"complete_wire_body_logical_match":true,
                "physical_event_range":range,"synthetic_range_checked":step.synthetic_range.is_some(),
                "artifact_bytes":step.artifact.as_ref().map_or(0, |artifact|artifact.bytes().len()),
                "four_owner_states_compared":true
            });
            drop(probe);
            report["observations"]
                .as_array_mut()
                .unwrap()
                .push(observed);
            persist(report);
            receipt
        };

        let mut review_extremes = Vec::<(String, Vec<u8>, Value)>::new();
        if rf_history {
            let journal = directory.join(format!("{kind}-first-requests.jsonl"));
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&journal)
                .unwrap()
                .sync_all()
                .unwrap();
            report["request_journals"]
                .as_array_mut()
                .unwrap()
                .push(json!({"path":journal,"records":0,"bytes":0}));
        }
        for index in 0..(if rf_history {
            1
        } else if review_scale {
            0
        } else {
            2
        }) {
            let (step, next) = preview(
                &owners,
                &head,
                index % work_package_count,
                &previous_review_result,
            );
            record_preparation(&step, &mut report);
            let before = position(&live);
            let saved = public_mutation(
                &step.request_bytes,
                &format!("equivalence_{index}"),
                &mut report,
            );
            live = reopen(&format!("equivalence_{index}_cold"), &mut report);
            check_current(
                &step,
                &next,
                &live,
                &format!("equivalence_{index}_owners"),
                &mut report,
            );
            let receipt = check_step(
                &step,
                &live,
                &format!("equivalence_{index}_check"),
                &mut report,
            );
            assert_eq!(saved["receipt"], receipt);
            if review_corrections && index == 0 {
                review_extremes.push((
                    "earliest".to_owned(),
                    step.request_bytes.clone(),
                    receipt.clone(),
                ));
            }
            assert_coverage(&coverage(), live.view.source.cut());
            record_public_event(&step, &mut report);
            let after = position(&live);
            report["observations"].as_array_mut().unwrap().push(json!({
                "phase":format!("equivalence_{index}_position"),
                "before":before,"after":after
            }));
            if rf_history {
                previous_review_result = step.review_result_root.as_ref().unwrap().clone();
                let observed = report["observations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["phase"] == "equivalence_0")
                    .unwrap();
                report["first_correction"] = json!({
                    "stage":"first_legal_public_correction_complete","cut":step.after,"position":after,
                    "actual":report["actual"],"request_bytes":step.request_bytes.len(),"event_bytes":step.event.bytes().len(),
                    "readable_output_bytes":observed["readable_output_bytes"],"wall_ns":observed["wall_ns"],
                    "production_preparation_wall_ns":step.preparation_ns
                });
                report["first_feedback"] = ng003_named_original(
                    &directory,
                    rf_prefix,
                    "first",
                    &report["first_correction"],
                );
            }
            owners = next;
            head = step.after;
            report["unresolved_request_json"] = json!([]);
            persist(&report);
        }

        let mut successor_index = 0_usize;
        let schedule = if rf_probe {
            vec![("A", 8_usize)]
        } else if review_scale {
            vec![("A", 32_usize), ("B", 480_usize), ("C", 32_usize)]
        } else {
            vec![("A", chunk_events), ("B", chunk_events)]
        };
        let mut scheduled = schedule.into_iter();
        let mut history_chunk = 0_usize;
        let mut observed_rollovers = 0_usize;
        // First-only does not enter generation; it still reaches the shared
        // original mutation Exact and final count/byte reconciliation below.
        while !first_only {
            let (name, chunk_events, target_cut) = if rf_history {
                let Some(target) = history_targets
                    .iter()
                    .copied()
                    .find(|target| head.last_sequence < *target)
                else {
                    break;
                };
                let remaining = target.checked_sub(head.last_sequence).unwrap();
                assert!(
                    remaining >= 2,
                    "reserve a generated event and genuine bridge"
                );
                let mut count = usize::try_from((remaining - 1).min(1024)).unwrap();
                if remaining - count as u64 == 2 {
                    count -= 1;
                }
                assert!(count > 0);
                let name = format!("H{history_chunk:05}");
                history_chunk += 1;
                (name, count, Some(target))
            } else {
                let Some((name, count)) = scheduled.next() else {
                    break;
                };
                (name.to_owned(), count, None)
            };
            if review_scale && name == "B" && observed_rollovers > 0 {
                continue;
            }
            assert!(
                !review_scale || name != "C" || observed_rollovers > 0,
                "bounded pre-rollover chunks did not reach normal rollover; stop expansion"
            );
            if review_scale {
                let journal = directory.join(format!("{kind}-{name}-requests.jsonl"));
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&journal)
                    .unwrap()
                    .sync_all()
                    .unwrap();
                report["request_journals"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"path":journal,"records":0,"bytes":0}));
                report["stage"] = json!(format!("{name}_chunk_start"));
                persist(&report);
            }
            let before = position(&live);
            let indexed_before = coverage();
            assert_coverage(&indexed_before, &head);
            let chunk_start = head.clone();
            let chunk_started = Instant::now();
            let mut preparation_ns = 0_u128;
            let mut request_persist_ns = 0_u128;
            let mut body_publication_ns = 0_u128;
            let mut wire_append_ns = 0_u128;
            let mut synthetic_rotation_ns = 0_u128;
            let mut synthetic_hash_ns = 0_u128;
            let mut synthetic_rotations = 0_u64;
            let mut artifact_write_ns = 0_u128;
            let mut event_bytes = 0_u64;
            let mut body_bytes = 0_u64;
            let mut body_published_chunks = 0_u64;
            let mut body_reused_chunks = 0_u64;
            let mut artifact_bytes = 0_u64;
            let mut last_generated = None;
            let mut generated_work_packages = Vec::new();
            let lease = live.store.acquire_current_writer_v2(&profile).unwrap();
            live.ensure_current().unwrap();
            let synthetic_open_started = Instant::now();
            let mut writer = SyntheticSegmentWriter::open(fixture.root.path(), &chunk_start);
            let synthetic_writer_open_ns = synthetic_open_started.elapsed().as_nanos();
            for index in 0..chunk_events {
                let work_package_index = if review_scale {
                    0
                } else {
                    successor_index % work_package_count
                };
                let (mut generated, next) =
                    preview(&owners, &head, work_package_index, &previous_review_result);
                successor_index += 1;
                if !review_scale {
                    generated_work_packages
                        .push(generated.request[work_package_key]["work_package_id"].clone());
                }
                preparation_ns += u128::from(generated.preparation_ns);
                record_preparation(&generated, &mut report);
                if rf_probe {
                    report["generated_step_costs"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!({
                            "index":index,"production_preparation_wall_ns":generated.preparation_ns,
                            "event_bytes":generated.event.bytes().len(),
                            "body_bytes":generated.body_ref.byte_length(),
                            "artifact_bytes":0
                        }));
                }
                report["stage"] = json!(format!("{name}_generated_write_{index}"));
                // Journal the complete original before its first effect.
                // Clearing the report shortcut never removes journal records.
                request_persist_ns += remember(&generated.request_bytes, &mut report);
                let started = Instant::now();
                let publication = live
                    .store
                    .publish_content_v1(&lease, &generated.body_ref, &mut generated.body.as_bytes())
                    .unwrap();
                body_publication_ns += started.elapsed().as_nanos();
                assert_eq!(publication.reference(), &generated.body_ref);
                body_bytes = body_bytes
                    .checked_add(publication.reference().byte_length())
                    .unwrap();
                body_published_chunks += publication.published_chunks();
                body_reused_chunks += publication.reused_chunks();
                add(
                    &mut report,
                    "generated_body_bytes",
                    publication.reference().byte_length(),
                );
                add(
                    &mut report,
                    "generated_body_published_chunks",
                    publication.published_chunks(),
                );
                add(
                    &mut report,
                    "generated_body_reused_chunks",
                    publication.reused_chunks(),
                );
                let started = Instant::now();
                if let Some(preview) = &generated.artifact {
                    // Genuine public saves created this namespace. Candidate
                    // artifacts are no-clobber; review events have none.
                    let mut artifact = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(
                            fixture
                                .root
                                .path()
                                .join(&preview.anticipated_reference().path),
                        )
                        .unwrap();
                    artifact.write_all(preview.bytes()).unwrap();
                    drop(artifact);
                }
                artifact_write_ns += started.elapsed().as_nanos();
                let previous_ordinal = writer.ordinal;
                let (range, append_ns, rotation_ns, hash_ns) =
                    writer.append(&generated.before, generated.event.bytes());
                generated.synthetic_range = Some(range);
                wire_append_ns += append_ns;
                synthetic_rotation_ns += rotation_ns;
                synthetic_hash_ns += hash_ns;
                synthetic_rotations += u64::from(writer.ordinal != previous_ordinal);
                let generated_event_bytes = generated.event.bytes().len() as u64;
                let generated_artifact_bytes = generated
                    .artifact
                    .as_ref()
                    .map_or(0, |artifact| artifact.bytes().len() as u64);
                event_bytes += generated_event_bytes;
                artifact_bytes += generated_artifact_bytes;
                add(&mut report, "generated_events", 1);
                add(&mut report, "generated_event_bytes", generated_event_bytes);
                add(
                    &mut report,
                    "generated_artifact_bytes",
                    generated_artifact_bytes,
                );
                head = generated.after.clone();
                owners = next;
                if review_scale {
                    previous_review_result = generated.review_result_root.as_ref().unwrap().clone();
                }
                // Dropping the preceding preview avoids retaining every
                // event/artifact packet, as well as every owner-state snapshot.
                last_generated = Some(generated);
                // At least one event advances even above the soft byte bound.
                // Avoid leaving a singleton after this chunk's public bridge.
                if rf_history
                    && event_bytes.checked_add(body_bytes).unwrap() >= 4 * 1024 * 1024
                    && target_cut.unwrap() - head.last_sequence != 2
                {
                    break;
                }
            }
            drop(writer);
            drop(lease);
            let generated = last_generated.expect("nonempty fixed chunk");
            let actual_chunk_events =
                usize::try_from(head.last_sequence - chunk_start.last_sequence).unwrap();
            assert!(actual_chunk_events > 0 && actual_chunk_events <= chunk_events);
            if !rf_history {
                assert_eq!(actual_chunk_events, chunk_events);
            }
            let chunk_events = actual_chunk_events;
            assert_eq!(head.byte_boundary - chunk_start.byte_boundary, event_bytes);
            report["observations"].as_array_mut().unwrap().push(json!({
                "phase":format!("{name}_generated_write"),"kind":"fixture_raw_write",
                "wall_ns":chunk_started.elapsed().as_nanos(),
                "production_preparation_wall_ns":preparation_ns,
                "original_request_persist_wall_ns":request_persist_ns,
                "raw_write_wall_ns":artifact_write_ns + wire_append_ns + synthetic_rotation_ns,
                "synthetic_hash_wall_ns":synthetic_hash_ns,
                "synthetic_writer_open_wall_ns":synthetic_writer_open_ns,
                "synthetic_rotation_wall_ns":synthetic_rotation_ns,
                "synthetic_rotations":synthetic_rotations,
                "synthetic_rotation_is_production_evidence":false,
                "body_publication_wall_ns":body_publication_ns,
                "wire_append_wall_ns":wire_append_ns,
                "artifact_write_wall_ns":artifact_write_ns,
                "generated_events":chunk_events,
                "event_bytes":event_bytes,"body_bytes":body_bytes,
                "body_published_chunks":body_published_chunks,"body_reused_chunks":body_reused_chunks,
                "body_disk_growth_bytes":null,
                "artifact_bytes":artifact_bytes,
                "per_event_app_transaction":false,"crash_guarantee":false
            }));
            persist(&report);
            assert_eq!(
                coverage(),
                indexed_before,
                "raw setup must not write the locator"
            );
            live = reopen(&format!("{name}_generated_cold"), &mut report);
            check_current(
                &generated,
                &owners,
                &live,
                &format!("{name}_generated_owners"),
                &mut report,
            );
            let generated_receipt = check_step(
                &generated,
                &live,
                &format!("{name}_generated_check"),
                &mut report,
            );
            let pending = position(&live);
            assert_eq!(pending["locator_coverage"], indexed_before);
            assert_eq!(
                pending["uncovered_bytes"],
                json!(event_bytes),
                "uncovered range must contain only this chunk, not an older chunk"
            );
            assert_eq!(pending["pointer"], before["pointer"]);
            let work_package_index = if review_scale {
                0
            } else {
                successor_index % work_package_count
            };
            let (bridge, next) =
                preview(&owners, &head, work_package_index, &previous_review_result);
            successor_index += 1;
            if accumulate {
                let expected = if name == "A" {
                    vec![json!(work_packages[0]), json!(work_packages[1])]
                } else {
                    vec![json!(work_packages[1]), json!(work_packages[0])]
                };
                assert_eq!(generated_work_packages, expected);
                assert_eq!(
                    bridge.request["candidate"]["work_package_id"],
                    json!(work_packages[if name == "A" { 0 } else { 1 }])
                );
            }
            record_preparation(&bridge, &mut report);
            let saved = public_mutation(
                &bridge.request_bytes,
                &format!("{name}_bridge"),
                &mut report,
            );
            live = reopen(&format!("{name}_bridge_cold"), &mut report);
            check_current(
                &bridge,
                &next,
                &live,
                &format!("{name}_bridge_owners"),
                &mut report,
            );
            let bridge_receipt =
                check_step(&bridge, &live, &format!("{name}_bridge_check"), &mut report);
            assert_eq!(saved["receipt"], bridge_receipt);
            if review_scale {
                assert_eq!(
                    &bridge_receipt["result_root"],
                    bridge.review_result_root.as_ref().unwrap()
                );
                previous_review_result = bridge.review_result_root.as_ref().unwrap().clone();
                if name == "A" {
                    review_extremes.push((
                        "earliest".to_owned(),
                        bridge.request_bytes.clone(),
                        bridge_receipt.clone(),
                    ));
                }
            }
            if review_corrections
                && (if rf_history {
                    bridge.after.last_sequence == *history_targets.last().unwrap()
                } else {
                    name == (if review_scale { "C" } else { "B" })
                })
            {
                review_extremes.push((
                    "latest".to_owned(),
                    bridge.request_bytes.clone(),
                    bridge_receipt.clone(),
                ));
            }
            assert_coverage(&coverage(), live.view.source.cut());
            record_public_event(&bridge, &mut report);
            let after = position(&live);
            assert_eq!(after["uncovered_bytes"], json!(0));
            let rollover_observed =
                pending["rollover_due"] == true && pending["pointer"] != after["pointer"];
            if rollover_observed {
                observed_rollovers += 1;
            }
            if pending["rollover_due"] == true {
                assert!(rollover_observed, "due bridge must use normal rollover");
                // The normal mutation producer materializes the verified
                // pre-append cut. No provisional owner state creates a base.
                assert_eq!(
                    after["base_anchor"]["sequence"],
                    pending["cut"]["last_sequence"]
                );
                assert_eq!(
                    after["base_anchor"]["event_digest"],
                    pending["cut"]["last_digest"]
                );
                assert_eq!(
                    after["base_anchor"]["byte_boundary"],
                    pending["cut"]["byte_boundary"]
                );
                assert_eq!(after["tail_events"], json!(1));
                assert_eq!(after["tail_bytes"], json!(bridge.event.bytes().len()));
                if !rf_history {
                    assert_eq!(after["rollover_due"], json!(false));
                }
                if require_rollover && !review_scale {
                    assert!(
                        pending["tail_bytes"]
                            .as_u64()
                            .unwrap()
                            .checked_add(pending["tail_body_bytes"].as_u64().unwrap())
                            .unwrap()
                            >= 4 * 1024 * 1024,
                        "this bounded witness must reach the existing byte threshold"
                    );
                    assert!(pending["tail_events"].as_u64().unwrap() < 1024);
                }
            } else {
                assert_eq!(after["pointer"], pending["pointer"]);
            }
            // Retry the complete original generated request through the real
            // public mutation endpoint after the bridge advanced the current.
            let exact = public_mutation(
                &generated.request_bytes,
                &format!("{name}_generated_exact_retry"),
                &mut report,
            );
            assert_eq!(exact["receipt"], generated_receipt);
            assert_eq!(exact["publication"], json!({"status":"historical"}));
            live = reopen(&format!("{name}_exact_cold"), &mut report);
            check_current(
                &bridge,
                &next,
                &live,
                &format!("{name}_exact_owners"),
                &mut report,
            );
            assert_coverage(&coverage(), live.view.source.cut());
            add(&mut report, "public_exact_retries", 1);
            if accumulate && name == "B" {
                for (old_work_package, original, receipt) in &old_drafts {
                    let request: Value = serde_json::from_slice(original).unwrap();
                    let retained = live
                        .view
                        .initialized()
                        .unwrap()
                        .work_package
                        .latest(old_work_package)
                        .unwrap();
                    assert_eq!(json!(retained.candidate()), request["candidate"]);
                    assert_eq!(json!(retained.plan_ref()), request["plan_ref"]);
                    assert_eq!(retained.participant_basis().participants().len(), 1);
                    let exact =
                        crate::planning::api::query_operation_json(fixture.roots(), original)
                            .unwrap();
                    assert_eq!(exact.as_json()["outcome"], "exact");
                    assert_eq!(&exact.as_json()["receipt"], receipt);
                }
                live = reopen("old_draft_originals_exact_cold", &mut report);
                check_current(
                    &bridge,
                    &next,
                    &live,
                    "old_draft_originals_exact_owners",
                    &mut report,
                );
                assert_coverage(&coverage(), live.view.source.cut());
                report["old_draft_original_queries_exact"] = json!(old_drafts.len());
            }
            report["chunks"].as_array_mut().unwrap().push(json!({
                "chunk":name,"before":before,"pending":pending,"after_bridge":after,
                "generated_events":chunk_events,
                "generated_event_bytes":event_bytes,
                "generated_body_bytes":body_bytes,
                "generated_body_published_chunks":body_published_chunks,
                "generated_body_reused_chunks":body_reused_chunks,
                "generated_body_disk_growth_bytes":null,
                "generated_artifact_bytes":artifact_bytes,
                "generated_work_package_ids":generated_work_packages,
                "generated_single_work_package_id":if review_scale {Some(&work_packages[0])} else {None},
                "bridge_work_package_id":bridge.request[work_package_key]["work_package_id"],
                "normal_rollover_exercised":rollover_observed,
                "generated_original_exact_after_bridge":true,
                "generated_original_exact_scope":"last generated request in this chunk",
                "all_historical_prefix_reads_ruled_out":false,
                "retained_storage":count_case.map(|_| ng003_count_retained_storage(&live.store, &head.generation_id))
            }));
            owners = next;
            head = bridge.after;
            report["unresolved_request_json"] = json!([]);
            persist(&report);
            if rf_history && history_targets.contains(&head.last_sequence) {
                let mut metrics = json!({});
                for lane in [
                    "plan_query",
                    "work_package_query",
                    "preparation_context",
                    "review_packet",
                    "operation_exact",
                    "operation_missing",
                ] {
                    report["stage"] = json!(format!("N{}_sample_{lane}", head.last_sequence));
                    persist(&report);
                    let metric = ng003_samples(
                        &fixture,
                        lane,
                        1,
                        true,
                        true,
                        (&bridge.request_bytes, &bridge_receipt),
                        |_| {
                            let input = match lane {
                                "plan_query" => {
                                    json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                                "generation_id":head.generation_id,"project_id":"PROJECT","plan_id":"P"})
                                }
                                "work_package_query" | "preparation_context" => {
                                    json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                                "generation_id":head.generation_id,"project_id":"PROJECT","work_package_id":work_packages[0]})
                                }
                                "review_packet" => {
                                    json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                                "generation_id":head.generation_id,"project_id":"PROJECT","work_package_spec_ref":bridge.request["candidate_ref"]})
                                }
                                "operation_exact" => bridge.request.clone(),
                                "operation_missing" => {
                                    let mut missing = bridge.request.clone();
                                    missing["operation_id"] = json!(fixture.operation());
                                    missing
                                }
                                _ => unreachable!(),
                            };
                            remember(&Fixture::bytes(&input), &mut report);
                            input
                        },
                    );
                    assert_eq!(metric["status"], "measured");
                    assert_eq!(metric["samples_ns"].as_array().unwrap().len(), 1);
                    assert_eq!(metric["errors"], json!([]));
                    assert!(metric["p95_ns"].is_null());
                    metrics[lane] = metric;
                }
                let post_sample = fixture.cut();
                assert_eq!(
                    post_sample.view.source.cut(),
                    &head,
                    "read-only samples must not advance N"
                );
                let target = json!({"stage":"target_cut_complete","cut":head,"position":after,
                    "actual":report["actual"],"sample_events":0,"metrics":metrics,
                    "cumulative_request_journal_bytes":report["request_journal"]["bytes"]});
                let original = ng003_named_original(
                    &directory,
                    rf_prefix,
                    &format!("N{}", head.last_sequence),
                    &target,
                );
                report["target_cuts"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"observation":target,"original":original}));
                report["unresolved_request_json"] = json!([]);
                report["stage"] = json!(format!("N{}_complete", head.last_sequence));
                persist(&report);
            }
        }
        if review_corrections {
            assert_eq!(
                review_extremes.len(),
                if rf_probe || first_only { 1 } else { 2 }
            );
            for (edge, original, receipt) in &review_extremes {
                let exact =
                    public_mutation(original, &format!("review_{edge}_exact_retry"), &mut report);
                assert_eq!(&exact["receipt"], receipt);
                assert_eq!(exact["publication"], json!({"status":"historical"}));
                live = reopen(&format!("review_{edge}_exact_cold"), &mut report);
                let started = Instant::now();
                assert_eq!(live.view.source.cut(), &head);
                let actual = live.view.initialized().unwrap();
                assert_eq!(actual.roots(), owners.roots());
                assert_eq!(
                    actual.owner_states().unwrap(),
                    owners.owner_states().unwrap()
                );
                assert_eq!(&review_invariants(actual), fixed_review.as_ref().unwrap());
                assert_coverage(&coverage(), live.view.source.cut());
                add(&mut report, "full_owner_comparisons", 1);
                add(&mut report, "public_exact_retries", 1);
                report["observations"].as_array_mut().unwrap().push(json!({
                    "phase":format!("review_{edge}_exact_unchanged"),
                    "kind":"historical_exact_without_new_event",
                    "wall_ns":started.elapsed().as_nanos(),
                    "receipt":receipt,"four_owner_states_compared":true,
                    "fixed_review_invariants_unchanged":true
                }));
                report["unresolved_request_json"] = json!([]);
                persist(&report);
            }
            assert_eq!(report["actual"]["generated_artifact_bytes"], json!(0));
            assert_eq!(report["actual"]["public_artifact_bytes"], json!(0));
        }
        report["final_cut"] = json!(head);
        report["final_position"] = position(&live);
        if accumulate {
            let shape = &report["final_position"]["current_shape"];
            assert_eq!(shape["approved_plan_ids"], json!(["P", "Q", "R"]));
            assert_eq!(shape["selected_plan"], json!({"plan_id":"P","revision":3}));
            assert_eq!(shape["work_package_tracks"], json!(4));
            assert_eq!(shape["facts_entries"], json!(3));
            for work_package in &work_packages {
                let row = live
                    .view
                    .initialized()
                    .unwrap()
                    .work_package
                    .latest(work_package)
                    .unwrap();
                assert_eq!(row.reference().revision.get(), 4);
                assert_eq!(row.participant_basis().participants().len(), 4);
            }
        }
        let rollovers = report["chunks"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|chunk| chunk["normal_rollover_exercised"] == true)
            .count();
        report["normal_rollover_count"] = json!(rollovers);
        report["rollover_requirement_met"] = json!(!require_rollover || rollovers > 0);
        if small_history_sampling {
            let first = report["observations"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["phase"] == "equivalence_0")
                .unwrap();
            assert_eq!(first["wall_scope"], "mutation_read_after_pretty");
            assert_eq!(first["read_after_and_pretty_serialization_included"], true);
            assert!(first["readable_output_bytes"].as_u64().unwrap() > 0);
            assert_ne!(first["read_after_result"], Value::Null);
            assert_eq!(first["readable_output_original"], Value::Null);
            for name in ["A", "B"] {
                let phase = format!("{name}_bridge");
                let row = report["observations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["phase"] == phase)
                    .unwrap();
                let chunk = report["chunks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|chunk| chunk["chunk"] == name)
                    .unwrap();
                assert_eq!(row["wall_scope"], "mutation_only");
                assert_eq!(row["read_after_and_pretty_serialization_included"], false);
                for key in [
                    "readable_output_bytes",
                    "readable_output_original",
                    "read_after_result",
                ] {
                    assert_eq!(row[key], Value::Null);
                }
                assert_eq!(
                    row["output"]["receipt"]["event"]["sequence"],
                    chunk["after_bridge"]["cut"]["last_sequence"]
                );
                assert!(!ng003_rf_history_readable_sample(
                    &phase,
                    chunk["after_bridge"]["cut"]["last_sequence"]
                        .as_u64()
                        .unwrap()
                ));
            }
            report["readable_sampling_branch_witness"] = json!({
                "scope":"public_mutation closure only",
                "first_full_sample_observed":true,
                "mutation_only_true_bridges":2,
                "supplemental_check_step_public_read_after":true,
                "rf_retained_original_branch_exercised":false,
                "natural_rollover_observed":rollovers > 0,
                "large_target_cuts_observed":false
            });
        }
        if !review_scale {
            assert_eq!(
                report["actual"]["generated_events"],
                json!(2 * chunk_events)
            );
            assert_eq!(report["actual"]["public_new_work_package_events"], json!(4));
            assert_eq!(
                report["actual"]["public_exact_retries"],
                json!(if review_corrections { 4 } else { 2 })
            );
            assert_eq!(
                report["actual"]["public_save_calls_started"],
                json!(if review_corrections { 0 } else { 6 })
            );
            assert_eq!(
                report["actual"]["public_review_calls_started"],
                json!(if review_corrections { 8 } else { 0 })
            );
            assert_eq!(
                report["actual"]["preview_calls"],
                json!(2 * chunk_events + 4)
            );
        } else if first_only {
            assert_eq!(report["chunks"], json!([]));
            assert_eq!(report["target_cuts"], json!([]));
            assert_eq!(report["first_correction"]["cut"], json!(head));
            for (key, value) in [
                ("generated_events", 0),
                ("generated_event_bytes", 0),
                ("generated_artifact_bytes", 0),
                ("public_new_work_package_events", 1),
                ("public_artifact_bytes", 0),
                ("public_save_calls_started", 0),
                ("public_review_calls_started", 2),
                ("public_exact_retries", 1),
                ("preview_calls", 1),
                ("full_owner_comparisons", 2),
            ] {
                assert_eq!(report["actual"][key], json!(value));
            }
            assert_eq!(
                report["actual"]["public_event_bytes"],
                report["first_correction"]["event_bytes"]
            );
            assert_eq!(report["seed_shape"]["work_package_tracks"], 1);
            assert_eq!(
                report["final_position"]["current_shape"]["work_package_tracks"],
                1
            );
            assert_eq!(report["final_position"]["uncovered_bytes"], 0);
            let journals = report["request_journals"].as_array().unwrap();
            assert_eq!(journals.len(), 1);
            assert_eq!(journals[0]["records"], 2);
            assert_eq!(report["request_journal"]["records"], 2);
            assert_eq!(journals[0]["bytes"], report["request_journal"]["bytes"]);
            assert_eq!(
                fs::metadata(journals[0]["path"].as_str().unwrap())
                    .unwrap()
                    .len(),
                journals[0]["bytes"].as_u64().unwrap()
            );
            if first_small {
                let mut actions = vec!["SavePlan", "Freeze", "ReviewPacket"];
                for _ in 0..4 {
                    actions.extend(["SubmissionPrepare", "ReviewRecord"]);
                }
                actions.extend([
                    "Readiness",
                    "ApprovalPrepare",
                    "ApprovalPrepare",
                    "Approve",
                    "SelectionPrepare",
                    "SelectionPrepare",
                    "Select",
                ]);
                assert_eq!(
                    report["plan_seed_same_cut_consumer_actions"],
                    json!(actions)
                );
                // Verify the actual retained bytes while the fixture is still
                // inside the failure-retaining catch boundary. Never parse a
                // T1000 readable original merely to repeat this small oracle.
                let first = report["observations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["phase"] == "equivalence_0")
                    .unwrap();
                let reference = &first["readable_output_original"];
                let raw = fs::read(reference["path"].as_str().unwrap()).unwrap();
                assert_eq!(json!(raw.len()), reference["bytes"]);
                assert_eq!(
                    reference["digest"],
                    json!(format!("sha256:{:x}", Sha256::digest(&raw)))
                );
                assert_eq!(first["readable_output_bytes"], reference["bytes"]);
                let readable: Value = serde_json::from_slice(&raw).unwrap();
                assert_eq!(readable["mutation"], first["output"]);
                let visible = readable["read_after"]["facts"]["packets"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["packet"]["slot"] == "verification_primary")
                    .unwrap();
                assert_eq!(
                    visible["current_result"]["result"]["result_root"],
                    first["output"]["receipt"]["result_root"]
                );
                assert_eq!(
                    visible["current_result"]["conclusion"]["operation_id"],
                    first["output"]["receipt"]["event"]["operation_id"]
                );
                let journal = fs::read_to_string(journals[0]["path"].as_str().unwrap()).unwrap();
                let rows = journal
                    .lines()
                    .map(|line| serde_json::from_str::<Value>(line).unwrap())
                    .collect::<Vec<_>>();
                assert_eq!(rows.len(), 2);
                assert_eq!(rows[0]["stage"], "equivalence_0");
                assert_eq!(rows[1]["stage"], "review_earliest_exact_retry");
                assert_eq!(rows[0]["request_json"], rows[1]["request_json"]);
                let returns =
                    fs::read_to_string(report["public_outcome_journal"].as_str().unwrap()).unwrap();
                let returns = returns
                    .lines()
                    .map(|line| serde_json::from_str::<Value>(line).unwrap())
                    .collect::<Vec<_>>();
                assert_eq!(returns.len(), 2);
                for (index, row) in returns.iter().enumerate() {
                    assert_eq!(row["phase"], rows[index]["stage"]);
                    assert_eq!(row["error"], Value::Null);
                    assert_eq!(
                        row["request_digest"],
                        json!(format!(
                            "sha256:{:x}",
                            Sha256::digest(
                                rows[index]["request_json"].as_str().unwrap().as_bytes()
                            )
                        ))
                    );
                }
            }
        } else if rf_history {
            let chunks = report["chunks"].as_array().unwrap();
            let generated = chunks
                .iter()
                .map(|row| row["generated_events"].as_u64().unwrap())
                .sum::<u64>();
            let public = chunks.len() as u64 + 1;
            assert_eq!(head.last_sequence, *history_targets.last().unwrap());
            assert_eq!(
                report["target_cuts"].as_array().unwrap().len(),
                history_targets.len()
            );
            for (key, value) in [
                ("generated_events", generated),
                ("public_new_work_package_events", public),
                ("public_exact_retries", chunks.len() as u64 + 2),
                ("public_save_calls_started", 0),
                ("public_review_calls_started", 2 * chunks.len() as u64 + 3),
                ("preview_calls", generated + public),
                ("full_owner_comparisons", 3 * chunks.len() as u64 + 3),
            ] {
                assert_eq!(report["actual"][key], json!(value));
            }
            assert_eq!(report["seed_shape"]["work_package_tracks"], 1);
            assert_eq!(
                report["final_position"]["current_shape"]["work_package_tracks"],
                1
            );
            for row in report["request_journals"].as_array().unwrap() {
                assert_eq!(
                    fs::metadata(row["path"].as_str().unwrap()).unwrap().len(),
                    row["bytes"].as_u64().unwrap()
                );
            }
            let journals = report["request_journals"].as_array().unwrap();
            for key in ["records", "bytes"] {
                assert_eq!(
                    journals
                        .iter()
                        .map(|row| row[key].as_u64().unwrap())
                        .sum::<u64>(),
                    report["request_journal"][key].as_u64().unwrap()
                );
            }
            assert_eq!(
                report["request_journal"]["records"],
                json!(generated + 2 * chunks.len() as u64 + 3 + 6 * history_targets.len() as u64)
            );
        } else {
            let chunks = report["chunks"].as_array().unwrap();
            let generated = chunks
                .iter()
                .map(|row| row["generated_events"].as_u64().unwrap())
                .sum::<u64>();
            let public = chunks.len() as u64;
            assert!(generated <= if rf_probe { 8 } else { 544 });
            let extremes = if rf_probe { 1 } else { 2 };
            assert_eq!(report["actual"]["generated_events"], json!(generated));
            assert_eq!(
                report["actual"]["public_new_work_package_events"],
                json!(public)
            );
            assert_eq!(
                report["actual"]["public_exact_retries"],
                json!(public + extremes)
            );
            assert_eq!(report["actual"]["public_save_calls_started"], json!(0));
            assert_eq!(
                report["actual"]["public_review_calls_started"],
                json!(2 * public + extremes)
            );
            assert_eq!(report["actual"]["preview_calls"], json!(generated + public));
        }
        assert_eq!(
            head.last_sequence - report["seed_cut"]["last_sequence"].as_u64().unwrap(),
            report["actual"]["generated_events"].as_u64().unwrap()
                + report["actual"]["public_new_work_package_events"]
                    .as_u64()
                    .unwrap()
        );
        assert_eq!(
            head.byte_boundary - report["seed_cut"]["byte_boundary"].as_u64().unwrap(),
            report["actual"]["generated_event_bytes"].as_u64().unwrap()
                + report["actual"]["public_event_bytes"].as_u64().unwrap()
        );
        if !review_scale {
            assert_eq!(
                fs::metadata(&request_journal).unwrap().len(),
                report["request_journal"]["bytes"].as_u64().unwrap()
            );
        }
        persist(&report);
        assert!(
            !require_rollover || rollovers > 0,
            "fixed bounded count did not reach natural rollover; retain actual result"
        );
        if rf_probe {
            assert_eq!(report["seed_shape"]["work_package_tracks"], json!(1));
            assert_eq!(
                report["final_position"]["current_shape"]["work_package_tracks"],
                json!(1)
            );
            assert_eq!(report["chunks"].as_array().unwrap().len(), 1);
            assert_eq!(report["generated_step_costs"].as_array().unwrap().len(), 8);
            assert_eq!(report["actual"]["generated_events"], json!(8));
            assert_eq!(report["request_journals"].as_array().unwrap().len(), 1);
            assert_eq!(report["request_journal"]["records"], json!(11));
            let journal = &report["request_journals"][0];
            assert_eq!(journal["records"], json!(11));
            assert_eq!(
                fs::metadata(journal["path"].as_str().unwrap())
                    .unwrap()
                    .len(),
                journal["bytes"].as_u64().unwrap()
            );
            assert_eq!(journal["bytes"], report["request_journal"]["bytes"]);
        }
        if review_scale && !rf_shape {
            assert_eq!(report["seed_shape"]["work_package_tracks"], json!(4));
            assert_eq!(
                report["final_position"]["current_shape"]["work_package_tracks"],
                json!(4)
            );
            report["sample_cut"] = json!(head);
            report["complete_setup_wall_ns"] = json!(fixture.setup_origin.elapsed().as_nanos());
            let journal = directory.join(format!("{kind}-samples-requests.jsonl"));
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&journal)
                .unwrap()
                .sync_all()
                .unwrap();
            report["request_journals"]
                .as_array_mut()
                .unwrap()
                .push(json!({"path":journal,"records":0,"bytes":0}));
            let (original, original_bytes, original_receipt) =
                scale_original_save.as_ref().unwrap();
            let generation = original["generation_id"].clone();
            for lane in NG003_LANES {
                report["stage"] = json!(format!("sample_{lane}"));
                persist(&report);
                let before = fixture.cut().view.source.cut().clone();
                let metric = ng003_samples(
                    &fixture,
                    lane,
                    3,
                    true,
                    false,
                    (original_bytes, original_receipt),
                    |index| {
                        let input = match lane {
                            "plan_query" => json!({
                                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                                "generation_id":generation,"project_id":"PROJECT","plan_id":"P"
                            }),
                            "work_package_query" => json!({
                                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                                "generation_id":generation,"project_id":"PROJECT","work_package_id":work_packages[0]
                            }),
                            "preparation_context" => {
                                fixture.work_package_selector_for(&work_packages[3], false)
                            }
                            "review_packet" => {
                                fixture.work_package_selector_for(&work_packages[0], true)
                            }
                            "work_package_save_readable" | "operation_missing" => {
                                fixture.next_work_package_for(&work_packages[3], false)
                            }
                            "work_package_save_exact" => Value::Null,
                            "operation_exact" => original.clone(),
                            "review_record_readable" | "review_correct_readable" => fixture
                                .prepare_work_package_review(&fixture.review_proposal_for(
                                    &work_packages[index],
                                    "decomposition_primary",
                                    &format!("scale-sample-reviewer-{index}"),
                                    lane == "review_correct_readable",
                                )),
                            _ => unreachable!(),
                        };
                        let bytes = if lane == "work_package_save_exact" {
                            original_bytes.clone()
                        } else {
                            serde_json::to_vec(&input).unwrap()
                        };
                        // Complete original before effect, outside endpoint timing.
                        remember(&bytes, &mut report);
                        input
                    },
                );
                let after = fixture.cut().view.source.cut().clone();
                report["sample_events"] = json!(after.last_sequence - head.last_sequence);
                report["post_sample_cut"] = json!(after);
                report["sample_lanes"].as_array_mut().unwrap().push(json!({
                    "lane":lane,"before":before,"after":after,
                    "new_events":after.last_sequence - before.last_sequence
                }));
                let passed = metric["status"] == "measured"
                    && metric["samples_ns"]
                        .as_array()
                        .is_some_and(|rows| rows.len() == 3)
                    && metric["errors"].as_array().is_some_and(Vec::is_empty);
                report["metrics"][lane] = metric;
                if passed {
                    report["unresolved_request_json"] = json!([]);
                }
                persist(&report);
                assert!(
                    passed,
                    "incomplete scale lane {lane}; do not continue sampling"
                );
            }
            assert_eq!(report["sample_events"], json!(9));
            let journals = report["request_journals"].as_array().unwrap();
            for row in journals {
                assert_eq!(
                    fs::metadata(row["path"].as_str().unwrap()).unwrap().len(),
                    row["bytes"].as_u64().unwrap()
                );
            }
            assert_eq!(
                journals
                    .iter()
                    .map(|row| row["records"].as_u64().unwrap())
                    .sum::<u64>(),
                report["request_journal"]["records"].as_u64().unwrap()
            );
            assert_eq!(
                journals
                    .iter()
                    .map(|row| row["bytes"].as_u64().unwrap())
                    .sum::<u64>(),
                report["request_journal"]["bytes"].as_u64().unwrap()
            );
        }
    }));
    let outcome = outcome.and_then(|()| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some((prefix_target, final_work_packages)) = count_case {
                // All fixed-candidate closures and prefix accounting have finished.
                // Neither their templates nor their fixed-review assertions cross this rebase.
                report["count_transition"] = ng003_rf_count_transition(
                    &mut fixture,
                    &directory,
                    &report,
                    prefix_target + NG003_COUNT_TRANSITION_RESERVE,
                    final_work_packages,
                );
            }
        }))
    });
    if rf_probe {
        report["complete_probe_wall_ns"] = json!(fixture.setup_origin.elapsed().as_nanos());
    }
    report["total_fixture_wall_ns"] = json!(fixture.setup_origin.elapsed().as_nanos());
    report["setup_operations"] = json!(fixture.setup_operations.borrow().clone());
    let setup_operations = fixture.setup_operations.borrow();
    report["setup_journal_cost"] = json!({
        "records":setup_operations.iter()
            .filter(|row|row["operation"]=="setup_request_journal").count(),
        "bytes":setup_operations.iter()
            .filter_map(|row|row["journal_bytes"].as_u64()).sum::<u64>(),
        "wall_ns":setup_operations.iter()
            .filter(|row|row["operation"]=="setup_request_journal")
            .filter_map(|row|row["duration_ns"].as_u64()).sum::<u64>(),
        "scope":"synced test instrumentation; included in setup wall, not product latency"
    });
    drop(setup_operations);
    if let Err(error) = outcome {
        report["fatal_error"] = json!(panic_message(error));
        report["fixture_retained_for_diagnosis"] = json!(true);
        std::mem::forget(fixture);
    } else {
        report["completed"] = json!(true);
        report["stage"] = json!(if first_only {
            "first_feedback_complete"
        } else {
            "complete"
        });
        report["fixture_retained_for_diagnosis"] = json!(false);
        report
            .as_object_mut()
            .unwrap()
            .remove("unresolved_request_json");
    }
    persist(&report);
    if review_scale {
        report["diagnostic_progress_cost"] = json!({
            "written_bytes":diagnostic_bytes.get(),"wall_ns":diagnostic_ns.get(),
            "scope":"append-only observations and bounded progress; excludes original-request sync and this one final aggregate write"
        });
        fs::write(&path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    } else {
        println!("{}", serde_json::to_string(&report).unwrap());
        assert_eq!(
            report["completed"],
            true,
            "generated witness incomplete; see {}",
            path.display()
        );
    }
    report
}

fn ng003_scale(directory: &Path, name: &str, drafts: usize, count: usize, collect: bool) -> Value {
    use crate::test_support::{planning as fixture_data, review as declarations};
    use crate::work_package_spec::live_candidate_contract::Fixture;
    // libtest buffers captured output until a test finishes. Keep a small
    // diagnostic observation outside that buffer so an interrupted run does
    // not erase already completed lanes. This is never an acceptance report.
    let observe = |phase: &str, observation: Value| {
        let progress = json!({
            "schema_version": 1, "kind": "ng003-benchmark-progress",
            "scale_id": name, "drafts": drafts, "samples_per_lane": count,
            "mode": if collect { "collect" } else { "strict" },
            "phase": phase, "observation": observation,
            "diagnostic_only": true, "work_package_acceptance": false,
            "limitation": "The phase may have been interrupted. Only listed completed lanes have results; the full runner report determines completion. Progress writes are outside endpoint timers, but included in setup/whole-process costs."
        });
        fs::write(
            directory.join(format!("ng003-{name}-progress.json")),
            serde_json::to_vec(&progress).unwrap(),
        )
        .expect("write external diagnostic progress");
    };
    observe(
        "setup",
        json!({"in_progress":"public genesis and Plan prerequisites"}),
    );
    let mut plan = declarations::plan_with_work_packages(21, None, Vec::new());
    plan.execution_dependencies.clear();
    plan.selected_frontier = (0..21).map(declarations::work_package_id).collect();
    let fixture = Fixture::with_plan(fixture_data::with_responsibilities(plan));
    let draft_work_package = declarations::work_package_id(20);
    let mut exact = Value::Null;
    let mut exact_bytes = Vec::new();
    let mut exact_receipt = Value::Null;
    for index in 0..drafts {
        observe(
            "setup",
            json!({"drafts_completed":index,"review_work_packages_frozen":0,"in_progress":"public WorkPackage save"}),
        );
        let request = fixture.next_work_package_for(&draft_work_package, false);
        let bytes = Fixture::bytes(&request);
        let saved =
            crate::work_package_spec::live::execute_json(fixture.roots(), "save", &bytes).unwrap();
        if exact.is_null() {
            assert_eq!(saved.as_json()["commit"], "committed");
            assert!(saved.as_json()["receipt"].is_object());
            exact_receipt = saved.as_json()["receipt"].clone();
            exact_bytes = bytes;
            exact = request;
        }
    }
    for index in 0..20 {
        observe(
            "setup",
            json!({"drafts_completed":drafts,"review_work_packages_frozen":index,"in_progress":"public WorkPackage save and freeze"}),
        );
        let work_package = declarations::work_package_id(index);
        fixture
            .work_package("save", &fixture.next_work_package_for(&work_package, false))
            .unwrap();
        fixture
            .work_package(
                "freeze",
                &fixture.next_work_package_for(&work_package, true),
            )
            .unwrap();
    }
    let cut = fixture.cut();
    cut.view.require_settled().unwrap();
    let initial_events = cut.view.source.cut().last_sequence;
    let mut sizes = serde_json::Map::new();
    for state in cut.view.initialized().unwrap().owner_states().unwrap() {
        let key = match state.owner {
            keelume_model::current::profile::CurrentOwner::Bootstrap => "bootstrap",
            keelume_model::current::profile::CurrentOwner::Planning => "planning",
            keelume_model::current::profile::CurrentOwner::Review => "review",
            keelume_model::current::profile::CurrentOwner::WorkPackage => "work_package",
            keelume_model::current::profile::CurrentOwner::Attempt => "attempt",
            keelume_model::current::profile::CurrentOwner::Finding => "finding",
            keelume_model::current::profile::CurrentOwner::Evidence => "evidence",
            keelume_model::current::profile::CurrentOwner::Release => "release",
        };
        sizes.insert(key.into(), json!(state.payload.as_bytes().len()));
    }
    let work_package_count = cut
        .view
        .initialized()
        .unwrap()
        .work_package
        .current_records()
        .count();
    let generation = json!(cut.store.generation_id());
    let ledger_bytes = current_encoded_wire_bytes(fixture.root.path());
    let setup_ns = fixture.setup_origin.elapsed().as_nanos();
    let setup_operations = fixture.setup_operations.borrow().clone();
    drop(cut);
    let setup_observation = json!({
        "initial_events":initial_events,"work_packages":work_package_count,"ledger_bytes":ledger_bytes,
        "setup_ns":setup_ns,"setup_operations":setup_operations,"owner_state_bytes":sizes
    });
    let mut metrics = serde_json::Map::new();
    for lane in NG003_LANES {
        observe(
            "measuring",
            json!({
                "setup":setup_observation,"in_progress_lane":lane,"completed_lanes":metrics
            }),
        );
        let metric = ng003_samples(
            &fixture,
            lane,
            count,
            collect,
            false,
            (&exact_bytes, &exact_receipt),
            |index| match lane {
                "plan_query" => {
                    json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"generation_id":generation,"project_id":"PROJECT","plan_id":"P"})
                }
                "work_package_query" => {
                    json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"generation_id":generation,"project_id":"PROJECT","work_package_id":declarations::work_package_id(0)})
                }
                "preparation_context" => fixture.work_package_selector(false),
                "review_packet" => fixture.work_package_selector(true),
                "work_package_save_readable" => {
                    fixture.next_work_package_for(&draft_work_package, false)
                }
                // This lane uses the retained transport bytes, not a new proposal.
                "work_package_save_exact" => Value::Null,
                "review_record_readable" | "review_correct_readable" => fixture
                    .prepare_work_package_review(&fixture.review_proposal_for(
                        &declarations::work_package_id(index),
                        "decomposition_primary",
                        &format!("benchmark-independent-reviewer-{index}"),
                        lane == "review_correct_readable",
                    )),
                "operation_exact" => exact.clone(),
                "operation_missing" => fixture.next_work_package_for(&draft_work_package, false),
                _ => unreachable!(),
            },
        );
        metrics.insert(lane.into(), metric);
        observe(
            "measuring",
            json!({
                "setup":setup_observation,"in_progress_lane":null,"completed_lanes":metrics
            }),
        );
    }
    let gaps = metrics
        .iter()
        .filter_map(|(lane, metric)| {
            if metric["status"] == "unavailable" {
                Some(format!("{lane}: {}", metric["reason"]))
            } else if metric["errors"]
                .as_array()
                .is_some_and(|rows| !rows.is_empty())
            {
                Some(format!("{lane}: failed public samples; see errors"))
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    observe(
        "scale_complete",
        json!({
            "setup":setup_observation,"in_progress_lane":null,"completed_lanes":metrics,"gaps":gaps
        }),
    );
    json!({"scale_id":name,"fixture_valid":true,"initial_events":initial_events,"work_packages":work_package_count,
    "ledger_bytes":ledger_bytes,"setup_ns":setup_ns,"setup_operations":setup_operations,
    "owner_state_bytes":sizes,"metrics":metrics,"gaps":gaps,
    "limitations":[
        "Scales vary actual candidate history and retained cumulative contributor provenance; they are not identical-current-state or RF equivalent workloads.",
        "Each Plan/WorkPackage query measures the complete public projection, including four-owner cloning and WorkPackage-wide applicability; no active Capsule substitute.",
        "Setup operation timings are one actual approval and one selection, not percentiles; setup includes their preparation and other prerequisite operations.",
        "Record and Correct sample i target the same independently Frozen WorkPackage i without synthetic Findings or forbidden Frozen revision. Preparation is untimed; public read-after-mutation is timed. Lanes run in listed NG003_LANES order.",
        "work_package_save_exact reuses the first Draft save's unchanged original bytes through public save, including writer recheck and historical durability confirmation. Each timed sample checks committed, the complete first receipt and historical publication, then pretty-serializes the response; it performs no fresh binding preparation, new save or read-after.",
        "operation_exact and operation_missing measure read-only operation classification, not mutation execution or its writer/durability-confirmation boundary. They remain separate from work_package_save_exact.",
        "owner_state_bytes are same-cut canonical payload lengths after setup, not RSS or read traffic. WorkPackage Plan-source lists may repeat across head, approval and evolution.",
        "source_acquisitions count cfg(test) release-libtest explicit App current-v2 acquisition entries, excluding Store-internal reacquisition; replayed_events count actual App tail reducer attempts, including repeats/failures. Neither observes production CLI internals.",
        "written_bytes count successful Store write chunks including runtime. observed_store_read_bytes count completed Store read transfers including runtime, not physical I/O or canonical-only bytes. Failed reads may transfer uncounted bytes.",
        "canonical_bytes, root_calculations, git_starts and fsyncs lack complete observers and remain null; these observations do not close AC12/13 or authorize release.",
        "Packet roots retain complete owner algorithms; reduced readable repetition does not imply zero root work.",
        "Attempt, Evidence, lease, active Capsule and historical re-admission work are excluded; no RF superiority claim."
    ]})
}

fn ng003_samples(
    fixture: &crate::work_package_spec::live_candidate_contract::Fixture,
    lane: &str,
    count: usize,
    collect: bool,
    rf_history_read_only: bool,
    original_save: (&[u8], &Value),
    mut prepare: impl FnMut(usize) -> Value,
) -> Value {
    if rf_history_read_only {
        assert!(matches!(
            lane,
            "plan_query"
                | "work_package_query"
                | "preparation_context"
                | "review_packet"
                | "operation_exact"
                | "operation_missing"
        ));
    }
    let mut timings = Vec::new();
    let mut errors = Vec::new();
    let mut outputs = Vec::new();
    let mut acquisitions = Vec::new();
    let mut events = Vec::new();
    let mut written = Vec::new();
    let mut read = Vec::new();
    for index in 0..count {
        let input = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prepare(index)))
        {
            Ok(input) => input,
            Err(error) => {
                return json!({"status":"unavailable","reason":format!("sample {index} preparation failed before endpoint execution: {}", panic_message(error)),
                "completed_samples_ns":timings,"completed_errors":errors});
            }
        };
        let bytes: std::borrow::Cow<'_, [u8]> = if lane == "work_package_save_exact" {
            std::borrow::Cow::Borrowed(original_save.0)
        } else {
            std::borrow::Cow::Owned(serde_json::to_vec(&input).unwrap())
        };
        crate::read_view::acquisition::take_current_diagnostics();
        let io = keelume_store::fsops::StoreIoProbe::start(
            &fixture.root.path().join(".keelume/.runtime"),
        )
        .expect("exclusive synchronous Store observer");
        let started = Instant::now();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let output = match lane {
                "plan_query" => crate::query::current_owner_json(fixture.roots(), "plan", &bytes),
                "work_package_query" => {
                    crate::query::current_owner_json(fixture.roots(), "work_package", &bytes)
                }
                "preparation_context" => crate::work_package_spec::live::execute_json(
                    fixture.roots(),
                    "preparation-context",
                    &bytes,
                ),
                "review_packet" => crate::work_package_spec::live::execute_json(
                    fixture.roots(),
                    "review-packet",
                    &bytes,
                ),
                "work_package_save_readable" | "work_package_save_exact" => {
                    crate::work_package_spec::live::execute_json(fixture.roots(), "save", &bytes)
                }
                "review_record_readable" => crate::work_package_spec::live::execute_json(
                    fixture.roots(),
                    "review-record",
                    &bytes,
                ),
                "review_correct_readable" => crate::work_package_spec::live::execute_json(
                    fixture.roots(),
                    "review-correct",
                    &bytes,
                ),
                "operation_exact" | "operation_missing" => {
                    crate::planning::api::query_operation_json(fixture.roots(), &bytes)
                }
                _ => unreachable!(),
            }
            .map_err(|error| format!("{error:?}"))?;
            if lane == "work_package_save_exact" {
                if output.as_json()["commit"] != "committed" {
                    return Err("original save did not return committed".into());
                }
                if &output.as_json()["receipt"] != original_save.1 {
                    return Err("original save did not preserve its complete first receipt".into());
                }
                if output.as_json()["publication"]["status"] != "historical" {
                    return Err("original save did not return historical publication".into());
                }
            }
            if lane == "operation_exact" && output.as_json()["outcome"] != "exact" {
                return Err("original operation did not return Exact".into());
            }
            if lane == "operation_missing" && output.as_json()["outcome"] != "missing" {
                return Err("unseen operation did not return Missing".into());
            }
            if rf_history_read_only {
                return serde_json::to_vec_pretty(output.as_json())
                    .map_err(|error| error.to_string());
            }
            let readable = match lane {
                "work_package_save_readable" => {
                    let selector = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                        "generation_id":input["generation_id"],"project_id":input["project_id"],"work_package_id":input["candidate"]["work_package_id"]});
                    let after = crate::query::current_owner_json(
                        fixture.roots(),
                        "work_package",
                        &serde_json::to_vec(&selector).unwrap(),
                    )
                    .map_err(|error| format!("read-after-save: {error:?}"))?;
                    if after.as_json()["facts"]["candidate"]["candidate"] != input["candidate"] {
                        return Err(
                            "read-after-save did not expose the exact new WorkPackage declaration"
                                .into(),
                        );
                    }
                    json!({"mutation":output.as_json(),"read_after":after.as_json()})
                }
                "review_record_readable" | "review_correct_readable" => {
                    let selector = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                        "generation_id":input["generation_id"],"project_id":input["project_id"],"work_package_spec_ref":input["candidate_ref"]});
                    let after = crate::work_package_spec::live::execute_json(
                        fixture.roots(),
                        "review-packet",
                        &serde_json::to_vec(&selector).unwrap(),
                    )
                    .map_err(|error| format!("read-after-review: {error:?}"))?;
                    let visible =
                        after.as_json()["facts"]["packets"]
                            .as_array()
                            .and_then(|packets| {
                                packets
                                    .iter()
                                    .find(|facts| facts["packet"]["slot"] == input["slot"])
                            });
                    if visible.is_none_or(|facts| {
                        facts["current_result"]["result"]["result_root"]
                            != output.as_json()["receipt"]["result_root"]
                    }) {
                        return Err(
                            "read-after-review did not expose the exact new review result".into(),
                        );
                    }
                    json!({"mutation":output.as_json(),"read_after":after.as_json()})
                }
                _ => output.as_json().clone(),
            };
            serde_json::to_vec_pretty(&readable).map_err(|error| error.to_string())
        }));
        timings.push(started.elapsed().as_nanos());
        let work = io.snapshot();
        let diagnostic = crate::read_view::acquisition::take_current_diagnostics();
        acquisitions.push(diagnostic.current_v2_acquisitions);
        events.push(diagnostic.current_v2_continued_events);
        written.push(work.written_bytes);
        read.push(work.completed_read_bytes);
        drop(io);
        match outcome {
            Ok(Ok(bytes)) => outputs.push(Some(bytes.len())),
            Ok(Err(cause)) => {
                outputs.push(None);
                errors.push(json!({"index":index,"cause":cause}));
            }
            Err(error) => {
                outputs.push(None);
                errors.push(json!({"index":index,"cause":panic_message(error)}));
            }
        }
    }
    let mut sorted = timings.clone();
    sorted.sort_unstable();
    let rank = |percent: usize| sorted[(count * percent).div_ceil(100) - 1];
    json!({"status":"measured","samples_ns":timings,"p50_ns":rank(50),
        "p95_ns":if collect {None} else {Some(rank(95))},"max_ns":sorted.last(),"errors":errors,"output_bytes":outputs,
        "work":{"source_acquisitions":acquisitions,"replayed_events":events,"root_calculations":null,
            "canonical_bytes":null,"git_starts":null,"written_bytes":written,"fsyncs":null},"observed_store_read_bytes":read})
}

// Exercise the measured Save replay and operation readers on one genuine public
// declaration. Each lane checks its own returned receipt or classification.
#[test]
fn public_benchmark_reopens_original_save_and_distinguishes_unseen_input() {
    use crate::test_support::{planning, review};
    use crate::work_package_spec::live_candidate_contract::Fixture;

    let plan =
        planning::with_responsibilities(review::plan_with_work_packages(1, None, Vec::new()));
    let fixture = Fixture::with_plan(plan);
    let original = fixture.next_work_package(false);
    let bytes = Fixture::bytes(&original);
    let saved = fixture.work_package("save", &original).unwrap();
    assert_eq!(saved["commit"], "committed");
    let receipt = &saved["receipt"];
    assert!(receipt["event"]["sequence"].as_u64().unwrap() > 0);
    let unseen = fixture.next_work_package(false);
    let prefix = current_segment_tip(fixture.root.path());
    for (lane, input) in [
        ("work_package_save_exact", &original),
        ("operation_exact", &original),
        ("operation_missing", &unseen),
    ] {
        let metric = ng003_samples(&fixture, lane, 1, true, false, (&bytes, receipt), |_| {
            input.clone()
        });
        assert_eq!(metric["errors"], json!([]), "{lane}: {metric}");
        assert!(metric["output_bytes"][0].as_u64().unwrap() > 0);
        assert!(metric["samples_ns"][0].as_u64().unwrap() > 0);
        println!(
            "{}",
            json!({"lane":lane,"original_event":receipt["event"],"metric":metric})
        );
    }
    assert_eq!(current_segment_tip(fixture.root.path()), prefix);
}

fn panic_message(error: Box<dyn std::any::Any + Send>) -> String {
    error
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| error.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .unwrap_or_else(|| "non-string panic".to_owned())
}

// Concrete Store-owned probes, scoped to one synchronous App operation. They
// do not observe child CLI processes, Git/metadata I/O, Engine rehashes or RSS.
struct StoreCostProbe {
    io: keelume_store::fsops::StoreIoProbe,
    artifacts: keelume_store::artifact::ArtifactDecodeProbe,
    history: keelume_store::history_index::HistoryReadProbe,
    replay: keelume_store::replay::ReplayCostProbe,
    restores: crate::incremental::RestoreCostProbe,
}

impl StoreCostProbe {
    fn start(root: &Path) -> Self {
        Self {
            io: keelume_store::fsops::StoreIoProbe::start(&root.join(".keelume/.runtime")).unwrap(),
            artifacts: keelume_store::artifact::ArtifactDecodeProbe::start().unwrap(),
            history: keelume_store::history_index::HistoryReadProbe::start().unwrap(),
            replay: keelume_store::replay::ReplayCostProbe::start().unwrap(),
            restores: crate::incremental::RestoreCostProbe::start(),
        }
    }
    fn snapshot(&self) -> Value {
        json!({"store_io":self.io.snapshot(), "artifact_decode":self.artifacts.snapshot(),
            "history":self.history.snapshot(), "replay":self.replay.snapshot(),
            "current_restore_calls":self.restores.snapshot()})
    }
}

fn require_release_environment() {
    assert_eq!(env::consts::OS, "macos", "performance environment OS");
    assert_eq!(
        env::consts::ARCH,
        "aarch64",
        "performance environment architecture"
    );
    let rustc = Command::new(env::var_os("RUSTC").expect("runner supplies verified compiler"))
        .arg("--version")
        .output()
        .expect("run rustc --version");
    assert!(rustc.status.success());
    assert!(
        String::from_utf8_lossy(&rustc.stdout).starts_with("rustc 1.97.1 "),
        "performance environment toolchain"
    );
}

// The runner remains the single owner of build/run location policy. Check the
// original path before canonicalization so a symlink is never erased first.
fn benchmark_run_directory(directory: &Path) -> Result<PathBuf, String> {
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let checked = Command::new("node")
        .args(["--input-type=module", "--eval", BENCHMARK_RUN_DIRECTORY_JS])
        .arg(checkout)
        .arg(directory)
        .output()
        .map_err(|error| format!("run benchmark output verifier: {error}"))?;
    if !checked.status.success() {
        return Err(format!(
            "runner rejected benchmark output: {}",
            String::from_utf8_lossy(&checked.stderr)
        ));
    }
    let directory: PathBuf = serde_json::from_slice(&checked.stdout)
        .map_err(|error| format!("runner output path response: {error}"))?;
    Ok(directory)
}

const BENCHMARK_RUN_DIRECTORY_JS: &str = r#"
import {realpathSync} from 'node:fs';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
const [checkout,directory]=process.argv.slice(1);
const {ROOT,demand,assertRunnerRunPath}=await import(pathToFileURL(join(checkout,'tools/architecture/runner.mjs')));
demand(realpathSync(checkout)===ROOT,'exact workspace required');
assertRunnerRunPath(directory);
const physical=realpathSync(directory);
assertRunnerRunPath(physical);
process.stdout.write(JSON.stringify(physical));
"#;

// The normal benchmark runner supplies its selected, already prepared run leaf.
// Default selection exercises private output; explicit external selection keeps
// its existing meaning. Neither this witness nor the consumer prepares roots.
#[test]
#[ignore = "managed benchmark supplies the selected output directory"]
fn ng008_benchmark_run_directory_witness() {
    let selected = PathBuf::from(
        env::var_os("KEELUME_NG003_BENCHMARK_DIRECTORY")
            .expect("runner supplies its selected output directory"),
    );
    assert_eq!(
        benchmark_run_directory(&selected).expect("selected run directory"),
        fs::canonicalize(&selected).unwrap()
    );
    let external = tempfile::tempdir().expect("external path witness");
    let external_path = fs::canonicalize(external.path()).unwrap();
    assert_eq!(
        benchmark_run_directory(&external_path).expect("external run directory"),
        external_path
    );
    let checkout = fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
    for rejected in [
        checkout.join("src"),
        checkout.join(".keelume-local/runner/build"),
    ] {
        let error = benchmark_run_directory(&rejected).expect_err("non-run checkout output");
        assert!(
            error.contains("not the exact managed private run subtree"),
            "{error}"
        );
    }
    let link = external_path.join("linked-output");
    std::os::unix::fs::symlink(&external_path, &link).unwrap();
    let error = benchmark_run_directory(&link).expect_err("linked output");
    assert!(error.contains("linked or not a directory"), "{error}");
}

fn require_fixed_keelume_binary() -> PathBuf {
    let verifier =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/architecture/installed-binary.mjs");
    // Retain the old missing/relative-input controls against the actual verifier.
    for configured in [None, Some("keelume")] {
        let mut command = Command::new("node");
        command
            .arg(&verifier)
            .arg("verify")
            .env_remove("KEELUME_V01_BIN");
        if let Some(value) = configured {
            command.env("KEELUME_V01_BIN", value);
        }
        assert!(
            !command
                .output()
                .expect("binary negative control")
                .status
                .success()
        );
    }
    let verified = Command::new("node")
        .arg(verifier)
        .arg("verify")
        .output()
        .expect("verify exact installed binary prerequisite");
    assert!(
        verified.status.success(),
        "run node tools/architecture/check.mjs benchmark: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
    let value: Value = serde_json::from_slice(&verified.stdout).expect("verified binary JSON");
    let path = PathBuf::from(value["binary"].as_str().expect("verified binary path"));
    assert_eq!(
        sha256_file(&path),
        format!("sha256:{}", value["digest"].as_str().unwrap())
    );
    path
}

fn sha256_file(path: &Path) -> String {
    let digest = Sha256::digest(fs::read(path).expect("read fixed keelume binary"));
    format!("sha256:{digest:x}")
}

#[test]
fn owned_scale_git_release_and_unique_object_hold() {
    let mut fixture = scale_git_checkout(2);
    let root = fixture.path().to_owned();
    fixture.prepared(&root, &implementation_root(&root));
    let fanouts: BTreeSet<_> = fs::read_dir(root.join(".git/objects"))
        .unwrap()
        .map(|d| d.unwrap().path())
        .collect();
    let mut process = Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["hash-object", "-w", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    process
        .stdin
        .take()
        .unwrap()
        .write_all(b"private unreachable bytes")
        .unwrap();
    let output = process.wait_with_output().unwrap();
    assert!(output.status.success());
    let object = String::from_utf8(output.stdout).unwrap();
    assert!(!fixture.finish());
    let read = Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["cat-file", "blob", object.trim()])
        .output()
        .unwrap();
    assert!(read.status.success());
    assert_eq!(read.stdout, b"private unreachable bytes");
    let (prefix, id) = object.trim().split_at(2);
    let fanout = root.join(".git/objects").join(prefix);
    fs::remove_file(fanout.join(id)).unwrap();
    if !fanouts.contains(&fanout) {
        fs::remove_dir(fanout).unwrap();
    }
    assert!(fixture.finish());
    assert!(!root.exists());
}

fn scale_git_checkout(paths: usize) -> cli_source_fixture::GitFixture {
    let repository = cli_source_fixture::GitFixture::allocate("scale-git-");
    git(repository.path(), &["init", "-q"]);
    git(
        repository.path(),
        &["config", "user.name", "CPB v0.1 Scale"],
    );
    git(
        repository.path(),
        &["config", "user.email", "keelume-v01-scale@example.invalid"],
    );
    fs::write(
        repository.path().join(".gitignore"),
        ".keelume/.runtime/\n/implementation/\n",
    )
    .expect("scale .gitignore");
    fs::write(repository.path().join("README.md"), "# v0.1 scale\n").expect("scale README");
    fs::create_dir_all(repository.path().join("src")).expect("scale source directory");
    fs::write(
        repository.path().join("src/work_package.rs"),
        "pub fn scale() {}\n",
    )
    .expect("scale source");
    for index in 0..paths {
        fs::write(
            repository.path().join(format!("src/input-{index:03}.txt")),
            format!("evidence input {}\n", index % 8),
        )
        .unwrap();
    }
    git(
        repository.path(),
        &["add", ".gitignore", "README.md", "src"],
    );
    git(repository.path(), &["commit", "-q", "-m", "scale base"]);
    git(
        repository.path(),
        &["worktree", "add", "--detach", "implementation", "HEAD"],
    );
    repository
}

// Generate current Plan wire from the retained RF scale dimensions.
// These fresh declarations acquire their own current-product roots.
fn scale_plan(revision: u64, state: &str, work_packages: usize) -> Value {
    let work_package_ids = (1..=work_packages)
        .map(|index| format!("T-{index}"))
        .collect::<Vec<_>>();
    let requirements = work_package_ids
        .iter()
        .enumerate()
        .map(|(index, work_package)| {
            json!({
                "id":format!("R-{}",index + 1),
                "title":format!("Deliver scale WorkPackage {}",index + 1),
                "kind":"behavior",
                "owner_work_package_id":work_package
            })
        })
        .collect::<Vec<_>>();
    let dependencies = work_package_ids
        .windows(2)
        .map(|pair| {
            json!({
                "upstream_work_package_id":pair[0],
                "downstream_work_package_id":pair[1],
                "intent":"Scale chain"
            })
        })
        .collect::<Vec<_>>();
    cli_source_fixture::with_responsibilities(json!({
        "schema_version":1,
        "id":"P",
        "project_id":"V01",
        "revision":revision,
        "state":state,
        "goal":"Compile one thousand WorkPackages",
        "observable_success":["The active query contains the scale graph"],
        "non_goals":["Do not create WorkPackageSpecs"],
        "constraints":["Use a deterministic chain"],
        "assumptions":["The Store is local"],
        "unacceptable_failures":["Do not omit an event"],
        "requirements":requirements,
        "milestones":[{
            "id":"M-1","title":"First milestone","outcome":"The WorkPackage is execution ready",
            "exit_conditions":["WorkPackageSpec is approved"],"work_package_ids":work_package_ids
        }],
        "execution_dependencies":dependencies,
        "selected_frontier":["T-1"],
        "sources":[]
    }))
}

fn implementation_root(root: &Path) -> PathBuf {
    let implementation = root.join("implementation");
    if implementation.is_dir() {
        implementation
    } else {
        root.to_owned()
    }
}

fn keelume_command(keelume_binary: &Path, root: &Path) -> Command {
    let mut command = Command::new(keelume_binary);
    command
        .arg("--project-root")
        .arg(root)
        .arg("--implementation-root")
        .arg(implementation_root(root));
    command
}

// Finite external consumers for unchanged RF 9f835. Export only; execution and
// artifact identity verification remain with the existing cost collector/root.
// These source strings are not compiled RF evidence or a performance result.
#[allow(dead_code)]

// NG006 opt-in collector. Ordinary debug/affected/full tests do not execute it.
// It records observations, never synthesizes a performance or governance PASS.
struct Ng006CostLog {
    path: PathBuf,
    value: Value,
    transport: &'static str,
    binary: PathBuf,
    public_binary: Option<PathBuf>,
    public_mutation: Option<(PathBuf, Ng006PublicChild)>,
    read_repeats: usize,
}
impl Ng006CostLog {
    fn persist(&self) {
        fs::write(&self.path, serde_json::to_vec_pretty(&self.value).unwrap()).unwrap();
    }
    fn observe<T>(
        &mut self,
        root: &Path,
        lane: &str,
        dimensions: Value,
        action: impl FnOnce() -> Result<T, crate::error::AppError>,
    ) -> T {
        crate::read_view::acquisition::take_current_diagnostics();
        crate::mutation::take_current_plan_timings();
        let checks = crate::mutation::observe_current_plan_checks();
        let workset = matches!(lane, "app.attempt.review" | "app.attempt.resume")
            .then(crate::attempt::git_probe::observe_workset_cost);
        let probe = StoreCostProbe::start(root);
        NG006_CLI_BOUNDARY.with(|cell| cell.borrow_mut().clear());
        let started = Instant::now();
        let result = action();
        let wall_ns = started.elapsed().as_nanos();
        // Finish outside the endpoint timer, including on an ordinary Err.
        let workset_cost = workset.map(|observation| observation.finish());
        let sample = json!({
            "lane":lane,"workflow_transport":self.transport,"dimensions":dimensions,"wall_ns":wall_ns,
            "measurement_profile":"instrumented_libtest_or_parent_cli_roundtrip",
            "public_cli_calls":NG006_CLI_BOUNDARY.with(|cell| std::mem::take(&mut *cell.borrow_mut())),
            "error":result.as_ref().err().map(|error| format!("{error:?}")),
            "store_work":if lane.starts_with("cli.") { Value::Null } else { json!(probe.snapshot()) },
            "acquisition_phases":if lane.starts_with("cli.") { Value::Null } else { json!(crate::read_view::acquisition::take_current_diagnostics()) },
            "transaction_phases":if lane.starts_with("cli.") { Value::Null } else { json!(crate::mutation::take_current_plan_timings()) },
            "nested_transaction_checks":if lane.starts_with("cli.") { Value::Null } else { json!(crate::mutation::take_current_plan_check_phases()) },
            "attempt_workset":workset_cost,
            "git_process_count":null,"hash_cpu_ns":null,"physical_io_bytes":null,
            "capture_cpu_ns":null,"rss_bytes":null
        });
        drop(probe);
        drop(checks);
        self.value["samples"].as_array_mut().unwrap().push(sample);
        self.persist();
        result.unwrap()
    }
    fn output(&mut self, output: &Value) {
        self.value["samples"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["output"] = output.clone();
        self.persist();
    }
}

// A transport only: the existing fixture supplies every original request and
// owns all prerequisites. No child creates declarations or infers write rights.
struct Ng006PublicChild {
    child: std::process::Child,
    input: Option<std::process::ChildStdin>,
    output: std::io::BufReader<std::process::ChildStdout>,
}
impl Ng006PublicChild {
    fn open(binary: &Path, config: &Value) -> (Self, Value) {
        let mut child = Command::new(binary)
            .arg(serde_json::to_string(config).unwrap())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn bound production consumer");
        let mut session = Self {
            input: child.stdin.take(),
            output: std::io::BufReader::new(child.stdout.take().unwrap()),
            child,
        };
        let first = session.read();
        (session, first)
    }
    fn read(&mut self) -> Value {
        use std::io::BufRead;
        let mut line = String::new();
        assert!(
            self.output.read_line(&mut line).unwrap() > 0,
            "production consumer ended before a complete response"
        );
        serde_json::from_str(&line).expect("complete consumer JSON line")
    }
    fn call(&mut self, operation: &str, request: Option<&Value>) -> Value {
        // JSONL decoding is transport; the child's public decoder receives
        // these exact request bytes inside its own operation timer.
        let message = json!({"operation":operation,
            "request_json":request.map(|value| serde_json::to_string(value).unwrap())});
        writeln!(self.input.as_mut().unwrap(), "{message}").unwrap();
        self.input.as_mut().unwrap().flush().unwrap();
        self.read()
    }
}
impl Drop for Ng006PublicChild {
    fn drop(&mut self) {
        self.input.take();
        let status = self.child.wait().expect("reap finite public consumer");
        if !std::thread::panicking() {
            assert!(status.success(), "public consumer failed: {status}");
        }
    }
}
fn ng006_public_binding(receipt: &Value) -> (Option<PathBuf>, Value) {
    let Some(path) = env::var_os("KEELUME_NG006_PUBLIC_BUILD") else {
        return (None, Value::Null);
    };
    let path = PathBuf::from(path);
    assert!(path.is_absolute());
    assert_eq!(
        sha256_file(&path),
        format!(
            "sha256:{}",
            env::var("KEELUME_NG006_PUBLIC_BUILD_SHA256").unwrap()
        )
    );
    let record: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(record["kind"], "ng006-public-consumer-build");
    assert_eq!(record["producer_schema"], 1);
    assert_eq!(record["status"], "completed");
    assert_eq!(record["originals_complete"], true);
    assert_eq!(record["source"]["commit"], receipt["source"]["commit"]);
    assert_eq!(record["source"]["digest"], receipt["source"]["digest"]);
    assert_eq!(record["compiler"], receipt["compiler"]);
    assert_eq!(
        record["product_receipt"]["digest"],
        env::var("KEELUME_V01_BUILD_RECEIPT_SHA256").unwrap()
    );
    assert_eq!(record["library_artifact"]["profile"]["test"], false);
    assert_eq!(
        record["library_artifact"]["profile"]["debug_assertions"],
        false
    );
    assert_eq!(record["library_artifact"]["profile"]["opt_level"], "3");
    for original in record["required_originals"].as_array().unwrap() {
        assert_eq!(
            sha256_file(Path::new(original["path"].as_str().unwrap())),
            format!("sha256:{}", original["digest"].as_str().unwrap())
        );
    }
    for library in record["libraries"].as_object().unwrap().values() {
        assert_eq!(
            sha256_file(Path::new(library["path"].as_str().unwrap())),
            format!("sha256:{}", library["digest"].as_str().unwrap())
        );
    }
    let source = Path::new(record["consumer_source"]["path"].as_str().unwrap());
    assert_eq!(
        fs::read(source).unwrap(),
        NG006_PUBLIC_CONSUMER_RS.as_bytes()
    );
    let binary = PathBuf::from(record["binary"]["path"].as_str().unwrap());
    assert!(binary.is_absolute());
    assert_eq!(
        sha256_file(&binary),
        format!("sha256:{}", record["binary"]["digest"].as_str().unwrap())
    );
    (
        Some(binary),
        json!({"report":path,"digest":sha256_file(&path),
        "binding":"Existing producer commands, fixed source/installed receipt, compiler, Cargo release artifact, linked libraries and exact consumer source",
        "performance_acceptance":false}),
    )
}
impl Ng006CostLog {
    fn public_output(&mut self, lane: &str, dimensions: Value, response: Value) -> Value {
        self.value["samples"].as_array_mut().unwrap().push(json!({
            "lane":lane,"workflow_transport":self.transport,"dimensions":dimensions,
            "measurement_profile":"production_public_consumer",
            "wall_ns":response["wall_ns"],"acquisition_ns":response["acquisition_ns"],
            "output_bytes":response["output_bytes"],"boundary":response["boundary"],
            "output":response["output"],"error":response["error"],
            "store_work":null,"acquisition_phases":null,"transaction_phases":null,
            "git_process_count":null,"hash_cpu_ns":null,"physical_io_bytes":null,
            "capture_cpu_ns":null,"rss_bytes":null
        }));
        self.persist();
        assert_eq!(
            response["ok"], true,
            "production consumer failure: {response}"
        );
        response["output"].clone()
    }
    fn public_operation(
        &mut self,
        root: &Path,
        operation: &str,
        mut dimensions: Value,
        request: &Value,
    ) -> Option<Value> {
        // P3 retains its original interruption/recovery path.
        if dimensions["cohort"] == "P3" {
            return None;
        }
        let binary = self.public_binary.clone()?;
        if self
            .public_mutation
            .as_ref()
            .is_some_and(|(bound, _)| bound != root)
        {
            self.public_mutation.take();
        }
        if self.public_mutation.is_none() {
            let config = json!({"canonical_root":root,"implementation_root":implementation_root(root),
                "mode":"mutation"});
            let (child, first) = Ng006PublicChild::open(&binary, &config);
            self.public_output(
                "app.mutation.initial_acquisition",
                json!({"cohort":dimensions["cohort"],"sample":dimensions["sample"],
                    "fixture_id":root,"mode":"mutation"}),
                first,
            );
            self.public_mutation = Some((root.to_owned(), child));
        }
        let response = self
            .public_mutation
            .as_mut()
            .unwrap()
            .1
            .call(operation, Some(request));
        dimensions["fixture_id"] = json!(root);
        dimensions["input"] = request.clone();
        dimensions["scope"] = json!(
            "One normal-release public operation; fixture construction and request formation remain caller overhead"
        );
        Some(self.public_output(&format!("app.{operation}"), dimensions, response))
    }
    fn public_cli_evidence_pair(&mut self, root: &Path, dimensions: Value, input: &Value) {
        // Two fresh CLI calls form one sequential consumer workflow. Keep its
        // complete span; it is not an atomic read and not a sum of endpoint times.
        for repeat in 0..self.read_repeats {
            NG006_CLI_BOUNDARY.with(|cell| cell.borrow_mut().clear());
            let started = Instant::now();
            let current = ng006_cli(&self.binary, root, &["evidence", "current"], None).unwrap();
            let plan = ng006_cli(
                &self.binary,
                root,
                &["evidence", "verification-plan"],
                Some(input),
            )
            .unwrap();
            let output = json!({"current":current,"verification_plan":plan});
            let bytes = serde_json::to_vec(&output).unwrap();
            let wall_ns = started.elapsed().as_nanos();
            let calls = NG006_CLI_BOUNDARY.with(|cell| std::mem::take(&mut *cell.borrow_mut()));
            assert_eq!(calls.len(), 2);
            assert_eq!(
                output["current"]["runs"].as_array().unwrap().len() as u64,
                dimensions["completed_runs"].as_u64().unwrap()
            );
            ng006_assert_satisfied(&output["verification_plan"]);
            let mut dims = dimensions.clone();
            dims["read_repeat"] = json!(repeat);
            self.value["samples"].as_array_mut().unwrap().push(json!({
                "lane":"cli.evidence.current_and_plan_complete","workflow_transport":self.transport,
                "measurement_profile":"production_public_cli_pair","dimensions":dims,
                "wall_ns":wall_ns,"public_cli_calls":calls,"output_bytes":bytes.len(),"output":output,
                "boundary":"sequential current then plan including both complete process captures, caller encoding/decoding and combined serialization; parent persistence excluded; not atomic",
                "rss_bytes":null,"error":null
            }));
            self.persist();
        }
    }
    fn public_reads(
        &mut self,
        root: &Path,
        mode: &str,
        dimensions: Value,
        evidence_request: Option<&Value>,
        context_request: Option<&Value>,
    ) {
        let outputs: &[&str] = if mode == "evidence" {
            &["current", "verification_plan", "current_and_plan"]
        } else {
            &["current_and_plan"]
        };
        for evidence_output in outputs {
            // Each Evidence shape owns its initial acquisition and refresh.
            self.public_reads_selected(
                root,
                mode,
                evidence_output,
                dimensions.clone(),
                evidence_request,
                context_request,
            );
        }
    }

    fn public_reads_selected(
        &mut self,
        root: &Path,
        mode: &str,
        evidence_output: &str,
        mut dimensions: Value,
        evidence_request: Option<&Value>,
        context_request: Option<&Value>,
    ) {
        let Some(binary) = self.public_binary.clone() else {
            return;
        };
        let lane_mode = if mode == "evidence" {
            dimensions["requested_output"] = json!(evidence_output);
            format!("evidence.{evidence_output}")
        } else {
            mode.to_owned()
        };
        let config = json!({"canonical_root":root,"implementation_root":implementation_root(root),
            "mode":mode,"evidence_output":evidence_output,
            "evidence_request":evidence_request,"context_request":context_request});
        let (mut child, first) = Ng006PublicChild::open(&binary, &config);
        let mut original = self.public_output(
            &format!("app.{lane_mode}.production_initial_complete"),
            dimensions.clone(),
            first,
        );
        if mode == "evidence" {
            ng006_assert_evidence_output(&original, evidence_output, &dimensions);
        }
        if mode == "release" {
            ng006_assert_release_ready(&original);
        }
        if mode == "handoff" {
            assert_eq!(
                original["postreview"]["capsule"]["historical_accepted"],
                true
            );
            assert_eq!(original["postreview"]["capsule"]["release_ready"], true);
            assert_eq!(original["postreview"]["write_authorized"], false);
            ng006_assert_satisfied(&original["verification_plan"]);
            ng006_assert_release_ready(&original["release"]);
        }
        let operations: &[&str] = match (mode, evidence_output) {
            ("evidence", "current") => &["evidence.current"],
            ("evidence", "verification_plan") => &["evidence.verification_plan"],
            ("evidence", "current_and_plan") => &["evidence.current_and_plan"],
            ("release", _) => &["release.snapshot"],
            ("handoff", _) => &["handoff"],
            _ => unreachable!(),
        };
        for repeat in 0..self.read_repeats {
            let mut dims = dimensions.clone();
            dims["read_repeat"] = json!(repeat);
            dims["reading"] = json!("before_refresh");
            dims["sampling_limit"] =
                json!("Same retained reading; no fresh-decision or noise claim");
            for operation in operations {
                let response = child.call(operation, None);
                let output = self.public_output(
                    &format!("app.{operation}.production_held"),
                    dims.clone(),
                    response,
                );
                match mode {
                    "evidence" => {
                        ng006_assert_evidence_output(&output, evidence_output, &dimensions);
                        assert_eq!(output, original, "held output changed without refresh");
                    }
                    "release" => ng006_assert_release_ready(&output),
                    "handoff" => {
                        ng006_assert_satisfied(&output["verification_plan"]);
                        ng006_assert_release_ready(&output["release"]);
                        assert_eq!(output["postreview"], original["postreview"]);
                        assert_eq!(output["postreview"]["write_authorized"], false);
                    }
                    _ => unreachable!(),
                }
            }
            if mode == "handoff" {
                self.public_postreview_sections(&mut child, &original["postreview"], dims);
            }
            let response = child.call("refresh", None);
            let mut refreshed_dimensions = dimensions.clone();
            refreshed_dimensions["fixture_id"] = json!(root);
            refreshed_dimensions["read_repeat"] = json!(repeat);
            refreshed_dimensions["fresh_evaluation"] = json!(true);
            let output = self.public_output(
                &format!("app.{lane_mode}.production_refresh_complete"),
                refreshed_dimensions.clone(),
                response,
            );
            match mode {
                "evidence" => ng006_assert_evidence_output(&output, evidence_output, &dimensions),
                "release" => ng006_assert_release_ready(&output),
                "handoff" => {
                    ng006_assert_satisfied(&output["verification_plan"]);
                    ng006_assert_release_ready(&output["release"]);
                    assert_eq!(output["postreview"]["capsule"]["historical_accepted"], true);
                    assert_eq!(output["postreview"]["write_authorized"], false);
                    refreshed_dimensions["reading"] = json!("after_refresh");
                    refreshed_dimensions["fresh_evaluation"] = json!(false);
                    refreshed_dimensions["sampling_limit"] =
                        json!("Projection of the refreshed reading; no additional acquisition");
                    self.public_postreview_sections(
                        &mut child,
                        &output["postreview"],
                        refreshed_dimensions,
                    );
                }
                _ => unreachable!(),
            }
            original = output;
        }
    }

    fn public_postreview_sections(
        &mut self,
        child: &mut Ng006PublicChild,
        handoff: &Value,
        dimensions: Value,
    ) {
        let response = child.call("postreview.overview", None);
        let overview = self.public_output(
            "app.postreview.overview.production_held",
            dimensions.clone(),
            response,
        );
        for field in ["context_digest", "read_prefix", "evaluation_time_ms"] {
            assert_eq!(overview[field], handoff[field]);
        }
        // The held operation accepts selectors only; its own view supplies the digest.
        let request = json!({"selectors":overview["sections_request"]["selectors"]});
        let response = child.call("postreview.sections", Some(&request));
        let sections = self.public_output(
            "app.postreview.sections.production_held",
            dimensions,
            response,
        );
        for field in ["context_digest", "read_prefix", "evaluation_time_ms"] {
            assert_eq!(sections[field], handoff[field]);
        }
        let selectors = request["selectors"].as_array().unwrap();
        let rows = sections["sections"].as_array().unwrap();
        assert_eq!(rows.len(), selectors.len());
        for (row, selector) in rows.iter().zip(selectors) {
            assert_eq!(row["pointer"], *selector);
            assert_eq!(
                &row["value"],
                handoff.pointer(selector.as_str().unwrap()).unwrap()
            );
        }
        assert_eq!(sections["write_authorized"], false);
    }
}

type Ng006Controlled = crate::evidence::controlled_run_contract::ControlledFixture;

fn ng006_cut_value(cut: &crate::planning::service::CurrentPlanSourceV2) -> Value {
    serde_json::to_value(
        keelume_engine::attempt::live::AttemptCurrentCutV1::from_roots(
            cut.view.source.profile(),
            cut.view.source.cut().last_sequence,
            cut.view.source.cut().last_digest.clone().unwrap(),
            &cut.view.initialized().unwrap().roots(),
        )
        .unwrap(),
    )
    .unwrap()
}

fn ng006_input(
    log: &mut Ng006CostLog,
    f: &Ng006Controlled,
    cohort: &str,
    sample: usize,
    name: &str,
    build: impl FnOnce() -> Value,
) -> Value {
    log.observe(f.fixture.root.path(), &format!("fixture.request_inputs.{name}"),
        json!({"cohort":cohort,"sample":sample,
            "scope":"caller input formation, including source/root lookups; outside product endpoint"}), || Ok(build()))
}

thread_local! {
    static NG006_CLI_BOUNDARY: std::cell::RefCell<Vec<Value>> = const { std::cell::RefCell::new(Vec::new()) };
}
fn ng006_cli(
    binary: &Path,
    root: &Path,
    command: &[&str],
    input: Option<&Value>,
) -> Result<Value, crate::error::AppError> {
    let request = input.map(|value| serde_json::to_vec(value).unwrap());
    let mut process = keelume_command(binary, root);
    process.arg("--json").args(command);
    if request.is_some() {
        process.args(["--request", "-"]).stdin(Stdio::piped());
    }
    process.stdout(Stdio::piped()).stderr(Stdio::piped());
    let started = Instant::now();
    let mut child = process.spawn().expect("spawn fixed public CLI");
    if let Some(bytes) = &request {
        child.stdin.take().unwrap().write_all(bytes).unwrap();
    }
    let output = child.wait_with_output().expect("complete CLI capture");
    let public_wall_ns = started.elapsed().as_nanos();
    NG006_CLI_BOUNDARY.with(|cell| cell.borrow_mut().push(json!({
        "wall_ns":public_wall_ns,"stdout_bytes":output.stdout.len(),"stderr_bytes":output.stderr.len(),
        "exit_success":output.status.success(),
        "boundary":"immediately before spawn through complete stdout/stderr and exit; request encoding and parent JSON decoding excluded"
    })));
    let value = serde_json::from_slice::<Value>(&output.stdout).map_err(|error| {
        crate::error::AppError::cli(
            "cost_cli_output",
            format!(
                "{error}; stderr={}",
                String::from_utf8_lossy(&output.stderr)
            ),
        )
    })?;
    if !output.status.success() || value["ok"] != true {
        return Err(crate::error::AppError::cli(
            "cost_cli_failure",
            format!(
                "status={}; output={value}; stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ),
        ));
    }
    Ok(value["data"].clone())
}

fn ng006_finding_mutation(
    log: &mut Ng006CostLog,
    f: &Ng006Controlled,
    cohort: &str,
    sample: usize,
    action: &str,
    request: &Value,
) -> Value {
    let transport = log.transport;
    if transport == "app" {
        if let Some(output) = log.public_operation(
            f.fixture.root.path(),
            &format!("finding.{action}"),
            json!({"cohort":cohort,"sample":sample}),
            request,
        ) {
            return output;
        }
    }
    let binary = log.binary.clone();
    let output = log.observe(
        f.fixture.root.path(),
        &format!("{transport}.finding.{action}"),
        json!({"cohort":cohort,"sample":sample,"input":request}),
        || {
            if transport == "cli" {
                ng006_cli(
                    &binary,
                    f.fixture.root.path(),
                    &["finding", action],
                    Some(request),
                )
            } else if action == "record" {
                crate::finding::api::record_current_json(
                    f.fixture.roots(),
                    &serde_json::to_vec(request).unwrap(),
                )
                .map(|output| output.as_json().clone())
            } else {
                let typed = match action {
                    "link-corrective" => crate::finding::api::FindingActionV1::LinkCorrective,
                    "resolve" => crate::finding::api::FindingActionV1::Resolve,
                    _ => panic!("bounded Finding action"),
                };
                crate::finding::api::FindingRequestV1::from_json_v1(
                    typed,
                    &serde_json::to_vec(request).unwrap(),
                )
                .and_then(|request| crate::finding::api::execute(f.fixture.roots(), request))
                .map(|output| output.as_json().clone())
            }
        },
    );
    log.output(&output);
    output
}

fn ng006_attempt(f: &Ng006Controlled) -> Value {
    let cut = f.fixture.cut();
    let request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "generation_id":cut.store.generation_id(),"project_id":"PROJECT","attempt_id":f.attempt});
    crate::query::current_owner_json(
        f.fixture.roots(),
        "attempt",
        &serde_json::to_vec(&request).unwrap(),
    )
    .unwrap()
    .as_json()["facts"]["record"]
        .clone()
}

fn ng006_review_request(
    f: &Ng006Controlled,
    verdict: &str,
    selector: Option<&Value>,
    disposition: &str,
) -> Value {
    let active = crate::query::QuerySessionV1::open_active(f.fixture.roots())
        .unwrap()
        .execute(QueryRequestV1::read(ReadQueryV1::Active))
        .unwrap();
    let row = active.as_json()["attempts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["record"]["attempt_id"] == json!(f.attempt))
        .unwrap();
    let findings = row["findings"]["applicable"].as_array().unwrap().iter()
        .map(|finding| json!({
            "finding_id":finding["finding_id"],"finding_record_root":finding["record_root"],
            "correction_lineage_root":finding["correction_lineage_root"],"disposition":disposition
        })).collect::<Vec<_>>();
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let record = owners.attempt.record(&f.attempt).unwrap();
    json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"action":"review",
        "project_id":"PROJECT","generation_id":cut.store.generation_id(),
        "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":f.fixture.operation(),
        "attempt_id":f.attempt,"actor_reference":"implementation-reviewer",
        "reviewer_reference":"implementation-reviewer","expected":ng006_cut_value(&cut),
        "expected_record_root":record.root(),"expected_binding_root":record.binding_root(),
        "expected_submission_root":record.submission_record().unwrap().root(),
        "expected_candidate_root":record.fixed_candidate().unwrap().root(),
        "expected_review_basis_root":record.review_basis_root().unwrap().unwrap(),
        "expected_evidence_root":selector.map(|_| owners.evidence.root()),
        "evidence_selector":selector,"verdict":verdict,"findings":findings,
        "statement":"Review the exact controlled cost fixture and its genuine tool evidence"})
}

fn ng006_mutation(
    log: &mut Ng006CostLog,
    f: &Ng006Controlled,
    cohort: &str,
    sample: usize,
    action: &str,
    request: &Value,
) -> Value {
    let transport = log.transport;
    if transport == "app" {
        if let Some(output) = log.public_operation(
            f.fixture.root.path(),
            &format!("attempt.{action}"),
            json!({"cohort":cohort,"sample":sample}),
            request,
        ) {
            return output;
        }
    }
    let binary = log.binary.clone();
    let output = log.observe(
        f.fixture.root.path(),
        &format!("{transport}.attempt.{action}"),
        json!({"cohort":cohort,"sample":sample,"input":request}),
        || {
            if transport == "cli" {
                ng006_cli(
                    &binary,
                    f.fixture.root.path(),
                    &["attempt", action],
                    Some(request),
                )
            } else {
                crate::attempt::mutation::execute_current_json(
                    f.fixture.roots(),
                    action,
                    &serde_json::to_vec(request).unwrap(),
                )
                .map(|output| output.as_json().clone())
            }
        },
    );
    log.output(&output);
    output
}

fn ng006_start_input(
    f: &Ng006Controlled,
    work_package: &WorkPackageId,
    id: &AttemptId,
    actor: &str,
) -> Value {
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"action":"start",
        "project_id":"PROJECT","generation_id":cut.store.generation_id(),
        "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":f.fixture.operation(),
        "attempt_id":id,"work_package_spec_ref":owners.work_package.latest(work_package).unwrap().reference(),
        "actor_reference":actor,"implementer_reference":actor,"expected":ng006_cut_value(&cut),
        "workspace_binding":cut.authority.binding(),"expected_delivery_base":cut.authority.binding().base_commit,
        "continue_from":null,"statement":"Start the finite public cost workload","implementation_successor_from":null})
}

fn ng006_progress_input(f: &Ng006Controlled, action: &str) -> Value {
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let record = owners.attempt.record(&f.attempt).unwrap();
    let mut request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"action":action,
        "project_id":"PROJECT","generation_id":cut.store.generation_id(),
        "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":f.fixture.operation(),
        "attempt_id":f.attempt,"actor_reference":"worker","expected":ng006_cut_value(&cut),
        "expected_record_root":record.root(),"expected_binding_root":record.binding_root(),
        "workspace_binding":cut.authority.binding()});
    if action == "checkpoint" {
        request["summary"] = json!("Retain the complete finite workload contribution");
        request["unfinished_responsibilities"] = json!(["Fresh Evidence and independent review"]);
        request["evidence_limits"] = json!(["Checkpoint does not establish Accepted"]);
        request["contributions"] = json!([]);
    } else {
        assert_eq!(action, "submit");
        request["statement"] = json!("Submit the actual complete fixed candidate");
    }
    request
}

fn ng006_begin(
    log: &mut Ng006CostLog,
    f: &Ng006Controlled,
    cohort: &str,
    sample: usize,
    source: &str,
) {
    let start = ng006_input(log, f, cohort, sample, "start", || {
        ng006_start_input(
            f,
            &crate::test_support::review::work_package_id(0),
            &f.attempt,
            "worker",
        )
    });
    ng006_mutation(log, f, cohort, sample, "start", &start);
    let began = Instant::now();
    fs::write(
        f.fixture.root.path().join("src/work_package-0.rs"),
        source.as_bytes(),
    )
    .unwrap();
    git(
        f.fixture.root.path(),
        &["add", "--", "src/work_package-0.rs"],
    );
    git(
        f.fixture.root.path(),
        &["commit", "-qm", "Implement the finite measured workload"],
    );
    log.value["setup"].as_array_mut().unwrap().push(json!({
        "cohort":cohort,"sample":sample,"transport":log.transport,
        "phase":"initial_product_edit_and_git_commit","wall_ns":began.elapsed().as_nanos(),
        "git_commands":2
    }));
    for action in ["checkpoint", "submit"] {
        let input = ng006_input(log, f, cohort, sample, action, || {
            ng006_progress_input(f, action)
        });
        ng006_mutation(log, f, cohort, sample, action, &input);
    }
    assert_eq!(
        ng006_attempt(f)["state"],
        json!(keelume_model::AttemptState::ReviewPending)
    );
}

fn ng006_record_finding_input(f: &Ng006Controlled, id: &str, category: &str) -> Value {
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let record = owners.attempt.record(&f.attempt).unwrap();
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, record.work_package_id())
        .unwrap()
        .unwrap();
    json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "generation_id":cut.store.generation_id(),"project_id":"PROJECT",
        "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":f.fixture.operation(),
        "actor_reference":"implementation-reviewer","work_package_id":record.work_package_id(),"finding_id":id,
        "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
        "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
        "work_package_qualification_root":qualified.qualification_root(),
        "origin":{"attempt_id":f.attempt,"attempt_record_root":record.root(),
            "binding_root":record.binding_root(),"candidate_root":record.fixed_candidate().unwrap().root()},
        "origin_role":"reviewer","category":category,
        "acceptance_ids":if category == "current_ac_blocker" { json!(["AC-1"]) } else { json!([]) },
        "source_reference":"fixture://ng006-finite-review",
        "source_excerpt":"A separate synthetic nonblocking review observation.",
        "source_digest":null,"summary":"Preserve the reported review observation and exact origin"})
}

fn ng006_l1_cr_resume(log: &mut Ng006CostLog, sample: usize) {
    let setup = Instant::now();
    let mut f = Ng006Controlled::unsubmitted_contract("// implemented\n", 4, 1, 1);
    f.fixture.root.disable_cleanup(true);
    f.execution.disable_cleanup(true);
    let setup_ns = setup.elapsed().as_nanos();
    log.value["setup"].as_array_mut().unwrap().push(json!({
        "cohort":"L1-CR-resume","sample":sample,"transport":log.transport,
        "phase":"public_plan_work_package_and_committed_tools","wall_ns":setup_ns
    }));
    log.value["fixtures"].as_array_mut().unwrap().push(json!({
        "cohort":"L1-CR-resume","sample":sample,"transport":log.transport,
        "canonical_root":f.fixture.root.path(),"raw_root":f.execution.path(),"work_packages":1,
        "retained":true,"completed":false,"claim":"independent nonblocking ChangesRequested/resume fixture"
    }));
    log.persist();
    let workload = Instant::now();
    ng006_begin(log, &f, "L1-CR-resume", sample, "// implemented\n");
    let before = ng006_attempt(&f);
    let head =
        crate::test_support::planning::git_text(f.fixture.root.path(), &["rev-parse", "HEAD"]);
    let finding = ng006_input(
        log,
        &f,
        "L1-CR-resume",
        sample,
        "nonblocking_finding",
        || ng006_record_finding_input(&f, "F-CR-MINOR", "edge_case"),
    );
    ng006_finding_mutation(log, &f, "L1-CR-resume", sample, "record", &finding);
    let selector = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "generation_id":f.fixture.cut().store.generation_id(),"project_id":"PROJECT","finding_id":"F-CR-MINOR"});
    let actual = crate::query::current_owner_json(
        f.fixture.roots(),
        "finding",
        &serde_json::to_vec(&selector).unwrap(),
    )
    .unwrap();
    assert_eq!(actual.as_json()["facts"]["finding"]["severity"], "minor");
    assert_eq!(actual.as_json()["facts"]["finding"]["impact"], "none");
    let cr = ng006_input(log, &f, "L1-CR-resume", sample, "changes_requested", || {
        ng006_review_request(&f, "changes_requested", None, "open")
    });
    ng006_mutation(log, &f, "L1-CR-resume", sample, "review", &cr);
    let changed = ng006_attempt(&f);
    assert_eq!(
        changed["state"],
        json!(keelume_model::AttemptState::ChangesRequested)
    );
    assert_eq!(changed["submission"], before["submission"]);
    let resume = ng006_input(log, &f, "L1-CR-resume", sample, "resume", || {
        let cut = f.fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let record = owners.attempt.record(&f.attempt).unwrap();
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"action":"resume",
            "project_id":"PROJECT","generation_id":cut.store.generation_id(),
            "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":f.fixture.operation(),
            "attempt_id":f.attempt,"actor_reference":"worker","expected":ng006_cut_value(&cut),
            "expected_record_root":record.root(),"expected_binding_root":record.binding_root(),
            "expected_review_root":changed["active_review"]["root"],
            "statement":"The same implementer resumes the exact nonblocking review"})
    });
    ng006_mutation(log, &f, "L1-CR-resume", sample, "resume", &resume);
    let resumed = ng006_attempt(&f);
    assert_eq!(
        resumed["state"],
        json!(keelume_model::AttemptState::InProgress)
    );
    assert_eq!(resumed["delivery_base"], before["delivery_base"]);
    assert_eq!(
        head,
        crate::test_support::planning::git_text(f.fixture.root.path(), &["rev-parse", "HEAD"])
    );
    assert!(
        crate::test_support::planning::git_text(
            f.fixture.root.path(),
            &["status", "--porcelain", "--", "src", "fixtures"]
        )
        .is_empty()
    );
    assert!(!f.execution.path().join("native.launches").exists());
    assert!(!f.execution.path().join("adapter.launches").exists());
    let aligned_mutation_workflow_ns = workload.elapsed().as_nanos();
    log.public_mutation.take();
    log.value["workflows"].as_array_mut().unwrap().push(json!({
        "cohort":"L1-CR-resume","sample":sample,"transport":log.transport,
        "setup_ns":setup_ns,"complete_workload_ns":aligned_mutation_workflow_ns,
        "workflow_scope_version":2,
        "aligned_mutation_workflow_ns":aligned_mutation_workflow_ns,
        "aligned_mutation_workflow_boundary":"before_initial_start_input_through_terminal_state_assertion",
        "aligned_mutation_workflow_end":"in_progress",
        "aligned_mutation_workflow_execution":if log.transport == "cli" {"production_cli"}
            else if log.public_binary.is_some() {"production_public_consumer"}
            else {"instrumented_diagnostic_only"},
        "aligned_mutation_workflow_scope":"Initial Start through nonblocking Finding, ChangesRequested and Resume with state/Git assertions; includes caller input formation and logging; excludes teardown",
        "aligned_mutation_workflow_comparison":"common_outcome_only; source preparation and child lifetimes remain separately observable",
        "complete_fixture_ns":setup.elapsed().as_nanos(),
        "complete_fixture_scope":"Constructor through resumed-state assertions and production child shutdown",
        "scope":"Start through resume, input acquisition, product edit/Git, assertions and logging included; prerequisites separately reported"
    }));
    log.value["fixtures"]
        .as_array_mut()
        .unwrap()
        .last_mut()
        .unwrap()["completed"] = json!(true);
    log.persist();
}

// A legal F1 chain on the current Approved WorkPackage. No run is launched until the
// corrected candidate is submitted, and none is launched after Accepted.
fn ng006_correct_for_finding(log: &mut Ng006CostLog, f: &mut Ng006Controlled, sample: usize) {
    let first = ng006_attempt(f);
    let finding = ng006_input(log, f, "F1", sample, "finding_record", || {
        let cut = f.fixture.cut();
        let owners = cut.view.initialized().unwrap();
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "generation_id":cut.store.generation_id(),"project_id":"PROJECT",
            "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":f.fixture.operation(),
            "actor_reference":"implementation-reviewer","work_package_id":first["work_package_id"],"finding_id":"F-COST",
            "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
            "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
            "work_package_qualification_root":first["binding"]["work_package_source"]["qualification_root"],
            "origin":{"attempt_id":f.attempt,"attempt_record_root":first["record_root"],
                "binding_root":first["binding"]["root"],"candidate_root":first["candidate"]["root"]},
            "origin_role":"reviewer","category":"current_ac_blocker","acceptance_ids":["AC-1"],
            "source_reference":"fixture://ng006-cost-correction",
            "source_excerpt":"The submitted source does not yet contain the corrected behavior.",
            "source_digest":null,"summary":"Deliver the corrected source before acceptance"})
    });
    ng006_finding_mutation(log, f, "F1", sample, "record", &finding);
    // CurrentAttempt Findings can be formally linked to this same Approved
    // WorkPackage only after the original Attempt is genuinely Aborted. ReviewPending
    // requires the public canonical-only recovery route. Start then explicitly
    // continues that exact record; it cannot erase its baseline.
    let recovery = ng006_input(log, f, "F1", sample, "recover", || {
        let cut = f.fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let record = owners.attempt.record(&f.attempt).unwrap();
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"action":"abort",
            "project_id":"PROJECT","generation_id":cut.store.generation_id(),
            "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":f.fixture.operation(),
            "attempt_id":f.attempt,"actor_reference":"worker","expected":ng006_cut_value(&cut),
            "expected_record_root":record.root(),"mode":"canonical_only_recovery",
            "reason":"Continue through the formally linked corrective WorkPackage"})
    });
    ng006_mutation(log, f, "F1", sample, "recover", &recovery);
    let link = ng006_input(log, f, "F1", sample, "link_corrective", || {
        let cut = f.fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let record = owners.attempt.record(&f.attempt).unwrap();
        let finding_id = keelume_model::FindingId::new("F-COST").unwrap();
        let qualified = owners
            .work_package
            .qualified_approval(&owners.planning, record.work_package_id())
            .unwrap()
            .unwrap();
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "project_id":"PROJECT","generation_id":cut.store.generation_id(),
            "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":f.fixture.operation(),
            "actor_reference":"implementation-reviewer","work_package_id":record.work_package_id(),"finding_id":finding_id,
            "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
            "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
            "expected_record_root":owners.finding.version_root(&finding_id).unwrap(),
            "work_package_qualification_root":qualified.qualification_root(),
            "action":{"kind":"link_work_package","work_package_spec_ref":qualified.approved_ref()},
            "note":"Link the current Approved corrective WorkPackage after the original Attempt abort",
            "confirmation":null})
    });
    ng006_finding_mutation(log, f, "F1", sample, "link-corrective", &link);
    let linked_selector = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "generation_id":f.fixture.cut().store.generation_id(),"project_id":"PROJECT","finding_id":"F-COST"});
    let linked = crate::query::current_owner_json(
        f.fixture.roots(),
        "finding",
        &serde_json::to_vec(&linked_selector).unwrap(),
    )
    .unwrap();
    assert_eq!(
        linked.as_json()["facts"]["finding"]["corrective_work_package_spec_ref"],
        link["action"]["work_package_spec_ref"]
    );
    let successor = AttemptId::new("EVIDENCE-CORRECTION").unwrap();
    let start = ng006_input(log, f, "F1", sample, "corrective_start", || {
        let cut = f.fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let previous = owners.attempt.record(&f.attempt).unwrap();
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"action":"start",
            "project_id":"PROJECT","generation_id":cut.store.generation_id(),
            "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":f.fixture.operation(),
            "attempt_id":successor,"work_package_spec_ref":previous.work_package_spec_ref(),
            "actor_reference":"worker","implementer_reference":"worker","expected":ng006_cut_value(&cut),
            "workspace_binding":cut.authority.binding(),"expected_delivery_base":first["delivery_base"],
            "continue_from":{"predecessor_id":previous.id(),"predecessor_record_root":previous.root()},
            "statement":"Continue the exact aborted lineage for the formally linked correction","implementation_successor_from":null})
    });
    ng006_mutation(log, f, "F1", sample, "start", &start);
    f.attempt = successor;
    let started = Instant::now();
    fs::write(
        f.fixture.root.path().join("src/work_package-0.rs"),
        b"// corrected\n",
    )
    .unwrap();
    git(
        f.fixture.root.path(),
        &["add", "--", "src/work_package-0.rs"],
    );
    git(
        f.fixture.root.path(),
        &["commit", "-qm", "Correct the cost fixture behavior"],
    );
    log.value["setup"].as_array_mut().unwrap().push(json!({
        "cohort":"F1","sample":sample,"phase":"correction_file_and_git_commit",
        "wall_ns":started.elapsed().as_nanos(),"git_commands":2
    }));
    // Checkpoint preserves the same implementer and explicit unfinished work.
    for action in ["checkpoint", "submit"] {
        let request = ng006_input(log, f, "F1", sample, action, || {
            ng006_progress_input(f, action)
        });
        ng006_mutation(log, f, "F1", sample, action, &request);
    }
    let second = ng006_attempt(f);
    assert_eq!(second["delivery_base"], first["delivery_base"]);
    assert_ne!(second["candidate"], first["candidate"]);
    assert_eq!(
        second["state"],
        json!(keelume_model::AttemptState::ReviewPending)
    );
}

fn ng006_resolve(log: &mut Ng006CostLog, f: &Ng006Controlled, sample: usize) {
    let request = ng006_input(log, f, "F1", sample, "resolve", || {
        let cut = f.fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let record = owners.attempt.record(&f.attempt).unwrap();
        let finding_id = keelume_model::FindingId::new("F-COST").unwrap();
        let qualified = owners
            .work_package
            .qualified_approval(&owners.planning, record.work_package_id())
            .unwrap()
            .unwrap();
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "generation_id":cut.store.generation_id(),"project_id":"PROJECT",
            "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":f.fixture.operation(),
            "actor_reference":"implementation-reviewer","work_package_id":record.work_package_id(),"finding_id":finding_id,
            "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
            "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
            "expected_record_root":owners.finding.version_root(&finding_id).unwrap(),
            "work_package_qualification_root":qualified.qualification_root(),
            "action":{"kind":"resolve_accepted","attempt_id":f.attempt},
            "note":"Resolve from the exact accepted candidate and resolved review disposition",
            "confirmation":null})
    });
    ng006_finding_mutation(log, f, "F1", sample, "resolve", &request);
    let selector = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "generation_id":f.fixture.cut().store.generation_id(),"project_id":"PROJECT","finding_id":"F-COST"});
    let current = crate::query::current_owner_json(
        f.fixture.roots(),
        "finding",
        &serde_json::to_vec(&selector).unwrap(),
    )
    .unwrap();
    assert_eq!(current.as_json()["facts"]["finding"]["state"], "resolved");
}

fn ng006_read_preparation_input(f: &Ng006Controlled, name: &str) -> Value {
    json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "kind":"evidence_run_preparation","actor_reference":"worker","attempt_id":f.attempt,
        "operation_id":f.fixture.operation(),"manifest_path":"fixtures/manifest.json",
        "selected_verification_ids":["V-A","V-B"],"raw_output_directory":f.execution.path().join(name)})
}

// Literal oracles are independent of the fixture's profile declarations.
fn ng006_assert_manifest_profile(manifest: &Value, h1: bool) {
    let rows = manifest["verifications"].as_array().unwrap();
    let actual = rows
        .iter()
        .map(|row| {
            json!({
                "verification_id":row["verification_id"],"class":row["class"],
                "test_ids":row["test_ids"],"prerequisites":row["prerequisites"]
            })
        })
        .collect::<Vec<_>>();
    let expected = if h1 {
        json!([
            {"verification_id":"V-A","class":"targeted","test_ids":["native-V-A"],"prerequisites":[]},
            {"verification_id":"V-B","class":"runtime","test_ids":["native-V-B"],"prerequisites":["V-A"]}
        ])
    } else {
        json!([
            {"verification_id":"V-A","class":"targeted","test_ids":["native-V-A"],"prerequisites":[]},
            {"verification_id":"V-B","class":"targeted","test_ids":["native-V-B"],"prerequisites":[]}
        ])
    };
    assert_eq!(json!(actual), expected);
}
fn ng006_assert_evidence_output(output: &Value, selection: &str, dimensions: &Value) {
    let (current, plan) = match selection {
        "current" => (Some(output), None),
        "verification_plan" => (None, Some(output)),
        "current_and_plan" => (Some(&output["current"]), Some(&output["verification_plan"])),
        _ => panic!("unsupported Evidence output"),
    };
    if let Some(current) = current {
        assert_eq!(
            current["runs"].as_array().unwrap().len() as u64,
            dimensions["completed_runs"].as_u64().unwrap()
        );
    }
    if let Some(plan) = plan {
        ng006_assert_satisfied(plan);
    }
}

fn ng006_assert_satisfied(plan: &Value) {
    let facts = &plan["current_facts"];
    assert_eq!(facts["satisfied"], true);
    let rows = facts["obligations"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for (row, id) in rows.iter().zip(["V-A", "V-B"]) {
        assert_eq!(row["verification_id"], id);
        assert_eq!(row["status"], "satisfied");
        assert_eq!(row["satisfied"], true);
        assert_eq!(row["missing_prerequisites"], json!([]));
        assert_eq!(row["reasons"], json!([]));
        assert!(!row["selected_run"].is_null());
    }
}
fn ng006_assert_release_ready(snapshot: &Value) {
    assert_eq!(snapshot["basis"]["ready"], true);
    assert_eq!(snapshot["basis"]["finding_release_allowed"], true);
    let work_packages = snapshot["basis"]["work_packages"].as_array().unwrap();
    assert_eq!(work_packages.len(), 1);
    assert_eq!(work_packages[0]["ready"], true);
    assert_eq!(work_packages[0]["block_reasons"], json!([]));
    assert!(!work_packages[0]["accepted"].is_null());
    let rows = work_packages[0]["verifications"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for (row, id) in rows.iter().zip(["V-A", "V-B"]) {
        assert_eq!(row["verification_id"], id);
        assert_eq!(row["status"], "satisfied");
        assert_eq!(row["satisfied"], true);
    }
    let requirements = snapshot["basis"]["requirements"].as_array().unwrap();
    assert_eq!(requirements.len(), 1);
    assert_eq!(requirements[0]["ready"], true);
    assert_eq!(requirements[0]["verification_ids"], json!(["V-A", "V-B"]));
}

fn ng006_evidence_reads(
    log: &mut Ng006CostLog,
    f: &Ng006Controlled,
    cohort: &str,
    sample: usize,
    paths: usize,
    runs: usize,
) {
    use crate::evidence::run;
    use crate::read_view::{ControlledEvidenceReadDemandV1, EvidenceRunPreparationV1};
    let root = f.fixture.root.path();
    let input = ng006_input(log, f, cohort, sample, "evidence_read", || {
        ng006_read_preparation_input(f, "never-executed-read")
    });
    let dimensions = json!({"cohort":cohort,"sample":sample,"read_paths":paths,"completed_runs":runs,
        "logical_observations":runs * 2,"encoded_ledger_bytes":current_encoded_wire_bytes(root)});
    let binary = log.binary.clone();
    for transport in ["app", "cli"] {
        let current = log.observe(
            root,
            &format!("{transport}.evidence.fresh_current"),
            dimensions.clone(),
            || {
                if transport == "app" {
                    run::current(f.fixture.roots()).map(|output| output.as_json().clone())
                } else {
                    ng006_cli(&binary, root, &["evidence", "current"], None)
                }
            },
        );
        assert_eq!(current["runs"].as_array().unwrap().len(), runs);
        log.output(&current);
        let plan = log.observe(
            root,
            &format!("{transport}.evidence.fresh_verification_plan"),
            dimensions.clone(),
            || {
                if transport == "app" {
                    run::prepare(f.fixture.roots(), &serde_json::to_vec(&input).unwrap())
                        .map(|output| output.as_json().clone())
                } else {
                    ng006_cli(
                        &binary,
                        root,
                        &["evidence", "verification-plan"],
                        Some(&input),
                    )
                }
            },
        );
        ng006_assert_satisfied(&plan);
        log.output(&plan);
    }
    let demand = BatchReadDemand {
        controlled_evidence: Some(ControlledEvidenceReadDemandV1 {
            current: true,
            verification_plan: Some(
                EvidenceRunPreparationV1::from_json_v1(&serde_json::to_vec(&input).unwrap())
                    .unwrap(),
            ),
        }),
        ..Default::default()
    };
    let mut app = log.observe(
        root,
        "app.evidence.initial_acquisition",
        dimensions.clone(),
        || Application::open(f.fixture.roots(), demand),
    );
    let held = app.read_view();
    let evidence = held.batch().controlled_evidence().unwrap();
    let current = log.observe(
        root,
        "app.evidence.held_current",
        dimensions.clone(),
        || Ok(evidence.current().unwrap()),
    );
    log.output(current);
    let prepared = log.observe(
        root,
        "app.evidence.held_verification_plan",
        dimensions.clone(),
        || Ok(evidence.verification_plan().unwrap()),
    );
    log.output(prepared);
    ng006_assert_satisfied(prepared);
    assert_eq!(current["runs"].as_array().unwrap().len(), runs);
    let refreshed = log.observe(root, "app.evidence.explicit_refresh", dimensions, || {
        app.refresh(&held)
    });
    ng006_assert_satisfied(
        refreshed
            .batch()
            .controlled_evidence()
            .unwrap()
            .verification_plan()
            .unwrap(),
    );
    assert_eq!(
        held.batch()
            .controlled_evidence()
            .unwrap()
            .verification_plan()
            .unwrap(),
        prepared
    );
    assert!(!f.execution.path().join("never-executed-read").exists());
    log.public_cli_evidence_pair(
        root,
        json!({"cohort":cohort,"sample":sample,"fixture_id":root,"read_stage":"terminal",
            "completed_runs":runs,"logical_observations":runs * 2,"read_paths":paths}),
        &input,
    );
    log.public_reads(
        root,
        "evidence",
        json!({"cohort":cohort,"sample":sample,"fixture_id":root,"read_stage":"terminal",
            "completed_runs":runs,"logical_observations":runs * 2,"read_paths":paths}),
        Some(&input),
        None,
    );
}

fn ng006_run_evidence(
    log: &mut Ng006CostLog,
    f: &Ng006Controlled,
    cohort: &str,
    sample: usize,
    paths: usize,
    runs: usize,
) -> Value {
    use crate::evidence::run::{self, EvidenceRunCancellation, VerificationRunRequestV1};
    let fixed_candidate = ng006_attempt(f)["candidate"].clone();
    let binary = log.binary.clone();
    let transport = log.transport;
    let root = f.fixture.root.path();
    let mut selector = Value::Null;
    for ordinal in 0..runs {
        let request = ng006_input(log, f, cohort, sample, "evidence_run", || {
            ng006_read_preparation_input(f, &format!("run-{ordinal:02}"))
        });
        let dimensions = json!({"cohort":cohort,"sample":sample,"run_ordinal":ordinal,
            "prior_completed_runs":ordinal,"read_paths":paths});
        let prepared = if transport == "app" && log.public_binary.is_some() {
            log.public_operation(
                root,
                "evidence.run_preparation",
                dimensions.clone(),
                &request,
            )
            .expect("bound production Evidence operation")
        } else {
            let prepared = log.observe(
                root,
                &format!("{transport}.evidence.run_preparation"),
                dimensions.clone(),
                || {
                    if transport == "cli" {
                        ng006_cli(
                            &binary,
                            root,
                            &["evidence", "verification-plan"],
                            Some(&request),
                        )
                    } else {
                        run::prepare(f.fixture.roots(), &serde_json::to_vec(&request).unwrap())
                            .map(|output| output.as_json().clone())
                    }
                },
            );
            log.output(&prepared);
            prepared
        };
        if matches!(cohort, "H1" | "H1-preflight") && ordinal == 0 {
            let rows = prepared["current_facts"]["obligations"].as_array().unwrap();
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0]["verification_id"], "V-A");
            assert_eq!(rows[0]["satisfied"], false);
            assert_eq!(rows[1]["verification_id"], "V-B");
            assert_eq!(rows[1]["satisfied"], false);
            assert_eq!(rows[1]["missing_prerequisites"], json!(["V-A"]));
        }
        let run_request = prepared["request_template"].clone();
        selector = json!({"manifest_path":run_request["manifest_path"],
            "manifest_digest":run_request["manifest_digest"]});
        let _output = if transport == "app" && log.public_binary.is_some() {
            log.public_operation(
                root,
                "evidence.native_and_adapter_run",
                dimensions.clone(),
                &run_request,
            )
            .expect("bound production Evidence operation")
        } else {
            let output = log.observe(
                root,
                &format!("{transport}.evidence.native_and_adapter_run"),
                dimensions.clone(),
                || {
                    if transport == "cli" {
                        ng006_cli(&binary, root, &["evidence", "run"], Some(&run_request))
                    } else {
                        VerificationRunRequestV1::from_json_v1(
                            &serde_json::to_vec(&run_request).unwrap(),
                        )
                        .and_then(|request| {
                            run::execute(
                                f.fixture.roots(),
                                request,
                                &EvidenceRunCancellation::new(),
                            )
                        })
                        .map(|output| output.as_json().clone())
                    }
                },
            );
            log.output(&output);
            output
        };
        let observed = f.observed(&run_request);
        log.value["fixtures"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["native_observations"]
            .as_array_mut()
            .unwrap()
            .push(observed);
        assert_eq!(ng006_attempt(f)["candidate"], fixed_candidate);
        log.persist();
    }
    assert_eq!((f.launches("native"), f.launches("adapter")), (runs, runs));
    selector
}

// One representative, already-held terminal cut per H1-preflight fixture.
// This is collector preparation, never endpoint I/O or current-owner acquisition.
fn ng006_terminal_dimensions(
    log: &mut Ng006CostLog,
    f: &Ng006Controlled,
    cut: &crate::planning::service::CurrentPlanSourceV2,
    cohort: &str,
    sample: usize,
) {
    let started = Instant::now();
    let owners = cut.view.initialized().unwrap();
    let roots = owners.roots();
    let source = &cut.view.source;
    let mut bodies = BTreeMap::new();
    let mut tail_body_descriptor_total_bytes = 0_u64;
    for event in source.tail() {
        let body = keelume_model::current::CurrentEventEnvelopeV1::from_payload(&event.payload)
            .unwrap()
            .body;
        tail_body_descriptor_total_bytes = tail_body_descriptor_total_bytes
            .checked_add(body.byte_length())
            .unwrap();
        if let Some(previous) = bodies.insert(body.digest().clone(), body.clone()) {
            assert_eq!(
                previous, body,
                "one digest has conflicting complete descriptors"
            );
        }
    }
    let base_owners = source.owner_states().iter().map(|state| json!({
        "owner":state.owner,"root":state.root,"payload_bytes":state.payload.as_bytes().len(),
        "matches_current_root":roots.iter().any(|root| root.owner == state.owner && root.root == state.root)
    })).collect::<Vec<_>>();
    // Exactly one materialization produces both the Attempt wire and its content.
    let (attempt, contents) = owners.attempt.owner_state_with_contents().unwrap();
    let finding = owners.finding.owner_state().unwrap();
    let attempt_records = attempt.payload.as_value()["records"].as_array().unwrap();
    let record_dimensions = attempt_records
        .iter()
        .map(|record| {
            json!({
                "attempt_id":record["start_request"]["attempt_id"],
                "regenerated_wire_record_bytes":serde_json::to_vec(record).unwrap().len(),
                "contribution_steps":record["contribution_steps"].as_array().map(Vec::len)
            })
        })
        .collect::<Vec<_>>();
    let current_attempt = owners.attempt.record(&f.attempt).unwrap();
    let work_package_heads = owners
        .work_package
        .current_records()
        .map(|record| {
            let artifact = record.artifact();
            json!({"reference":artifact.reference,
            "held_semantic_json_bytes":artifact.semantic_json.as_bytes().len(),
            "held_markdown_body_bytes":artifact.markdown_body.len()})
        })
        .collect::<Vec<_>>();
    let dependencies = cut.view.dependency_references();
    let distinct_dependencies = dependencies
        .iter()
        .map(|reference| serde_json::to_vec(reference).unwrap())
        .collect::<BTreeSet<_>>();
    let finding_value = finding.payload.as_value();
    let mut dimensions = json!({
        "cohort":cohort,"sample":sample,"transport":log.transport,"fixture_id":f.fixture.root.path(),
        "stage":"accepted_resolved_before_postreview_and_reconcile","current_cut":source.cut(),
        "base_sequence":source.base_event().map(|event|event.sequence),"base_owners":base_owners,
        "current_owner_roots":roots,"tail_event_count":source.tail().len(),
        "tail_body_descriptor_total_bytes":tail_body_descriptor_total_bytes,
        "tail_body_distinct_count":bodies.len(),
        "tail_body_distinct_bytes":bodies.values().map(|body|body.byte_length()).sum::<u64>(),
        "regenerated_attempt_owner_payload_bytes":attempt.payload.as_bytes().len(),
        "retained_attempt_record_count":attempt_records.len(),"attempt_records":record_dimensions,
        "regenerated_attempt_distinct_content_count":contents.len(),
        "regenerated_attempt_distinct_content_bytes":contents.iter()
            .map(|content|content.payload().as_bytes().len() as u64).sum::<u64>(),
        "current_attempt":{"attempt_id":f.attempt,
            "participants":current_attempt.participant_basis().participants().len(),
            "lineage_attempt_count":current_attempt.lineage_attempt_ids().len(),
            "allowed_path_count":current_attempt.allowed_paths().len(),
            "distinct_required_git_ancestry_commits":current_attempt.required_ancestry_commits().len(),
            "origin_approval_provenance_bytes":current_attempt.origin_work_package_approval_original().provenance().as_bytes().len(),
            "effective_approval_provenance_bytes":current_attempt.effective_work_package_approval_original().provenance().as_bytes().len()},
        "regenerated_finding_owner_payload_bytes":finding.payload.as_bytes().len(),
        "finding_origin_records":finding_value["records"].as_array().unwrap().len(),
        "finding_change_records":finding_value["changes"].as_array().unwrap().len(),
        "held_work_package_heads":work_package_heads,"acquired_dependency_reference_count":dependencies.len(),
        "acquired_distinct_dependency_reference_count":distinct_dependencies.len(),
        "unknown":{
            "work_package_ancestry_original_file_bytes":"Historical raw artifacts are not all held; no new source opens for metrics.",
            "all_owner_operation_content_closure_bytes":"No public held complete content inventory; this sample is not an operation demand closure.",
            "physical_tail_or_io_bytes":"Descriptor body bytes are not physical files, JSONL envelopes, cache misses or I/O.",
            "cpu_and_wait":"Elapsed preparation and endpoints do not separate CPU from waiting."},
        "scope":"One existing fixture cut. Base payload sizes remain base-only unless their roots match current; tail body descriptors count references and distinct content separately. Attempt/Finding bytes are regenerated encodings, WorkPackage sizes are held semantic JSON/Markdown, not original files or read work.",
        "observer_work":"Decode each held tail envelope once; encode Attempt owner+contents and Finding owner once; encode each retained Attempt wire record and each acquired ArtifactRef once; count held fields and deduplicate descriptors/references. No Store/Git open or new probe."
    });
    dimensions["observation_prepare_ns"] = json!(started.elapsed().as_nanos());
    log.value["terminal_dimensions"]
        .as_array_mut()
        .unwrap()
        .push(dimensions);
    log.persist();
}

fn ng006_release_operation(
    log: &mut Ng006CostLog,
    f: &Ng006Controlled,
    sample: usize,
    action: &str,
    request: Option<&Value>,
) -> Value {
    let dimensions = json!({"cohort":"H1-preflight","sample":sample,"read_paths":64,
        "completed_runs":1,"release_workflow_scope_version":1});
    if log.transport == "app" {
        if let Some(output) = log.public_operation(
            f.fixture.root.path(),
            &format!("release.{}", action.replace('-', "_")),
            dimensions.clone(),
            request.unwrap_or(&Value::Null),
        ) {
            return output;
        }
    }
    let binary = log.binary.clone();
    let transport = log.transport;
    let output = log.observe(
        f.fixture.root.path(),
        &format!("{}.release.{}", transport, action.replace('-', "_")),
        dimensions,
        || {
            if transport == "cli" {
                ng006_cli(
                    &binary,
                    f.fixture.root.path(),
                    &["release", action],
                    request,
                )
            } else {
                let bytes = request.map(|value| serde_json::to_vec(value).unwrap());
                match action {
                    "current" => crate::release::read(
                        f.fixture.roots(),
                        crate::release::ReleaseReadV1::Current,
                    ),
                    "review-confirmation" => crate::release::review_confirmation_json(
                        f.fixture.roots(),
                        bytes.as_deref().unwrap(),
                    ),
                    "reconcile" => crate::release::mutation::execute(
                        f.fixture.roots(),
                        crate::release::mutation::ReleaseReconcileRequestV1::from_json_v1(
                            bytes.as_deref().unwrap(),
                        )?,
                    ),
                    _ => unreachable!(),
                }
                .map(|output| output.as_json().clone())
            }
        },
    );
    log.output(&output);
    output
}

fn ng006_release_workflow(log: &mut Ng006CostLog, f: &Ng006Controlled, sample: usize) {
    let started = Instant::now();
    let before = ng006_release_operation(log, f, sample, "current", None);
    assert!(before["latest"].is_null());
    assert_eq!(before["current_reconciliation"], false);
    assert_eq!(before["snapshot"]["basis"]["ready"], true);
    let generation = before["snapshot"]["generation_id"].clone();
    let preparation = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "kind":"release_review_confirmation_preparation","generation_id":generation,
        "project_id":"PROJECT","reviewer_reference":"cost-release-reviewer",
        "statement":"Review this exact synthetic H1-preflight Release only; no host acceptance."});
    let proposal =
        ng006_release_operation(log, f, sample, "review-confirmation", Some(&preparation));
    // This acquisition forms the real request's epoch/expected roots, not metrics.
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let expected = json!({"sequence":cut.view.source.cut().last_sequence,
        "event_digest":cut.view.source.cut().last_digest,"owner_roots":owners.roots()});
    assert_eq!(before["snapshot"]["cut"], expected);
    assert_eq!(proposal["snapshot"]["cut"], expected);
    let request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"kind":"release_reconcile",
        "generation_id":generation,"project_id":"PROJECT","operation_epoch":owners.bootstrap.operation_epoch(),
        "operation_id":f.fixture.operation(),"actor_reference":"cost-release-human","expected":expected,
        "release_basis_root":proposal["review"]["release_basis_root"],"review":proposal["review"],
        "observed_snapshots":[proposal["snapshot"]],
        "human_approval":{"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"human_release_approval",
            "project_id":"PROJECT","generation_id":generation,"issuer_reference":"cost-release-human",
            "release_basis_root":proposal["review"]["release_basis_root"],
            "observed_snapshot_root":proposal["review"]["observed_snapshot_root"],
            "review_confirmation_root":proposal["review_confirmation_root"],
            "statement":"Approve only this exact synthetic measurement Release.",
            "source_reference":"fixture://ng006-cost-release",
            "original_text":"Approve only this disposable fixture Release; no authorization to release the real project."}});
    drop(cut);
    let index = log.value["release_workflows"].as_array().unwrap().len();
    log.value["release_workflows"].as_array_mut().unwrap().push(json!({
        "cohort":"H1-preflight","sample":sample,"transport":log.transport,"fixture_id":f.fixture.root.path(),
        "workflow_scope_version":1,"status":"prepared_single_send_pending","completed":false,
        "before":before,"preparation":preparation,"proposal":proposal,"request":request,
        "execution":if log.transport == "cli" {"production_cli"} else if log.public_binary.is_some()
            {"production_public_consumer"} else {"instrumented_diagnostic_only"},
        "boundary":"Fresh Release current through complete fresh readback and combined serialization; includes public preparation, caller input formation, original recording, assertions, IPC and intermediate logging. Nested operation intervals are not additive; final report persistence and human thinking time excluded."
    }));
    // Persist the exact original before the one mutation send. On failure retain
    // its identity and actual response; never manufacture a retry operation.
    log.persist();
    let reconciled = ng006_release_operation(log, f, sample, "reconcile", Some(&request));
    log.value["release_workflows"][index]["reconciled"] = reconciled.clone();
    log.value["release_workflows"][index]["status"] = json!("response_received_readback_pending");
    log.persist();
    assert_eq!(reconciled["commit"], "committed");
    let after = ng006_release_operation(log, f, sample, "current", None);
    log.value["release_workflows"][index]["after"] = after.clone();
    log.persist();
    let receipt = &reconciled["receipt"];
    assert_eq!(after["current_reconciliation"], true);
    assert_eq!(after["latest"]["request"], request);
    assert_eq!(after["latest"]["record_root"], receipt["record_root"]);
    assert_eq!(after["release_root"], receipt["release_root"]);
    assert_eq!(after["latest"]["sequence"], receipt["sequence"]);
    assert_eq!(
        receipt["sequence"].as_u64().unwrap(),
        expected["sequence"].as_u64().unwrap() + 1
    );
    assert_eq!(receipt["operation_id"], request["operation_id"]);
    assert_eq!(
        receipt["review_confirmation_root"],
        proposal["review_confirmation_root"]
    );
    let output = json!({"before":before,"proposal":proposal,"reconciled":reconciled,"after":after});
    let bytes = serde_json::to_vec(&output).unwrap();
    let elapsed = started.elapsed().as_nanos();
    let row = &mut log.value["release_workflows"][index];
    row["caller_workflow_ns"] = json!(elapsed);
    row["combined_output_bytes"] = json!(bytes.len());
    row["status"] = json!("committed_and_read_back");
    row["completed"] = json!(true);
    log.persist();
}

fn ng006_postreview_reads(
    log: &mut Ng006CostLog,
    f: &Ng006Controlled,
    binary: &Path,
    cohort: &str,
    sample: usize,
    paths: usize,
    runs: usize,
) {
    use crate::context::{ContextActionV1, ContextRequestV1};
    let cut = f.fixture.cut();
    if cohort == "H1-preflight" {
        ng006_terminal_dimensions(log, f, &cut, cohort, sample);
    }
    let generation = cut.store.generation_id().clone();
    drop(cut);
    let input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "generation_id":generation,"project_id":"PROJECT",
        "actor_reference":"cost-reader","attempt_id":f.attempt,"mode":"postreview","role":"observer"});
    let dimensions = json!({"cohort":cohort,"sample":sample,"read_paths":paths,
        "completed_runs":runs,"logical_observations":runs * 2,
        "diagnostic_preflight":cohort == "H1-preflight"});
    let root = f.fixture.root.path();
    let mut demand = ContextRequestV1::from_json_v1(
        ContextActionV1::ExecutionHandoff,
        &serde_json::to_vec(&input).unwrap(),
    )
    .unwrap()
    .read_demand()
    .unwrap();
    demand.release = Some(crate::read_view::ReleaseReadDemand::Snapshot);
    let preparation = ng006_input(log, f, cohort, sample, "mixed_evidence", || {
        ng006_read_preparation_input(f, "never-executed-h1")
    });
    demand.controlled_evidence = Some(crate::read_view::ControlledEvidenceReadDemandV1 {
        current: true,
        verification_plan: Some(
            crate::read_view::EvidenceRunPreparationV1::from_json_v1(
                &serde_json::to_vec(&preparation).unwrap(),
            )
            .unwrap(),
        ),
    });
    let mut app = log.observe(
        root,
        "app.postreview.initial_acquisition",
        dimensions.clone(),
        || Application::open(f.fixture.roots(), demand),
    );
    let held = app.read_view();
    let context = held.batch().postreview_context().unwrap();
    let held_output = log.observe(
        root,
        "app.postreview.held_handoff",
        dimensions.clone(),
        || Ok(context.handoff_output()),
    );
    log.output(&held_output);
    assert_eq!(held_output["capsule"]["historical_accepted"], true);
    assert_eq!(held_output["capsule"]["release_ready"], true);
    assert_eq!(held_output["write_authorized"], false);
    let evidence = held.batch().controlled_evidence().unwrap();
    let evidence_current = log.observe(
        root,
        "app.mixed.held_evidence_current",
        dimensions.clone(),
        || Ok(evidence.current().unwrap()),
    );
    log.output(evidence_current);
    let evidence_plan = log.observe(
        root,
        "app.mixed.held_evidence_verification_plan",
        dimensions.clone(),
        || Ok(evidence.verification_plan().unwrap()),
    );
    log.output(evidence_plan);
    ng006_assert_satisfied(evidence_plan);
    let facts = &evidence_plan["current_facts"];
    assert_eq!(
        facts["evaluation_root"],
        held_output["evidence"]["evaluations"][0]["evaluation_root"]
    );
    assert_eq!(
        facts["evaluation_root"],
        held_output["release"]["observations"]["evidence"][0]["evaluation_root"]
    );
    assert_eq!(
        facts["evaluation_time_ms"],
        held_output["evaluation_time_ms"]
    );
    assert_eq!(
        facts["source_cut"],
        held_output["evidence"]["evaluations"][0]["source_cut"]
    );
    assert!(!f.execution.path().join("never-executed-h1").exists());
    let overview = log.observe(
        root,
        "app.postreview.held_overview",
        dimensions.clone(),
        || Ok(context.overview_output()),
    );
    log.output(&overview);
    let selectors = overview["sections_request"]["selectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    let sections = log.observe(
        root,
        "app.postreview.held_sections",
        dimensions.clone(),
        || {
            Ok(context
                .sections_output(context.context_digest(), &selectors)
                .unwrap())
        },
    );
    log.output(&sections);
    let refreshed = log.observe(
        root,
        "app.postreview.explicit_refresh",
        dimensions.clone(),
        || app.refresh(&held),
    );
    assert_eq!(
        context.handoff_output(),
        held_output,
        "refresh mutated the held reading"
    );
    assert_eq!(
        refreshed
            .batch()
            .postreview_context()
            .unwrap()
            .handoff_output()["capsule"]["release_ready"],
        true
    );
    let snapshot = log.observe(
        root,
        "app.release.held_snapshot",
        dimensions.clone(),
        || Ok(held.batch().current_release().unwrap()),
    );
    ng006_assert_release_ready(snapshot);
    log.output(snapshot);
    for transport in ["app", "cli"] {
        let snapshot = log.observe(
            root,
            &format!("{transport}.release.fresh_snapshot"),
            dimensions.clone(),
            || {
                if transport == "app" {
                    crate::release::read(f.fixture.roots(), crate::release::ReleaseReadV1::Snapshot)
                        .map(|output| output.as_json().clone())
                } else {
                    ng006_cli(binary, root, &["release", "snapshot"], None)
                }
            },
        );
        ng006_assert_release_ready(&snapshot);
        log.output(&snapshot);
    }

    for (action, action_name) in [
        (ContextActionV1::Capsule, "capsule"),
        (ContextActionV1::ExecutionHandoff, "execution-handoff"),
    ] {
        let output = log.observe(
            root,
            &format!("app.postreview.fresh_{action_name}"),
            dimensions.clone(),
            || {
                ContextRequestV1::from_json_v1(action, &serde_json::to_vec(&input).unwrap())
                    .and_then(|request| crate::context::execute(f.fixture.roots(), request))
                    .map(|output| output.as_json().clone())
            },
        );
        log.output(&output);
        let output = log.observe(
            root,
            &format!("cli.postreview.fresh_{action_name}"),
            dimensions.clone(),
            || ng006_cli(binary, root, &["context", action_name], Some(&input)),
        );
        log.output(&output);
    }
    // Release-only acquisition must not borrow an uncharged mixed H1 opening.
    log.public_reads(
        root,
        "release",
        json!({"cohort":cohort,"sample":sample,"fixture_id":root,"read_stage":"terminal",
            "read_paths":paths,"completed_runs":runs,"diagnostic_preflight":cohort == "H1-preflight"}),
        None,
        None,
    );
    log.public_reads(
        root,
        "handoff",
        json!({"cohort":cohort,"sample":sample,"fixture_id":root,"read_stage":"terminal",
            "read_paths":paths,"completed_runs":runs,"diagnostic_preflight":cohort == "H1-preflight",
            "comparison":"common_output_only; NG v2 and full mixed read remain distinct"}),
        Some(&preparation),
        Some(&input),
    );
    // Two public acquisitions/evaluations, each sampling its own real time.
    // The second request uses the complete prefix emitted by the first read.
    let mut overview_request = input;
    overview_request["projection"] = json!("overview");
    for transport in ["app", "cli"] {
        let output = log.observe(
            root,
            &format!("{transport}.postreview.fresh_overview_to_sections"),
            dimensions.clone(),
            || {
                let call = |request: &Value| -> Result<Value, crate::error::AppError> {
                    if transport == "app" {
                        ContextRequestV1::from_json_v1(
                            ContextActionV1::Section,
                            &serde_json::to_vec(request).unwrap(),
                        )
                        .and_then(|request| crate::context::execute(f.fixture.roots(), request))
                        .map(|output| output.as_json().clone())
                    } else {
                        ng006_cli(binary, root, &["context", "section"], Some(request))
                    }
                };
                let complete_started = Instant::now();
                let started = Instant::now();
                let overview = call(&overview_request)?;
                let overview_bytes = serde_json::to_vec(&overview).unwrap().len();
                let overview_wall_ns = started.elapsed().as_nanos();
                let started = Instant::now();
                // This is the exact public request from the first acquisition.
                // The second call freshly acquires and evaluates its own reading.
                let sections = call(&overview["sections_request"])?;
                let sections_bytes = serde_json::to_vec(&sections).unwrap().len();
                let sections_wall_ns = started.elapsed().as_nanos();
                let mut output = json!({"overview":overview,"overview_wall_ns":overview_wall_ns,
                    "overview_bytes":overview_bytes,"sections":sections,
                    "sections_wall_ns":sections_wall_ns,"sections_bytes":sections_bytes});
                let complete_bytes = serde_json::to_vec(&output).unwrap().len();
                let complete_wall_ns = complete_started.elapsed().as_nanos();
                output["complete_output_bytes"] = json!(complete_bytes);
                output["complete_wall_ns"] = json!(complete_wall_ns);
                output["boundary"] = json!("Two sequential fresh acquisitions/evaluations through complete owned JSON bytes and combined serialization; measurement metadata and report persistence excluded; not atomic");
                Ok(output)
            },
        );
        assert_eq!(
            output["overview"]["read_prefix"],
            output["sections"]["read_prefix"]
        );
        for reading in [&output["overview"], &output["sections"]] {
            assert!(reading["evaluation_time_ms"].as_u64().is_some());
            assert!(reading["read_prefix"].is_object());
            assert!(reading["context_digest"].is_string());
            assert_eq!(reading["write_authorized"], false);
        }
        // Equal canonical prefixes do not establish equal evaluation times or digests.
        log.output(&output);
    }
}

fn ng006_pending_barrier(phase: &str) -> String {
    format!(
        r#"import os, pathlib, time
if os.environ.get('PENDING_PHASE') == '{phase}':
    gate = pathlib.Path(os.environ['TMPDIR'])
    (gate / '{phase}.ready').write_text('{phase}')
    for _ in range(3000):
        if (gate / '{phase}.released').exists():
            break
        time.sleep(0.02)
    (gate / '{phase}.done').write_text('finite synthetic child released')
"#
    )
}

fn ng006_pending_cli_claim(
    log: &mut Ng006CostLog,
    f: &Ng006Controlled,
    sample: usize,
    phase: &str,
) -> Value {
    let root = f.fixture.root.path();
    let mut preparation = ng006_read_preparation_input(f, &format!("pending-{phase}"));
    preparation["manifest_path"] = json!(format!("fixtures/pending-{phase}.json"));
    let prepared = log.observe(
        root,
        "app.pending.evidence_preparation",
        json!({"cohort":"P3","sample":sample,"phase":phase}),
        || {
            crate::evidence::run::prepare(
                f.fixture.roots(),
                &serde_json::to_vec(&preparation).unwrap(),
            )
            .map(|output| output.as_json().clone())
        },
    );
    log.output(&prepared);
    let request = prepared["request_template"].clone();
    let request_path = f
        .execution
        .path()
        .join(format!("pending-{phase}-original.json"));
    fs::write(&request_path, serde_json::to_vec_pretty(&request).unwrap()).unwrap();
    let started = Instant::now();
    let ready = f.execution.path().join(format!("{phase}.ready"));
    assert!(!ready.exists());
    let mut command = keelume_command(&log.binary, root);
    command
        .args(["--json", "evidence", "run", "--request", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&request).unwrap())
        .unwrap();
    let deadline = Instant::now() + std::time::Duration::from_secs(45);
    while !ready.exists() {
        assert!(
            child.try_wait().unwrap().is_none(),
            "CLI exited before its declared {phase} barrier"
        );
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("finite {phase} barrier was not reached");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(fs::read_to_string(&ready).unwrap(), phase);
    child.kill().unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    fs::write(
        f.execution.path().join(format!("{phase}-outer.stdout")),
        &output.stdout,
    )
    .unwrap();
    fs::write(
        f.execution.path().join(format!("{phase}-outer.stderr")),
        &output.stderr,
    )
    .unwrap();
    // Only the known finite fixture child is released. This observation is not
    // a general descendant-termination claim and cannot settle the run phase.
    fs::write(
        f.execution.path().join(format!("{phase}.released")),
        b"release",
    )
    .unwrap();
    let done = f.execution.path().join(format!("{phase}.done"));
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while !done.exists() {
        assert!(
            Instant::now() < deadline,
            "finite synthetic child did not observe release"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let current = crate::evidence::run::current(f.fixture.roots()).unwrap();
    let actual = current.as_json()["runs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|run| run["operation"]["operation_id"] == request["operation_id"])
        .unwrap()
        .clone();
    assert_eq!(actual["phase"], format!("{phase}_claimed"));
    assert_eq!(actual["completion"], "unknown");
    assert_eq!(actual["pending"], true);
    assert!(actual["adapter"].is_null());
    if phase == "native" {
        assert!(actual["native"].is_null());
    }
    if phase == "adapter" {
        assert!(actual["native"].is_object());
    }
    log.value["setup"].as_array_mut().unwrap().push(json!({
        "cohort":"P3","sample":sample,"phase":format!("real_cli_{phase}_claim_then_outer_kill"),
        "wall_ns":started.elapsed().as_nanos(),"request_original":request_path,
        "outer_exit":output.status.to_string(),"observed":actual,
        "limitation":"Known synthetic child release is separate from durable unknown completion; no arbitrary descendant claim"
    }));
    log.persist();
    request
}

fn ng006_p3(log: &mut Ng006CostLog, sample: usize) {
    use crate::work_package_spec::live_candidate_contract::Fixture;
    let setup = Instant::now();
    let mut f = Ng006Controlled::unsubmitted_contract("// implemented\n", 4, 2, 2);
    f.fixture.root.disable_cleanup(true);
    f.execution.disable_cleanup(true);
    let root = f.fixture.root.path();
    let native = ng006_pending_barrier("native")
        + &fs::read_to_string(root.join("fixtures/native.py")).unwrap();
    let adapter = ng006_pending_barrier("adapter")
        + &fs::read_to_string(root.join("fixtures/adapter.py")).unwrap();
    fs::write(root.join("fixtures/native.py"), native.as_bytes()).unwrap();
    fs::write(root.join("fixtures/adapter.py"), adapter.as_bytes()).unwrap();
    let original: Value =
        serde_json::from_slice(&fs::read(root.join("fixtures/manifest.json")).unwrap()).unwrap();
    for phase in ["native", "adapter"] {
        let mut manifest = original.clone();
        manifest["native"]["environment"]["PENDING_PHASE"] = json!(phase);
        manifest["adapter"]["environment"]["PENDING_PHASE"] = json!(phase);
        for row in manifest["read_set"].as_array_mut().unwrap() {
            let bytes = match row["path"].as_str().unwrap() {
                "fixtures/native.py" => Some(native.as_bytes()),
                "fixtures/adapter.py" => Some(adapter.as_bytes()),
                _ => None,
            };
            if let Some(bytes) = bytes {
                row["digest"] = json!(format!("sha256:{:x}", Sha256::digest(bytes)));
                row["byte_length"] = json!(bytes.len());
            }
        }
        fs::write(
            root.join(format!("fixtures/pending-{phase}.json")),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
    }
    git(root, &["add", "--", "fixtures"]);
    git(
        root,
        &[
            "commit",
            "-qm",
            "Commit both finite pending barriers before Start",
        ],
    );
    log.value["fixtures"].as_array_mut().unwrap().push(json!({
        "cohort":"P3","sample":sample,"canonical_root":root,"raw_root":f.execution.path(),
        "work_packages":2,"pending_save_operations":1,"pending_evidence_operations":2,
        "page_size":2,"retained":true,"completed":false,
        "creation_transport":"App Save intent fault plus actual CLI native/adapter claim interruptions",
        "review_provenance":"Synthetic declaration fixtures through actual gates; not host independent review"
    }));
    log.value["setup"].as_array_mut().unwrap().push(json!({
        "cohort":"P3","sample":sample,"phase":"two_approved_work_packages_and_precommitted_barriers",
        "wall_ns":setup.elapsed().as_nanos()
    }));
    log.persist();
    let workload = Instant::now();
    ng006_begin(log, &f, "P3", sample, "// implemented\n");
    let save_work_package = crate::test_support::review::work_package_id(1);
    let save_attempt = AttemptId::new("P3-SAVE").unwrap();
    let start = ng006_input(log, &f, "P3", sample, "save_work_package_start", || {
        ng006_start_input(&f, &save_work_package, &save_attempt, "save-worker")
    });
    ng006_mutation(log, &f, "P3", sample, "start", &start);
    // A genuine current Approved scope successor is required for controlled Save.
    let mut draft = f.fixture.next_work_package_for(&save_work_package, false);
    draft["candidate"]["allowed_paths"]
        .as_array_mut()
        .unwrap()
        .push(json!("tests/p3"));
    f.fixture.work_package("save", &draft).unwrap();
    f.fixture
        .work_package(
            "freeze",
            &f.fixture.next_work_package_for(&save_work_package, true),
        )
        .unwrap();
    f.fixture.pass_work_package_reviews_for(&save_work_package);
    let approve = f.fixture.work_package_approval_for(
        &save_work_package,
        "human-work_package-owner",
        f.fixture
            .human_work_package_decision("human-work_package-owner", "direct", Value::Null),
    );
    let approval = match f.fixture.work_package("approve", &approve) {
        Ok(value) => value,
        Err(error) => {
            let value = json!(error);
            assert_eq!(value["committed"]["publication"], "recovery_required");
            value
        }
    };
    assert_eq!(
        json!(
            f.fixture
                .cut()
                .view
                .initialized()
                .unwrap()
                .work_package
                .latest(&save_work_package)
                .unwrap()
                .candidate()
                .state
        ),
        json!(keelume_model::DeclarationState::Approved)
    );
    log.value["setup"].as_array_mut().unwrap().push(json!({
        "cohort":"P3","sample":sample,"phase":"scope_successor_approval","actual_result":approval
    }));
    let native = ng006_pending_cli_claim(log, &f, sample, "native");
    let adapter = ng006_pending_cli_claim(log, &f, sample, "adapter");
    assert_ne!(native["operation_id"], adapter["operation_id"]);
    fs::write(
        root.join("src/work_package-1.rs"),
        b"// genuine pending Save contribution\n",
    )
    .unwrap();
    let save_preparation = ng006_input(log, &f, "P3", sample, "save_prepare", || {
        let cut = f.fixture.cut();
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,
            "operation_epoch":cut.view.initialized().unwrap().bootstrap.operation_epoch(),
            "project_id":"PROJECT","generation_id":cut.store.generation_id(),
            "operation_id":f.fixture.operation(),"actor_reference":"save-worker","attempt_id":save_attempt,
            "target_work_package_spec_ref":cut.view.initialized().unwrap().work_package.latest(&save_work_package).unwrap().reference(),
            "paths":["src/work_package-1.rs"],
            "metadata":{"author":{"name":"Pending witness","email":"pending@example.invalid","seconds_since_epoch":1700000000,"utc_offset_minutes":0},
                "committer":{"name":"Pending witness","email":"pending@example.invalid","seconds_since_epoch":1700000000,"utc_offset_minutes":0},
                "message":"Retain synthetic unresolved work","intent_digest":{"kind":"intent_digest"}}})
    });
    let prepared = log.observe(
        root,
        "app.pending.save_preparation",
        json!({"cohort":"P3","sample":sample}),
        || {
            crate::attempt::mutation::save_prepare(
                f.fixture.roots(),
                &Fixture::bytes(&save_preparation),
            )
            .map(|output| output.as_json().clone())
        },
    );
    log.output(&prepared);
    let mut save_input = prepared["save_input"].clone();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let auth = &mut save_input["request"]["save_authorization"];
    auth["original_text"] = json!("Save only this observed original-scope synthetic contribution.");
    auth["source_locator"] = json!("fixture://ng006-p3-save-authorization");
    auth["issuer_reference"] = json!("human-fixture");
    auth["restrictions"]["original_text"] = json!("No expanded scope or ordinary write lease.");
    auth["valid_from_ms"] = json!(now - 1000);
    auth["expires_at_ms"] = json!(now + 300000);
    let guard = f.execution.path().join("prohibitions.json");
    fs::write(&guard, b"[]").unwrap();
    save_input["prohibition_sources"] = json!([guard]);
    let save_original = f.execution.path().join("pending-save-original.json");
    fs::write(
        &save_original,
        serde_json::to_vec_pretty(&save_input).unwrap(),
    )
    .unwrap();
    crate::mutation::fail_after_save_intent_once();
    let interrupted = crate::attempt::mutation::execute_current_json(
        f.fixture.roots(),
        "save",
        &Fixture::bytes(&save_input),
    )
    .unwrap_err();
    assert_eq!(interrupted.code(), "pending_recovery");
    let save_request = save_input["request"].clone();
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    assert_eq!(
        owners.attempt.record(&save_attempt).unwrap().state(),
        keelume_model::AttemptState::InProgress
    );
    assert_eq!(
        owners.attempt.record(&f.attempt).unwrap().state(),
        keelume_model::AttemptState::ReviewPending
    );
    let generation = cut.store.generation_id().clone();
    drop(cut);
    let operation = |request: &Value| {
        json!({"generation_id":request["generation_id"],
        "operation_epoch":request["operation_epoch"],"operation_id":request["operation_id"]})
    };
    let keys = [
        serde_json::to_value(
            keelume_engine::attempt::live::save::request::AttemptSaveRequestV1::from_json(
                &Fixture::bytes(&save_request),
            )
            .unwrap()
            .operation_key(),
        )
        .unwrap(),
        operation(&native),
        operation(&adapter),
    ];
    let dimensions = json!({"cohort":"P3","sample":sample,"work_packages":2,
        "pending_save":1,"pending_evidence":2,"page_size":2,"encoded_ledger_bytes":current_encoded_wire_bytes(root)});
    let binary = log.binary.clone();
    for transport in ["app", "cli"] {
        let call = |selection: Value| {
            let input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
                "generation_id":generation,"project_id":"PROJECT","selection":selection});
            if transport == "cli" {
                ng006_cli(&binary, root, &["query", "pending"], Some(&input))
            } else {
                crate::query::pending_json(f.fixture.roots(), &Fixture::bytes(&input))
                    .map(|output| output.as_json().clone())
            }
        };
        let pages = log.observe(
            root,
            &format!("{transport}.pending.page_walk"),
            dimensions.clone(),
            || {
                let first = call(json!({"mode":"list","limit":2,"continuation":null}))?;
                assert_eq!(first["result"]["pending"].as_array().unwrap().len(), 2);
                assert!(!first["result"]["continuation"].is_null());
                let second = call(
                    json!({"mode":"list","limit":2,"continuation":first["result"]["continuation"]}),
                )?;
                assert_eq!(second["result"]["pending"].as_array().unwrap().len(), 1);
                assert!(second["result"]["continuation"].is_null());
                Ok(json!([first, second]))
            },
        );
        let rows = pages
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|page| page["result"]["pending"].as_array().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 3);
        assert_eq!(
            rows.iter().filter(|row| row["owner"] == "attempt").count(),
            1
        );
        assert_eq!(
            rows.iter().filter(|row| row["owner"] == "evidence").count(),
            2
        );
        for key in &keys {
            assert!(rows.iter().any(|row| row["operation"] == *key));
        }
        log.output(&pages);
        for (index, (owner, original)) in [
            ("attempt", &save_request),
            ("evidence", &native),
            ("evidence", &adapter),
        ]
        .into_iter()
        .enumerate()
        {
            let output = log.observe(
                root,
                &format!("{transport}.pending.request"),
                dimensions.clone(),
                || call(json!({"mode":"request","owner":owner,"operation":keys[index]})),
            );
            let mut canonical = original.clone();
            canonical
                .as_object_mut()
                .unwrap()
                .remove("raw_output_directory");
            assert_eq!(output["result"]["request"], canonical);
            assert!(output["result"]["receipt"].is_null());
            log.output(&output);
        }
    }
    log.value["workflows"].as_array_mut().unwrap().push(json!({
        "cohort":"P3","sample":sample,"complete_workload_ns":workload.elapsed().as_nanos(),
        "scope":"Two Attempt lifecycles, successor preparation, real interruptions, Save input construction, both page walks, originals and diagnostic assertions",
        "save_request_original":save_original,"save_interruption":json!(interrupted)
    }));
    log.value["fixtures"]
        .as_array_mut()
        .unwrap()
        .last_mut()
        .unwrap()["completed"] = json!(true);
    log.persist();
}

// One read-only diagnostic block over an existing E2 fixture. The explicit
// request binds source_report/libtest_build {path, sha256}, both roots and a new
// output_directory. It neither constructs fixtures nor invokes a child CPB.
#[test]
#[ignore = "explicit retained E2 current diagnostic; bound originals and a new external directory required"]
fn ng006_retained_current_read_diagnostic() {
    fn read_original(binding: &Value) -> Value {
        let path = Path::new(binding["path"].as_str().unwrap());
        assert!(path.is_absolute());
        let bytes = fs::read(path).unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(&bytes)),
            binding["sha256"].as_str().unwrap()
        );
        serde_json::from_slice(&bytes).unwrap()
    }
    fn current_bytes(view: &crate::application::ApplicationView) -> Vec<u8> {
        serde_json::to_vec(
            view.batch()
                .controlled_evidence()
                .unwrap()
                .current()
                .unwrap(),
        )
        .unwrap()
    }
    fn persist(path: &Path, report: &Value) {
        fs::write(path, serde_json::to_vec_pretty(report).unwrap()).unwrap();
    }
    fn measure<T>(
        root: &Path,
        report_path: &Path,
        report: &mut Value,
        lane: &str,
        expected: &Value,
        acquire: impl FnOnce() -> Result<T, crate::error::AppError>,
        encode: impl FnOnce(&T) -> Vec<u8>,
    ) -> T {
        crate::read_view::acquisition::take_current_diagnostics();
        crate::mutation::take_current_plan_timings();
        let checks = crate::mutation::observe_current_plan_checks();
        let probe = StoreCostProbe::start(root);
        let started = Instant::now();
        let result = acquire();
        let acquisition_ns = started.elapsed().as_nanos();
        let serializing = Instant::now();
        let bytes = result.as_ref().ok().map(encode);
        let serialization_ns = bytes.as_ref().map(|_| serializing.elapsed().as_nanos());
        let endpoint_ns = started.elapsed().as_nanos();

        // Ordered diagnostic rows, probe snapshots, output hashing, comparisons
        // and persistence are outside the endpoint. Drop would clear source checks.
        let acquisition = crate::read_view::acquisition::take_current_diagnostics();
        let source_checks = crate::planning::service::take_current_plan_source_checks();
        let transaction = crate::mutation::take_current_plan_timings();
        let nested = crate::mutation::take_current_plan_check_phases();
        let store_work = probe.snapshot();
        drop(probe);
        drop(checks);
        let no_fallback = acquisition.full_acquisitions == 0 && acquisition.fallbacks.is_empty();
        let no_store_writes = [
            "write_chunks",
            "written_bytes",
            "runtime_write_chunks",
            "runtime_written_bytes",
            "sync_attempts",
            "completed_syncs",
        ]
        .iter()
        .all(|field| store_work["store_io"][*field].as_u64() == Some(0));
        let output = bytes
            .as_ref()
            .map(|bytes| serde_json::from_slice::<Value>(bytes).unwrap());
        let matches_source = output.as_ref() == Some(expected);
        let original = bytes.as_ref().map(|bytes| {
            let path = report_path.parent().unwrap().join(format!("{lane}.json"));
            fs::write(&path, bytes).unwrap();
            json!({"path":path,"sha256":format!("{:x}",Sha256::digest(bytes)),
                "bytes":bytes.len()})
        });
        report["samples"].as_array_mut().unwrap().push(json!({
            "lane":lane,"surface":"app","acquisition_ns":acquisition_ns,
            "serialization_ns":serialization_ns,"endpoint_ns":endpoint_ns,
            "error":result.as_ref().err().map(|error| format!("{error:?}")),
            "output":output,"output_original":original,
            "complete_current_matches_source":matches_source,
            "no_fallback":no_fallback,"no_store_writes":no_store_writes,
            "acquisition":acquisition,"current_plan_source_checks":source_checks,
            "transaction_phases":transaction,"nested_transaction_checks":nested,
            "store_work":store_work,"git_process_count":null
        }));
        persist(report_path, report);
        let value = result.expect("retained current App read; diagnostics persisted");
        assert!(
            matches_source,
            "complete current output differs from retained v7"
        );
        assert!(no_fallback, "current read fell back; diagnostics persisted");
        assert!(
            no_store_writes,
            "Store write work observed; diagnostics persisted"
        );
        value
    }

    require_release_environment();
    let request_path = PathBuf::from(
        env::var_os("KEELUME_NG006_RETAINED_CURRENT_REQUEST")
            .expect("explicit retained-current diagnostic request"),
    );
    assert!(request_path.is_absolute());
    let request_bytes = fs::read(&request_path).unwrap();
    let request: Value = serde_json::from_slice(&request_bytes).unwrap();
    assert_eq!(request["schema_version"], 1);
    let source = read_original(&request["source_report"]);
    assert_eq!(source["cohort"], "E2");
    assert_eq!(source["sampler_revision"], 7);
    assert_eq!(source["completed"], true);
    let row = source["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| {
            row["version"] == "NG"
                && row["shape"] == "current"
                && row["surface"] == "app"
                && row["lane"] == "app.initial"
                && row["order"] == 1
        })
        .expect("retained v7 first NG current App original");
    let retained = read_original(&row["stdout_original"]);
    assert_eq!(retained, row["response"]);
    assert_eq!(retained["ok"], true);
    let expected = &retained["output"];
    assert_eq!(expected["kind"], "evidence_current");
    assert_eq!(expected["source_cut"]["sequence"], 23);
    let canonical_root = PathBuf::from(request["canonical_root"].as_str().unwrap());
    let implementation_root = PathBuf::from(request["implementation_root"].as_str().unwrap());
    for (field, root) in [
        ("canonical_root", &canonical_root),
        ("implementation_root", &implementation_root),
    ] {
        assert!(root.is_absolute());
        assert_eq!(
            fs::canonicalize(root).unwrap(),
            fs::canonicalize(source["selected"]["NG"][field].as_str().unwrap()).unwrap()
        );
    }
    let build = read_original(&request["libtest_build"]);
    let executable = env::current_exe().unwrap();
    let directory = PathBuf::from(request["output_directory"].as_str().unwrap());
    assert!(directory.is_absolute());
    let parent = fs::canonicalize(directory.parent().unwrap()).unwrap();
    let checkout = fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
    for root in [
        &checkout,
        &fs::canonicalize(&canonical_root).unwrap(),
        &fs::canonicalize(&implementation_root).unwrap(),
    ] {
        assert!(
            !parent.starts_with(root),
            "output must be external to source and fixture roots"
        );
    }
    fs::create_dir(&directory).expect("new diagnostic directory; do not overwrite");
    let report_path = directory.join("observations.json");
    let mut report = json!({
        "schema_version":1,"kind":"ng006-retained-current-read-diagnostic",
        "completed":false,"diagnostic_only":true,
        "performance_acceptance":false,"work_package_acceptance":false,
        "request":{"path":request_path,
            "sha256":format!("{:x}",Sha256::digest(&request_bytes))},
        "source_report":request["source_report"],
        "retained_current_original":row["stdout_original"],
        "fixture_construction":source["fixture_construction"]["NG"],
        "retained_read_candidate":source["read_candidates"]["NG"],
        "source":build["source"],"libtest_build":request["libtest_build"],
        "libtest_binary":executable,"libtest_digest":sha256_file(&executable),
        "source_binding":"Original build metadata is supplied by the external producer; its source-to-libtest binding is not independently proved by this diagnostic.",
        "canonical_root":canonical_root,"implementation_root":implementation_root,
        "expected_source_cut":expected["source_cut"],"samples":[],
        "held_preserved":null,
        "limits":[
            "One fixed block in open, refresh, canonical-current order; no noise, ratio, performance or governance PASS.",
            "Instrumented release libtest App calls only. Canonical Current is evidence::read in this process, not CLI.",
            "acquisition_ns ends on the public call result. serialization_ns includes borrowed getters and complete owned JSON bytes. Both are subsets of endpoint_ns, not additive independent observations.",
            "Diagnostic collection, hashes, full-payload comparisons and report writes are outside endpoint_ns. Ordered nested phases must not be summed with enclosing phases.",
            "Store probes cover same-thread named Store boundaries; zero write counters do not prove absence of unobserved filesystem activity. Physical I/O, CPU, RSS and Git process counts are unknown.",
            "Any 9/12/3 Git counts are source-derived assumptions, never observed process counts.",
            "Fixture construction and original source/build bindings remain historical; only these three reads are newly observed."
        ]
    });
    persist(&report_path, &report);
    let roots = OpenRequest {
        canonical_root: canonical_root.clone(),
        implementation_root,
    };
    let demand = BatchReadDemand {
        controlled_evidence: Some(crate::read_view::ControlledEvidenceReadDemandV1 {
            current: true,
            verification_plan: None,
        }),
        ..Default::default()
    };
    let mut app = measure(
        &canonical_root,
        &report_path,
        &mut report,
        "app.open",
        expected,
        || Application::open(roots.clone(), demand),
        |app| current_bytes(&app.read_view()),
    );
    let held = app.read_view();
    let held_before = current_bytes(&held);
    let _refreshed = measure(
        &canonical_root,
        &report_path,
        &mut report,
        "app.refresh",
        expected,
        || app.refresh(&held),
        current_bytes,
    );
    report["held_preserved"] = json!(current_bytes(&held) == held_before);
    persist(&report_path, &report);
    assert_eq!(report["held_preserved"], true);
    let _canonical = measure(
        &canonical_root,
        &report_path,
        &mut report,
        "app.canonical_current",
        expected,
        || crate::evidence::read(roots, crate::evidence::EvidenceReadV1::Current),
        |output| serde_json::to_vec(output.as_json()).unwrap(),
    );
    report["completed"] = json!(true);
    persist(&report_path, &report);
}

// Each replicate uses independent legal prerequisites. E24's twelve runs are
// state-growth positions, never twelve repeated samples at one identical cut.
#[test]
#[ignore = "explicit NG006 release cost collection; bound artifacts and a new external output directory required"]
fn ng006_public_evidence_and_postreview_cost_witness() {
    require_release_environment();
    let binary = require_fixed_keelume_binary();
    let samples: usize = env::var("KEELUME_NG006_SAMPLES")
        .expect("choose an explicit bounded sample count")
        .parse()
        .unwrap();
    assert!(samples > 0);
    let cohort_selector = env::var("KEELUME_NG006_COHORT").unwrap_or_else(|_| "all".into());
    assert!(
        matches!(
            cohort_selector.as_str(),
            "all" | "E2" | "E24" | "H1" | "H1-preflight" | "L1-CR" | "P3"
        ),
        "choose all, E2, E24, H1, H1-preflight, L1-CR or P3"
    );
    let selected = |name: &str| cohort_selector == "all" || cohort_selector == name;
    let selected_journeys = match cohort_selector.as_str() {
        "all" => vec!["E2+L1-PASS", "E24", "F1+H1", "L1-CR-resume", "P3"],
        "E2" => vec!["E2+L1-PASS"],
        "E24" => vec!["E24"],
        "H1" => vec!["F1+H1"],
        "H1-preflight" => vec!["F1+H1-preflight"],
        "L1-CR" => vec!["L1-CR-resume"],
        "P3" => vec!["P3"],
        _ => unreachable!(),
    };
    let directory = PathBuf::from(
        env::var_os("KEELUME_NG006_OUTPUT")
            .expect("explicit new absolute external output directory"),
    );
    assert!(directory.is_absolute());
    let parent = fs::canonicalize(directory.parent().unwrap()).unwrap();
    let checkout = fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
    assert!(!parent.starts_with(&checkout));
    fs::create_dir(&directory).expect("new collector directory; do not overwrite an earlier run");
    let executable = env::current_exe().unwrap();
    let receipt_path = PathBuf::from(env::var_os("KEELUME_V01_BUILD_RECEIPT").unwrap());
    let receipt: Value = serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    let (public_binary, public_binding) = ng006_public_binding(&receipt);
    let read_repeats = env::var("KEELUME_NG006_READ_REPEATS")
        .unwrap_or_else(|_| "1".into())
        .parse::<usize>()
        .expect("explicit positive read repeat count");
    assert!(read_repeats > 0);
    let mut log = Ng006CostLog {
        public_binary,
        public_mutation: None,
        read_repeats,
        path: directory.join("ng006-cost-observations.json"),
        transport: "app",
        binary: binary.clone(),
        value: json!({
            "schema_version":2,"kind":"ng006-public-cost-observations",
            "completed":false,"diagnostic_only":true,"performance_acceptance":false,"work_package_acceptance":false,
            "sample_count":samples,"read_repeats":read_repeats,"public_consumer":public_binding,
            "invocation":{"argv":env::args().collect::<Vec<_>>(),"cohort_selector":cohort_selector,
                "selected_journeys":selected_journeys,"samples":samples,"read_repeats":read_repeats},
            "completed_scope":"selected journeys only; omitted journeys remain unmeasured by this invocation",
            "full_default_journeys_selected":cohort_selector == "all",
            "diagnostic_preflight":cohort_selector == "H1-preflight",
            "samples":[],"setup":[],"fixtures":[],"workflows":[],"rf_sources":[],
            "terminal_dimensions":[],"release_workflows":[],
            "source":receipt["source"],"product_build_receipt":receipt_path,
            "product_binary":binary,"product_binary_digest":sha256_file(&binary),
            "libtest_binary":executable,"libtest_digest":sha256_file(&executable),
            "libtest_source_binding":"Supply the actual fixed-source build invocation; a digest alone does not bind source.",
            "os":env::consts::OS,"architecture":env::consts::ARCH,"profile":"release",
            "rf_comparison":{
                "required_source":"9f835af0b35152c58722f6bf552d2f54a06d8989",
                "paired_samples":null,"ratio":null,"distance_to_10x":null,"noise_estimate":null,
                "report_locator":null,"state":"unmeasured",
                "common_output":"Aligned Evidence A/B tool outcomes at E2/E24 and explicitly common Finding/H1 fields.",
                "noncomparable_delta":"NG controlled execution and mixed pending query have no whole RF equivalent. Expanded provenance, receipt and H1 facts stay separately reported.",
                "acquisition_needed":"Run the exported finite public RF consumers using the fixed RF artifact. Source exports and current-tree legacy fixtures are not RF measurements."
            },
            "limits":[
                "Raw collection creates no performance, independent-review or governance PASS. No p95, speedup or outside-noise claim follows from it.",
                "Optional production child timings exclude JSONL transport and parent probes; initial/refresh acquisition and complete demanded-output serialization are reported separately. Whole collector workflows still include fixture work, logging and IPC, never a sum of endpoint times.",
                "Read repeats reuse retained fixture roots and the same child; one is diagnostic only. The external caller controls balanced RF/NG order, host load and whether observations distinguish noise.",
                "Diagnostic outer CLI wall_ns includes caller JSON decoding; public_cli_calls separately binds each spawn through complete stdout/stderr/exit and excludes parent decoding. Child Store/Git work is unobserved; parent probes are null for these lanes.",
                "Request-input formation is separately observed. Its caller root lookups use the App fixture source even for CLI mutation workloads.",
                "Complete workload elapsed observations include all caller input formation, product edits/Git, assertions and logging between their stated endpoints. They are not a sum of endpoint timers or exclusive product latency.",
                "workflow_scope_version 2 adds aligned_mutation_workflow_ns from initial Start input through Accepted, Resolve or Resume assertions. This narrower span excludes terminal read suites and teardown and is not a complete WorkPackage/H1 workflow claim. Complete fixture observations retain all work; terminal Evidence reads now follow acceptance.",
                "With a bound production consumer, selected non-P3 Attempt/Finding and controlled Evidence operations use normal-release public APIs. Request formation, fixture setup, assertions and additional read diagnostics remain caller work; P3 retains its original path.",
                "Instrumented diagnostic held Evidence getters borrow materialized Values and exclude later output cloning/logging; production child samples include complete projection and JSON serialization. Initial acquisition and explicit refresh are separately labelled.",
                "Held Application retains its workspace-version prerequisite. Fresh Evidence current remains canonical-only; this semantic prerequisite delta is not hidden.",
                "E2/E24 use two targeted obligations. Independent H1 uses targeted A, runtime B and A->B over the same 64-path/12-run logical input shape; RF fresh_required and NG satisfied remain a policy difference.",
                "H1-preflight uses 64 paths and one real A/B run with the full legal F1/Accepted/Resolve lifecycle. It is not the 12-run H1 performance cohort; completed refers only to selected journeys.",
                "Preflight workflow version 3 appends one actual synthetic Release current/review-confirmation/reconcile/current sequence after existing terminal reads. The separately bounded caller span includes request preparation and logging; nested endpoint durations are not additive. It is neither real project release authority nor human decision latency.",
                "Preflight terminal dimensions use one already-held cut. Owner re-encoding is explicitly timed collector work outside endpoints; base payloads, tail body descriptors and regenerated current encodings are different sizes. No all-owner content closure, raw WorkPackage ancestry bytes or physical I/O claim.",
                "The complete D CLI lifecycle remains unmeasured by this supplement.",
                "The targeted E24 Accepted Release reading is a policy diagnostic: RF lacks behavior evidence while NG can be ready. It is not the H1 Release performance denominator.",
                "H1 shares controlled Evidence, Release and postreview at one actual cut and one evaluation time. Fresh overview-to-sections makes two public acquisitions and samples time twice.",
                "Store/acquisition/transaction probes observe only named same-thread boundaries. Nested phases are not additive; physical I/O, complete Git starts, hash CPU, capture CPU and RSS remain unknown.",
                "Canonical process timestamps are coarse inclusive elapsed observations, not exclusive capture CPU or monotonic public-operation duration.",
                "P3 preserves two WorkPackages, one InProgress pending Save and two distinct ReviewPending Evidence run keys. Actual outer-child interruption leaves durable unknown completion.",
                "Fixture declarations and source-aware reviews are synthetic gate prerequisites, not real host independent-review attestations. Raw/recovery inputs remain retained."
            ]
        }),
    };
    // H1 shares E24's exact native, adapter and data bytes. Keep one source
    // constant, while exporting the complete actual H1 contract for RF.
    let mut exchange: Value = serde_json::from_str(NG006_RF_FIXTURE_EXCHANGE_JSON).unwrap();
    let mut h1 = exchange["cohorts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|cohort| cohort["cohort"] == "E24")
        .unwrap()
        .clone();
    h1["cohort"] = json!("H1");
    h1["obligations"][1] = json!({"verification_id":"V-B","tier":"runtime",
        "class":"runtime","prerequisites":["V-A"]});
    exchange["cohorts"].as_array_mut().unwrap().push(h1);
    let exchange = serde_json::to_string(&exchange).unwrap();
    for (name, source) in [
        ("ng-public.rs", NG006_PUBLIC_CONSUMER_RS),
        ("ng-public-build.mjs", NG006_PUBLIC_BUILD_JS),
        ("rf-consumer.py", NG006_RF_CLI_CONSUMER_PY),
        ("rf-held.rs", NG006_RF_HELD_CONSUMER_RS),
        ("rf-exchange.json", exchange.as_str()),
    ] {
        let path = directory.join(name);
        fs::write(&path, source.as_bytes()).unwrap();
        log.value["rf_sources"].as_array_mut().unwrap().push(json!({
            "path":path,"sha256":format!("{:x}",Sha256::digest(source.as_bytes())),
            "bytes":source.len(),"state":"source_export_only_not_executed"
        }));
    }
    log.persist();
    for sample in 0..samples {
        for transport in ["app", "cli"] {
            log.transport = transport;
            for (cohort, paths, runs, expected_source) in [
                ("E2", 4, 1, "// implemented\n"),
                ("E24", 64, 12, "// corrected\n"),
                ("H1", 64, 12, "// corrected\n"),
                ("H1-preflight", 64, 1, "// corrected\n"),
            ] {
                if (cohort == "H1-preflight" && cohort_selector != cohort)
                    || (cohort != "H1-preflight" && !selected(cohort))
                {
                    continue;
                }
                let h1 = matches!(cohort, "H1" | "H1-preflight");
                let diagnostic_preflight = cohort == "H1-preflight";
                let sample_start = log.value["samples"].as_array().unwrap().len();
                let setup = Instant::now();
                let mut f = if h1 {
                    Ng006Controlled::unsubmitted_h1_contract(expected_source, paths, runs)
                } else {
                    Ng006Controlled::unsubmitted_contract(expected_source, paths, runs, 1)
                };
                f.fixture.root.disable_cleanup(true);
                f.execution.disable_cleanup(true);
                let root_path = f.fixture.root.path().to_owned();
                let root = root_path.as_path();
                let manifest_bytes = fs::read(root.join("fixtures/manifest.json")).unwrap();
                let manifest: Value = serde_json::from_slice(&manifest_bytes).unwrap();
                assert_eq!(manifest["read_set"].as_array().unwrap().len(), paths);
                ng006_assert_manifest_profile(&manifest, h1);
                let setup_ns = setup.elapsed().as_nanos();
                log.value["setup"].as_array_mut().unwrap().push(json!({
                    "cohort":cohort,"sample":sample,"transport":transport,
                    "diagnostic_preflight":diagnostic_preflight,
                    "phase":"public_plan_work_package_and_committed_tools",
                    "wall_ns":setup_ns,"public_operations":f.fixture.setup_operations.borrow().clone()
                }));
                log.value["fixtures"].as_array_mut().unwrap().push(json!({
                    "cohort":cohort,"sample":sample,"transport":transport,"canonical_root":root,
                    "raw_root":f.execution.path(),"projects":1,"plans":1,"work_packages":1,
                    "required_verifications":2,"implementers":1,"reviewers":1,
                    "read_paths":paths,"real_runs":runs,"logical_observations":runs * 2,
                    "logical_read_references":runs * 2 * paths,"manifest":manifest,
                    "diagnostic_preflight":diagnostic_preflight,
                    "manifest_digest":format!("sha256:{:x}",Sha256::digest(&manifest_bytes)),
                    "native_observations":[],"retained":true,"completed":false
                }));
                log.persist();
                let workload = Instant::now();
                ng006_begin(
                    &mut log,
                    &f,
                    cohort,
                    sample,
                    if h1 {
                        "// implemented\n"
                    } else {
                        expected_source
                    },
                );
                if h1 {
                    ng006_correct_for_finding(&mut log, &mut f, sample);
                }
                let selector = ng006_run_evidence(&mut log, &f, cohort, sample, paths, runs);
                let pass = ng006_input(&mut log, &f, cohort, sample, "pass_review", || {
                    ng006_review_request(&f, "pass", Some(&selector), "resolved")
                });
                ng006_mutation(&mut log, &f, cohort, sample, "review", &pass);
                assert_eq!(
                    ng006_attempt(&f)["state"],
                    json!(keelume_model::AttemptState::Accepted)
                );
                if h1 {
                    ng006_resolve(&mut log, &f, sample);
                }
                // A narrower, explicitly named comparison span. Keep all terminal
                // read suites and teardown in the complete fixture observation.
                let aligned_mutation_workflow_ns = workload.elapsed().as_nanos();
                ng006_evidence_reads(&mut log, &f, cohort, sample, paths, runs);
                if h1 {
                    ng006_postreview_reads(&mut log, &f, &binary, cohort, sample, paths, runs);
                    if diagnostic_preflight {
                        ng006_release_workflow(&mut log, &f, sample);
                    }
                } else if cohort == "E24" {
                    // Preserve the old fixture's observable policy difference.
                    // This is not the positive H1 Release performance denominator.
                    let snapshot = log.observe(root, &format!("{transport}.release.targeted_diagnostic"),
                        json!({"cohort":cohort,"sample":sample,"read_paths":paths,"completed_runs":runs,
                            "comparison":"policy_difference_only_not_H1_performance"}), || {
                            if transport == "cli" {
                                ng006_cli(&binary, root, &["release", "snapshot"], None)
                            } else {
                                crate::release::read(f.fixture.roots(), crate::release::ReleaseReadV1::Snapshot)
                                    .map(|output| output.as_json().clone())
                            }
                        });
                    ng006_assert_release_ready(&snapshot);
                    log.output(&snapshot);
                }
                let workload_ns = workload.elapsed().as_nanos();
                // Charge teardown to this fixture, never the next fixture's review.
                log.public_mutation.take();
                for row in &mut log.value["samples"].as_array_mut().unwrap()[sample_start..] {
                    row["dimensions"]["fixture_cohort"] = json!(cohort);
                    row["dimensions"]["diagnostic_preflight"] = json!(diagnostic_preflight);
                }
                log.value["workflows"].as_array_mut().unwrap().push(json!({
                    "cohort":if cohort == "E2" {"E2+L1-PASS"} else if diagnostic_preflight {"F1+H1-preflight"} else if h1 {"F1+H1"} else {"E24"},
                    "fixture_cohort":cohort,"sample":sample,"transport":transport,
                    "read_paths":paths,"completed_runs":runs,"diagnostic_preflight":diagnostic_preflight,
                    "setup_ns":setup_ns,"complete_workload_ns":workload_ns,
                    "workflow_scope_version":if diagnostic_preflight {3} else {2},
                    "release_workflow_appended":diagnostic_preflight,
                    "aligned_mutation_workflow_ns":aligned_mutation_workflow_ns,
                    "aligned_mutation_workflow_boundary":"before_initial_start_input_through_terminal_state_assertion",
                    "aligned_mutation_workflow_end":if h1 {"resolved"} else {"accepted"},
                    "aligned_mutation_workflow_execution":if transport == "cli" {"production_cli"}
                        else if log.public_binary.is_some() {"production_public_consumer"}
                        else {"instrumented_diagnostic_only"},
                    "aligned_mutation_workflow_scope":"Initial Start through Accepted or corrective Finding Resolve; includes necessary Evidence, correction steps, Git, caller input formation, assertions and logging; excludes terminal read suites and teardown",
                    "aligned_mutation_workflow_comparison":"common_outcome_only; RF corrective WorkPackage preparation and external Evidence orchestration remain different",
                    "complete_fixture_ns":setup.elapsed().as_nanos(),
                    "complete_fixture_scope":"Constructor through final readings and production mutation consumer shutdown, including caller overhead",
                    "scope":if diagnostic_preflight {
                        "Version 3 preflight only: version-2 workload plus one terminal dimensions observation and current/review/reconcile/current Release workflow. Aligned mutation span remains unchanged; complete spans are not identical to old version 2."
                    } else {
                        "Version 2: Start through Accepted/Resolve then all selected terminal reads, including caller work; terminal Evidence reads now follow acceptance, so do not compare with old workflow values as identical order"
                    }
                }));
                log.value["fixtures"]
                    .as_array_mut()
                    .unwrap()
                    .last_mut()
                    .unwrap()["completed"] = json!(true);
                log.persist();
            }
            if selected("L1-CR") {
                ng006_l1_cr_resume(&mut log, sample);
            }
        }
        if selected("P3") {
            log.transport = "app";
            ng006_p3(&mut log, sample);
        }
    }
    log.value["completed"] = json!(true);
    log.persist();
    eprintln!("NG006 raw cost observations: {}", log.path.display());
}

#[allow(dead_code)]
const NG006_PUBLIC_CONSUMER_RS: &str =
    include_str!("../../../../../fixtures/ng006-public-consumer/ng-public.rs");

#[allow(dead_code)]
const NG006_PUBLIC_BUILD_JS: &str = r######"// Uses existing producer recording and compiler/source verification.
// This is an actual build observation, never performance or WorkPackage acceptance.
import {readFileSync,realpathSync} from 'node:fs';
import {join,dirname,isAbsolute} from 'node:path';
import {pathToFileURL} from 'node:url';
const [root,directory,consumerSource]=process.argv.slice(2);
if(![root,directory,consumerSource].every(x=>x&&isAbsolute(x))) throw Error('absolute root, new output directory, exported ng-public.rs required');
const r=await import(pathToFileURL(join(root,'tools/architecture/runner.mjs')));
const installed=await import(pathToFileURL(join(root,'tools/architecture/installed-binary.mjs')));
const {ROOT,PIN,demand,fileHash,sourceIdentity,withProducerReport,producerCommand,assertRunnerRunPath}=r;
demand(realpathSync(root)===ROOT,'exact workspace required');
assertRunnerRunPath(directory);
installed.verifyInstalledBinary();
const receiptPath=process.env.KEELUME_V01_BUILD_RECEIPT;
const receipt=JSON.parse(readFileSync(receiptPath,'utf8'));
const expected=readFileSync(join(ROOT,'fixtures/ng006-public-consumer/ng-public.rs'));
demand(readFileSync(consumerSource).equals(expected),'consumer differs from this fixed source');
const reportPath=join(directory,'ng-public-build.json');
withProducerReport(reportPath,{kind:'ng006-public-consumer-build'},report=>{
    const source=sourceIdentity();
    report.source={commit:source.commit,digest:source.digest};
    report.compiler=receipt.compiler;
    report.product_receipt={path:receiptPath,digest:fileHash(receiptPath)};
    report.original_paths.push(receiptPath,consumerSource);
    report.consumer_source={path:consumerSource,digest:fileHash(consumerSource)};
    const env=installed.productEnvironment(receipt.external,receipt.compiler.path);
    const build=producerCommand(report,'cargo',['+'+PIN.release,'build','--offline','--locked','--release',
        '-p','keelume-app','--lib','--target',PIN.host,'--message-format=json'],{env,log:join(directory,'library-build')});
    const messages=build.stdout.trim().split('\n').filter(Boolean).map(x=>JSON.parse(x));
    demand(messages.some(x=>x.reason==='build-finished'&&x.success),'Cargo build did not complete');
    const artifacts=messages.filter(x=>x.reason==='compiler-artifact');
    const names=['keelume_app','keelume_engine','keelume_model','serde','serde_json'];
    const libraries={};
    for(const name of names) {
        const candidates=artifacts.filter(x=>x.target.name===name&&x.filenames.some(p=>p.endsWith('.rlib')));
        demand(candidates.length===1,'unique normal library artifact required: '+name);
        const artifact=candidates[0];
        demand(artifact.profile.test===false&&artifact.profile.debug_assertions===false&&artifact.profile.opt_level==='3','normal release profile required');
        const paths=artifact.filenames.filter(p=>p.endsWith('.rlib'));
        demand(paths.length===1&&paths[0].startsWith(join(receipt.external,PIN.host,'release')+'/'),'exact external release rlib required');
        libraries[name]={path:paths[0],digest:fileHash(paths[0])};
        report.original_paths.push(paths[0]);
        if(name==='keelume_app') {
            demand(artifact.manifest_path===join(ROOT,'crates/keelume-app/Cargo.toml'),'foreign keelume-app artifact');
            report.library_artifact=artifact;
        }
    }
    report.libraries=libraries;
    const hostMacros=[];
    for(const artifact of artifacts.filter(x=>x.target.kind.includes('proc-macro'))) {
        demand(artifact.profile.test===false&&artifact.profile.debug_assertions===false,'non-test host proc-macro required');
        const paths=artifact.filenames.filter(p=>p.endsWith('.dylib'));
        demand(paths.length===1&&dirname(paths[0])===join(receipt.external,'release','deps')&&realpathSync(paths[0])===paths[0],'exact external host proc-macro required');
        hostMacros.push({package_id:artifact.package_id,name:artifact.target.name,path:paths[0],digest:fileHash(paths[0])});
        report.original_paths.push(paths[0]);
    }
    report.host_macro_artifacts=hostMacros;
    const linkedArtifacts=[...Object.values(libraries),...hostMacros];
    const binary=join(directory,'ng-public');
    const args=['--edition=2024','-C','opt-level=3','--target',PIN.host,consumerSource,'-o',binary];
    for(const dependency of new Set(linkedArtifacts.map(value=>dirname(value.path))))
        args.push('-L','dependency='+dependency);
    for(const [name,value] of Object.entries(libraries))args.push('--extern',name+'='+value.path);
    producerCommand(report,receipt.compiler.path,args,{env,log:join(directory,'consumer-build')});
    installed.verifyInstalledBinary();
    const after=sourceIdentity();
    demand(after.commit===source.commit&&after.digest===source.digest,'source changed during consumer build');
    for(const value of linkedArtifacts)demand(fileHash(value.path)===value.digest,'linked Rust artifact changed');
    demand(fileHash(receipt.compiler.path)===receipt.compiler.digest,'compiler changed');
    demand(fileHash(consumerSource)===report.consumer_source.digest,'consumer source changed');
    report.binary={path:binary,digest:fileHash(binary)};
    report.original_paths.push(binary);
    report.performance_acceptance=false;
});
console.log(JSON.stringify({KEELUME_NG006_PUBLIC_BUILD:reportPath,KEELUME_NG006_PUBLIC_BUILD_SHA256:fileHash(reportPath)}));
"######;

const NG006_RF_CLI_CONSUMER_PY: &str = r#####""""Finite RF 9f835 consumer for NG-006 E2/E24/L1/F1/H1.
Disposable cooperative source fixtures; never host independent-review evidence.
Run only after the parent has verified the unchanged RF artifacts.
"""
import argparse, atexit, hashlib, json, os, pathlib, subprocess, sys, time
CREATED = []

RF_COMMIT = "9f835af0b35152c58722f6bf552d2f54a06d8989"
RF_BINARY_SHA256 = "e4d2005fd5b0cb3fe9764478606c5828296ea94f94b83616bc26be0eebb83138"
FIXTURE_LIMIT = "Synthetic isolated native-shaped identities and approvals; actual RF admission, native outputs and lifecycle transitions; not host independent-review evidence."
def packed(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()
def actor(name):
    return {"session_id": name, "agent_id": None}
def pref(revision=3):
    return {"plan_id": "P", "revision": revision}
def tref(revision=3):
    return {"task_id": "T-1", "revision": revision}
def put(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
def git(root, *args):
    return subprocess.run(["/usr/bin/git", "-C", str(root), *args], check=True, capture_output=True).stdout.decode().strip()

class Fixture:
    def __init__(self, options, cohort, transport, case):
        self.started_ns = time.perf_counter_ns()
        self.options, self.cohort, self.transport, self.case = options, cohort, transport, case
        self.h1 = cohort["cohort"] in {"H1", "H1-preflight"}
        self.preflight = cohort["cohort"] == "H1-preflight"
        self.approved_task_sources = []
        # Independent literal oracle; do not compare the profile to its own producer.
        shape = [(row["verification_id"],row["tier"],row["class"],row["prerequisites"])
                 for row in cohort["obligations"]]
        assert shape == ([("V-A","targeted","targeted",[]),("V-B","runtime","runtime",["V-A"])]
                         if self.h1 else
                         [("V-A","targeted","targeted",[]),("V-B","targeted","targeted",[])])
        self.root = options.output / (case + "-" + transport)
        self.raw = options.output / (case + "-" + transport + "-raw")
        self.impl = self.root if options.same_root else self.root / "implementation"
        self.root.mkdir(); self.raw.mkdir()
        self.home = self.root / ".git/rf-native-fixture"
        self.samples, self.native, self.children = [], [], {}
        self.seq, self.attempt, self.task_revision = 0, "A1", 3
        CREATED.append(self)
        git(self.root, "init", "-q")
        git(self.root, "config", "user.name", "RF isolated cost fixture")
        git(self.root, "config", "user.email", "rf-fixture@example.invalid")
        put(self.root / ".gitignore", ".cpb/.runtime/\n" + ("" if options.same_root else "/implementation/\n"))
        put(self.root / "fixtures/native.py", cohort["native"])
        put(self.root / "fixtures/adapter.py", cohort["adapter"])
        for item in cohort["files"]:
            put(self.root / item["path"], "// baseline\n" if item["path"] == "src/task-0.rs" else item["content"])
        # Declared hermeticity is limited to these deterministic A/B outcomes:
        # tracked script/data inputs plus the fixed executable/environment.
        # The counter is diagnostic output and never selects an assertion result.
        # No sandbox, arbitrary adapter authenticity or RF spawn guarantee is claimed.
        import ast
        native_tree=ast.parse(cohort["native"])
        assert not any(isinstance(n,ast.Name) and n.id=="number" and isinstance(n.ctx,ast.Load)
                       for n in ast.walk(native_tree)), "counter must not control the outcome"
        self.paths = sorted(["fixtures/native.py", "fixtures/adapter.py"] + [x["path"] for x in cohort["files"]])
        assert len(self.paths) == cohort["paths"]
        self.inputs = [{"schema_version":1,"verification_id":row["verification_id"],"class":row["class"],
                        "read_paths":self.paths,"external_inputs":[]} for row in cohort["obligations"]]
        self.manifest = {"schema_version":1,"cohort":cohort["cohort"],"paths":self.paths,
            "obligations":cohort["obligations"],"runs":cohort["runs"],"diagnostic_preflight":self.preflight,
            "files":[{"path":p,"digest":digest((self.root/p).read_bytes())} for p in self.paths],
            "expected_source":cohort["source"],"native_argv":["fixtures/native.py"],"adapter_argv":["fixtures/adapter.py"],
            "tool":{"path":str(options.python),"digest":digest(options.python.read_bytes()),
                    "version":subprocess.check_output([str(options.python),"--version"]).decode().strip()}}
        put(self.raw/"manifest.json", packed(self.manifest))
        git(self.root, "add", "."); git(self.root, "commit", "-q", "-m", "RF cohort fixed inputs")
        if not options.same_root:
            git(self.root, "worktree", "add", "--detach", str(self.impl), "HEAD")
        assert (self.root.resolve() == self.impl.resolve()) == options.same_root
        self.bootstrap()
        self.setup_ns = time.perf_counter_ns() - self.started_ns
    def opid(self):
        self.seq += 1
        return digest(packed({"fixture":str(self.root),"operation":self.seq}))
    def env(self, who):
        # Overrides apply only to a disposable child; parent/native env is untouched.
        env = os.environ.copy()
        env.update(CODEX_HOME=str(self.home), CODEX_THREAD_ID=who)
        return env
    def participant(self, who):
        metadata = packed({"type":"session_meta","payload":{"id":who,"source":"cli"}})
        path = "primary-" + who + ".jsonl"
        put(self.home/"sessions"/path, metadata + b"\n")
        return {"schema_version":3,"actor_source":{"kind":"codex_native","relative_path":path,
            "record_line":1,"metadata_digest":digest(metadata),"record_digest":digest(metadata)},"contributors":[]}
    def source(self, who, statement):
        metadata = packed({"type":"session_meta","payload":{"id":who,"source":"cli"}})
        report = packed({"cpb-review-v3":statement,"report":FIXTURE_LIMIT}).decode()
        record = packed({"type":"response_item","payload":{"type":"message","role":"assistant",
                         "phase":"final_answer","content":[{"type":"output_text","text":report}]}})
        path = "review-" + self.opid().split(":")[1] + ".jsonl"
        put(self.home/"sessions"/path, metadata+b"\n"+record+b"\n")
        return {"schema_version":3,"kind":"codex_native","relative_path":path,"final_line":2,
                "metadata_digest":digest(metadata),"report_digest":digest(report.encode())}
    def note(self, lane, started, output, **dims):
        row = {"lane":lane,"workflow_transport":self.transport,"fixture_id":self.root.name,
               "dimensions":{"cohort":self.cohort["cohort"],"case":self.case,"sample":0,
               "read_paths":len(self.paths),**dims},"wall_ns":time.perf_counter_ns()-started,
               "error":None,"output":output}
        self.samples.append(row)
        return output
    def cli(self, group, action, request=None, who="rf-implementer", measured=False):
        args = [str(self.options.cpb),"--json","--project-root",str(self.root),"--implementation-root",str(self.impl),group,action]
        request_bytes = b""
        if request is not None:
            args += ["--request","-"]; request_bytes = packed(request)
        child_env = self.env(who)
        row={"lane":"cli."+group+"."+action.replace("-","_"),
            "workflow_transport":self.transport,"fixture_id":self.root.name,"dimensions":{
            "cohort":self.cohort["cohort"],"case":self.case,"sample":0,"read_paths":len(self.paths)},
            "wall_ns":None,"error":"response_not_validated","output":None,
            "operation":{"group":group,"action":action,"actor":who},"request":request,
            "request_bytes":len(request_bytes),"exit_code":None,"stdout_bytes":None,"stderr_bytes":None,
            "raw_stdout_hex":None,"raw_stderr_hex":None,"stage":"spawn_or_capture",
            "process_boundary":"spawn, stdin, public CLI execution, full stdout/stderr capture; caller encoding/decoding excluded"}
        if measured: self.samples.append(row)
        result=None
        started = time.perf_counter_ns()
        try:
            result = subprocess.run(args,input=request_bytes,capture_output=True,cwd=self.root,env=child_env)
            row.update(wall_ns=time.perf_counter_ns()-started,exit_code=result.returncode,
                stdout_bytes=len(result.stdout),stderr_bytes=len(result.stderr),stage="response_validation")
            # The existing incomplete report can now preserve even a non-JSON refusal.
            value = json.loads(result.stdout)
            assert result.returncode == 0 and value.get("ok") is True, (args,value,result.stderr.decode(errors="replace"))
            output=value["data"]
        except BaseException as error:
            if row["wall_ns"] is None: row["wall_ns"]=time.perf_counter_ns()-started
            row["error"]=repr(error)
            if measured and result is not None:
                row.update(raw_stdout_hex=result.stdout.hex(),raw_stderr_hex=result.stderr.hex())
            raise
        row.update(error=None,output=output,stage="completed")
        for key in ("raw_stdout_hex","raw_stderr_hex","request"): row.pop(key)
        return output
    def held(self, who, mode, evidence_output="current_and_plan", pending_operation=None):
        key = (who,self.attempt,mode,evidence_output)
        if key not in self.children:
            config = {"canonical_root":str(self.root),"implementation_root":str(self.impl),
                      "actor":actor(who),"attempt_id":self.attempt,"inputs":self.inputs,"mode":mode,
                      "evidence_output":evidence_output}
            initial_lane="app.evidence."+evidence_output+".production_initial_complete" if mode=="evidence" else "app.open"
            row={"lane":initial_lane,"workflow_transport":self.transport,
                "fixture_id":self.root.name,"app_mode":mode,"dimensions":{"cohort":self.cohort["cohort"],
                "case":self.case,"sample":0,"read_paths":len(self.paths),
                **({"requested_output":evidence_output,"read_stage":"terminal"} if mode=="evidence" else {})},
                "wall_ns":None,"transport_wall_ns":None,"error":"initial_response_not_validated","output":None,
                "stage":"consumer_initialization","operation_sent":False,"pending_operation":pending_operation,
                "config":config,"child_exit_code":None,"raw_response_hex":None,
                "stderr_observation":"Inherited outer stderr; not captured per child call.",
                "transport_boundary":"Before spawn through initial response validation; no operation message sent."}
            self.samples.append(row)
            proc=None
            line=None
            started=time.perf_counter_ns()
            try:
                # Binary JSONL preserves malformed UTF-8 bytes as well as invalid JSON.
                proc = subprocess.Popen([str(self.options.held),json.dumps(config)],stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,stderr=None,cwd=self.root,env=self.env(who))
                self.children[key] = proc  # Existing failure cleanup must also know this child.
                line=proc.stdout.readline()
                row.update(transport_wall_ns=time.perf_counter_ns()-started,
                    response_line_bytes=len(line),child_exit_code=proc.poll())
                assert line, ("held consumer ended during initialization", row["child_exit_code"])
                first = json.loads(line)
                if isinstance(first,dict): row["wall_ns"]=first.get("wall_ns")
                assert first["ok"], first
                if mode=="evidence": self.assert_evidence_output(first["output"],evidence_output)
                row.update(error=None,wall_ns=first["wall_ns"],output=first["output"],acquisition_ns=first["acquisition_ns"],
                    output_bytes=first["output_bytes"],boundary=first["boundary"],stage="completed")
            except BaseException as error:
                row.update(error=repr(error),transport_wall_ns=time.perf_counter_ns()-started,
                    child_exit_code=None if proc is None else proc.poll(),
                    raw_response_hex=None if line is None else line.hex())
                raise
            row["transport_wall_ns"]=time.perf_counter_ns()-started
            row.pop("raw_response_hex"); row.pop("pending_operation"); row.pop("config")
        return self.children[key]
    def app(self, operation, request=None, who="rf-implementer", mode=None, evidence_output="current_and_plan"):
        if mode is None: mode = "mutation" if request is not None else "evidence"
        proc = self.held(who, mode, evidence_output,{"operation":operation,"request":request})
        lane=("app.evidence."+evidence_output+".production_refresh_complete" if operation=="refresh"
              else "app."+operation+".production_held") if mode=="evidence" else "app."+operation
        row={"lane":lane,"workflow_transport":self.transport,
            "fixture_id":self.root.name,"app_mode":mode,"dimensions":{"cohort":self.cohort["cohort"],
            "case":self.case,"sample":0,"read_paths":len(self.paths),
            **({"requested_output":evidence_output,"read_stage":"terminal"} if mode=="evidence" else {})},
            "wall_ns":None,"transport_wall_ns":None,"error":"response_not_validated","output":None,
            "operation":operation,"actor":who,"request":request,"stage":"request_send_or_receive",
            "child_exit_code":None,"raw_response_hex":None,
            "stderr_observation":"Inherited outer stderr; not captured per child call.",
            "transport_boundary":"Before JSONL request encoding through response validation; initialization excluded.",
            "boundary":"held Application public decode/execute or materialized getter plus JSON serialization; no private phases"}
        self.samples.append(row)
        line=None
        started = time.perf_counter_ns()
        try:
            message=(json.dumps({"operation":operation,"request_json":None if request is None else json.dumps(request)})+"\n").encode()
            row["request_message_bytes"]=len(message)
            proc.stdin.write(message); proc.stdin.flush()
            line = proc.stdout.readline()
            row.update(transport_wall_ns=time.perf_counter_ns()-started,
                response_line_bytes=len(line),child_exit_code=proc.poll(),stage="response_validation")
            assert line, ("held consumer ended", row["child_exit_code"])
            response = json.loads(line)
            if isinstance(response,dict): row["wall_ns"]=response.get("wall_ns")
            assert response["ok"], response
            if mode=="evidence": self.assert_evidence_output(response["output"],evidence_output)
            row.update(error=None,wall_ns=response["wall_ns"],output=response["output"],acquisition_ns=response["acquisition_ns"],
                output_bytes=response["output_bytes"],stage="completed")
        except BaseException as error:
            row.update(error=repr(error),transport_wall_ns=time.perf_counter_ns()-started,
                child_exit_code=proc.poll(),raw_response_hex=None if line is None else line.hex())
            raise
        row["transport_wall_ns"]=time.perf_counter_ns()-started
        row.pop("raw_response_hex"); row.pop("request")
        return row["output"]
    def mutation(self, group, action, request, who="rf-implementer", measured=True):
        if self.transport == "app" and (group,action) in {
            ("evidence","record"),("attempt","start"),("attempt","checkpoint"),("attempt","submit"),
            ("attempt","review"),("attempt","resume"),("attempt","abort"),("release","reconcile"),
            ("finding","record"),("finding","link-corrective"),("finding","resolve")}:
            return self.app(group+"."+action,request,who)
        return self.cli(group,action,request,who,measured)
    def status(self):
        return self.cli("status","project")
    def current(self, measured=False):
        return self.cli("attempt","current",{"schema_version":1,"task_id":"T-1"},measured=measured)
    def save_git(self, message):
        git(self.root,"add","."); git(self.root,"commit","-q","-m",message)
    def plan(self, revision, state):
        p = {"schema_version":1,"id":"P","project_id":"V01","revision":revision,"state":state,
            "goal":"Deliver the declared two native outcomes","observable_success":["V-A and V-B pass for the fixed input"],
            "non_goals":["No additional product behavior"],"constraints":["One Task and deterministic repository inputs"],
            "assumptions":["Local disposable repository"],"unacceptable_failures":["False evidence or false Accepted"],
            "requirements":[{"id":"R-1","title":"Deliver both outcomes","kind":"behavior","owner_task_id":"T-1"}],
            "milestones":[{"id":"M-1","title":"Delivered","outcome":"Both outcomes are Accepted",
                          "exit_conditions":["Accepted Task and resolved blockers"],"task_ids":["T-1"]}],
            "dependencies":[],"selected_frontier":["T-1"],"sources":[]}
        refs = [{"kind":"goal"}]
        for section in ["observable_success","non_goals","constraints","assumptions","unacceptable_failures"]:
            refs += [{"kind":"text","section":section,"text_digest":digest(packed(t))} for t in p[section]]
        refs += [{"kind":"requirement","requirement_id":"R-1"},{"kind":"milestone_outcome","milestone_id":"M-1"}]
        refs += [{"kind":"milestone_exit","milestone_id":"M-1","text_digest":digest(packed(t))}
                 for t in p["milestones"][0]["exit_conditions"]]
        p["responsibility_contract"]={"version":1,"definitions":[{"id":"fixture-delivery","source_refs":refs,
            "owner_task_id":"T-1","required_support":{"kind":"all_tasks"}}]}
        return p
    def plan_write(self, group, action, extra, who="rf-planner"):
        modern = action != "select"
        request = {"schema_version":3 if modern else 1,"actor":actor(who),"operation_id":self.opid(),
                   "expected_root":self.status()["planning_root"],**extra}
        if modern: request["participants"]=self.participant(who)
        return self.cli(group,action,request,who)
    def bootstrap(self):
        self.cli("init","project",{"schema_version":1,"project":{"schema_version":1,"id":"V01","name":"RF isolated cohort"},
            "markdown_body":"# Disposable RF cost fixture","actor":actor("rf-bootstrap"),"operation_id":self.opid()})
        self.plan_write("draft","plan-save",{"confirmation":FIXTURE_LIMIT,"previous":None,
            "candidate":self.plan(1,"draft"),"markdown_body":"# Plan draft"})
        self.plan_write("plan","freeze",{"confirmation":FIXTURE_LIMIT,"previous":pref(1),
            "candidate":self.plan(2,"frozen"),"markdown_body":"# Plan frozen"})
        base = {"schema_version":3,"frozen_ref":pref(2),"previous":None}
        matrix = self.cli("plan","review-packet",base)
        results=[]
        for i in range(len(matrix["packets"])):
            reviewer="rf-plan-reviewer-"+str(i)
            disposition={"packet_index":i,"reviewer":actor(reviewer),"findings":[]}
            proposed=self.cli("plan","review-packet",{**base,"statement_request":{
                "transmitter":actor("rf-planner"),"disposition":disposition}},"rf-planner")
            disposition["source"]=self.source(reviewer,proposed["source_statement"]["statement"])
            results.append(disposition)
        self.plan_write("plan","approve",{"confirmation":FIXTURE_LIMIT,
            "review":{"frozen_ref":pref(2),"previous":None,"results":results},
            "candidate":self.plan(3,"approved"),"markdown_body":"# Plan approved",
            "human_approval":{"actor":actor("rf-fixture-human"),"statement":FIXTURE_LIMIT}})
        self.plan_write("plan","select",{"confirmation":FIXTURE_LIMIT,"previous_selection":None,
            "selected_plan":pref()},"rf-fixture-human")
        self.approve_task(3)
        self.save_git("RF public declarations")
    def task(self, revision, state):
        return {"schema_version":1,"task_id":"T-1","revision":revision,"state":state,
            "goal":"Produce both native outcomes","in_scope":["Implement the fixed native outcomes"]+
                (["Correct blocking Finding F-BLOCK"] if revision>3 else []),
            "out_of_scope":["Other Tasks"],"allowed_paths":["src/task-0.rs"],"owned_requirements":["R-1"],
            "integration_outcome":None,"semantic_inventory":None,
            **({"workset_policy":{"version":1,"profile":"none","effective_rules":[],
                "canonical_projection":"verified-authority-v1"}} if self.options.same_root else {}),
            "acceptance":[{"id":"AC-1","requirement_ids":["R-1"],"scenario":"success","statement":"Both native outcomes pass"}],
            "verifications":[{"id":row["verification_id"],"acceptance_ids":["AC-1"],"tier":row["tier"],
                "procedure":("Run exact native and adapter with declared repository and environment checks"
                    if row["verification_id"]=="V-A" else
                    "Observe native behavior and source results through the complete adapter capture"
                    if self.h1 else "Observe native arithmetic and source result through the same adapter")}
                for row in self.cohort["obligations"]],
            "stop_conditions":["Stop if inputs or expected outcomes disagree"]}
    def task_write(self, action, extra, source=None):
        request={"schema_version":3,"actor":actor("rf-preparer"),"operation_id":self.opid(),
                 "expected_root":self.status()["task_spec_state_root"],"confirmation":None,**extra}
        if source is None: request["participants"]=self.participant("rf-preparer")
        else: request.update(source)
        return self.cli("task",action,request,"rf-preparer")
    def approve_task(self, approved):
        draft, frozen = approved-2, approved-1
        prep=self.cli("task","preparation-context",{"schema_version":1,"plan_ref":pref(),"task_id":"T-1"})["context"]
        assert prep["responsibilities"]["status"]=="known", prep
        definitions=prep["eligible_milestone_definitions"]+prep["responsibilities"]["definitions"]
        bindings=[{"definition_id":x["id"],"verification_ids":["V-A","V-B"]} for x in definitions]
        assert len({x["definition_id"] for x in bindings})==len(bindings)
        risk={"flags":["runtime"],"rationale":"Real native runtime observations"}
        self.task_write("save",{"plan_ref":pref(),"previous":None if draft==1 else tref(approved-3),
            "confirmation":FIXTURE_LIMIT if draft>1 or self.options.same_root else None,
            "candidate":self.task(draft,"draft"),"risk":risk,"milestone_bindings":bindings,"markdown_body":"# Task draft"})
        self.task_write("freeze",{"previous_frozen":None,"previous_draft":tref(draft),"frozen_ref":None,
            "candidate":self.task(frozen,"frozen"),"risk":risk,"milestone_bindings":bindings,"markdown_body":"# Task frozen"})
        base={"schema_version":3,"approved_plan_ref":pref(),"frozen_ref":tref(frozen),"previous_frozen_ref":None}
        matrix=self.cli("task","review-packet",base)
        for i in range(len(matrix["packets"])):
            reviewer="rf-task-reviewer-"+str(approved)+"-"+str(i)
            proposed=self.cli("task","review-packet",{**base,"statement_request":{"reviewer":actor(reviewer),
                "transmitter":actor("rf-preparer"),"packet_index":i,"findings":[],"correction":None}},"rf-preparer")
            source=self.source(reviewer,proposed["source_statement"]["statement"])
            self.task_write("review-record",{k:v for k,v in {**base,"packet_index":i,"findings":[]}.items()
                if k!="schema_version"},{"reviewer":actor(reviewer),"review_source":source})
        self.task_write("approve",{"previous_frozen":None,"previous_draft":None,"frozen_ref":tref(frozen),
            "candidate":self.task(approved,"approved"),"risk":None,"milestone_bindings":None,"markdown_body":"# Task approved"})
        self.task_revision=approved
        artifact=self.root/".cpb/tasks/T-1/revisions"/(str(approved)+".md")
        model=json.loads(json.loads(next(line[len("model_json = "):] for line in artifact.read_text().splitlines()
                                          if line.startswith("model_json = "))))
        assert (model["task_id"],model["revision"],model["state"])==("T-1",approved,"approved")
        assert [(row["id"],row["tier"]) for row in model["verifications"]]==(
            [("V-A","targeted"),("V-B","runtime")] if self.h1 else
            [("V-A","targeted"),("V-B","targeted")])
        if self.options.same_root:
            assert model["workset_policy"] == {"version":1,"profile":"none","effective_rules":[],
                                               "canonical_projection":"verified-authority-v1"}, model
        else:
            assert model.get("workset_policy") is None, model
        self.approved_task_sources.append({"path":str(artifact),"digest":digest(artifact.read_bytes()),
            "revision":approved,"verifications":model["verifications"],
            "workset_policy":model.get("workset_policy")})
    def start(self, continue_from=None):
        request={"schema_version":3,"source":{"kind":"participation","participants":self.participant("rf-implementer")},
            "operation_id":self.opid(),"actor":actor("rf-implementer"),"expected_root":self.current()["state_root"],
            "attempt_id":self.attempt,"task_id":"T-1","codex_task_source":None,"confirmation":FIXTURE_LIMIT}
        if continue_from is not None:
            request["continue_from"]=continue_from
        self.mutation("attempt","start",request)
        record=self.current()["current"]["record"]
        assert record["attempt"]["task_spec"]==tref(self.task_revision)
        self.start_workspace=record["attempt"]["workspace"]
        assert self.start_workspace["canonical_root"]==str(self.root.resolve()), self.start_workspace
        assert self.start_workspace["implementation_root"]==str(self.impl.resolve()), self.start_workspace
        return record
    def attempt_write(self, action, **extra):
        request={"schema_version":3,"source":{"kind":"continuation"},"operation_id":self.opid(),
            "actor":actor("rf-implementer"),"expected_root":self.current()["state_root"],"attempt_id":self.attempt,**extra}
        if action=="submit":
            request["source"]={"kind":"participation","participants":self.participant("rf-implementer")}
        return self.mutation("attempt",action,request)
    def review(self, verdict):
        who="rf-implementation-reviewer"
        summary="Isolated cost fixture verdict from explicit candidate; "+FIXTURE_LIMIT
        proposal=self.cli("context","review-handoff",{"schema_version":3,"kind":"implementation","task_id":"T-1",
            "statement_request":{"reviewer":actor(who),"transmitter":actor(who),"verdict":verdict,"summary":summary}},who)
        source=self.source(who,proposal["source_statement"]["statement"])
        current=self.current()
        request={"schema_version":3,"source":{"kind":"review","review":{"reviewer":actor(who),"source":source}},
            "operation_id":self.opid(),"actor":actor(who),"expected_root":current["state_root"],
            "attempt_id":self.attempt,"fixed_diff_root":current["current"]["record"]["fixed_diff_root"],
            "verdict":verdict,"summary":summary}
        return self.mutation("attempt","review",request,who)
    def finding(self, identifier, category):
        who="rf-implementation-reviewer"
        draft={"finding_id":identifier,"acceptance_ids":["AC-1"] if category=="current_ac_blocker" else [],
            "category":category,"origin_attempt_id":self.attempt,"plan_ref":pref(),"task_spec_ref":tref(self.task_revision),
            "summary":"Fixed fixture correction is required before declared source outcomes hold" if category=="current_ac_blocker"
                      else "Review fixture requests a nonblocking edge-case recheck without changing candidate"}
        proposed=self.cli("context","review-handoff",{"schema_version":3,"kind":"finding",
            "finding_request":{"reviewer":actor(who),"transmitter":actor(who),"draft":draft}},who)
        source=self.source(who,proposed["source_statement"]["statement"])
        current=self.cli("finding","current",{"schema_version":1,"plan_ref":pref()})
        return self.mutation("finding","record",{"schema_version":3,"operation_id":self.opid(),"actor":actor(who),
            "expected_root":current["state_root"],"confirmation":None,"origin_role":"reviewer",
            "review_source":{"reviewer":actor(who),"source":source},**draft},who)
    def finding_write(self, action, **extra):
        current=self.cli("finding","current",{"schema_version":1,"plan_ref":pref()})
        return self.mutation("finding",action,{"schema_version":1,"operation_id":self.opid(),
            "actor":actor("rf-implementer"),"expected_root":current["state_root"],
            "confirmation":None,"finding_id":"F-BLOCK",**extra})
    def run_evidence(self):
        if self.h1:
            before=self.cli("evidence","verification-plan",{"schema_version":1,"task_id":"T-1",
                "attempt_id":self.attempt,"inputs":self.inputs},measured=True)
            self.samples[-1]["dimensions"].update(read_stage="before_first_run",comparison="prerequisite_negative")
            steps={row["verification_id"]:row for row in before["steps"]}
            assert set(steps)=={"V-A","V-B"}, before
            assert steps["V-A"]["state"]["status"]=="fresh_required", before
            assert steps["V-B"]["state"]=={"status":"blocked","reason":"prerequisite_unsatisfied",
                                          "blocker_step_ids":["V-A"]}, before
            assert before["prerequisite_edges"]==[{"from":"V-A","to":"V-B"}], before
        for run in range(self.cohort["runs"]):
            raw=self.raw/("run-%02d"%run); raw.mkdir()
            env={"PATH":"/ng006-no-tools","TMPDIR":str(raw),"ROLE":"native","NEEDED_VALUE":"native-required",
                 "PASS_RUNS":str(self.cohort["runs"]),"OMIT_B":"0"}
            started=time.perf_counter_ns()
            native=subprocess.run([str(self.options.python),"fixtures/native.py"],cwd=self.impl,env=env,capture_output=True)
            for name,data in [("native.stdout",native.stdout),("native.stderr",native.stderr)]: put(raw/name,data)
            native_value=json.loads(native.stdout)
            assert native.returncode==0 and native_value["tests"]=={"V-A":True,"V-B":True}, native_value
            binding=digest(packed({"kind":"rf-external-observation","root":str(self.root),"attempt":self.attempt,"run":run,
                                  "manifest":digest(packed(self.manifest))}))
            header={"kind":"evidence_adapter_input","schema_version":1,"run_binding_root":binding,
                "stdout_length":len(native.stdout),"stderr_length":len(native.stderr),
                "native":{"stdout":{"digest":digest(native.stdout)},"stderr":{"digest":digest(native.stderr)}}}
            adapter_env={**env,"ROLE":"adapter","NEEDED_VALUE":"adapter-required"}
            adapter=subprocess.run([str(self.options.python),"fixtures/adapter.py"],cwd=self.impl,env=adapter_env,
                input=packed(header)+b"\n"+native.stdout+native.stderr,capture_output=True)
            for name,data in [("adapter.stdout",adapter.stdout),("adapter.stderr",adapter.stderr)]: put(raw/name,data)
            observed=json.loads(adapter.stdout)
            assert adapter.returncode==0 and observed["run_binding_root"]==binding
            assert observed["native_stdout_digest"]==digest(native.stdout) and observed["native_stderr_digest"]==digest(native.stderr)
            tests=observed["tests"]
            assert len(tests)==2 and {x["verification_id"] for x in tests}=={"V-A","V-B"}
            for test in tests:
                assert test["test_id"]=="native-"+test["verification_id"] and test["termination"]=="passed" and test["assertions"]>0
            self.note("external.native_adapter",started,{"native":native_value,"adapter":observed},
                      run_ordinal=run,prior_completed_runs=run,comparison="no_equivalent_whole")
            self.native.append({"run_ordinal":run,"raw_root":str(raw),"native_exit":native.returncode,"adapter_exit":adapter.returncode,
                                "native":native_value,"adapter":observed,"adapter_output_digest":digest(adapter.stdout)})
            for declaration in self.inputs:
                current=self.cli("evidence","current",measured=True)
                request={"schema_version":1,"operation_id":self.opid(),"actor":actor("rf-implementer"),"project_id":"V01",
                    "task_id":"T-1","verification_id":declaration["verification_id"],"attempt_id":self.attempt,
                    "evidence_id":"E-"+declaration["verification_id"]+"-"+str(run),"expected_state_root":current["state_root"],
                    "observation":{"schema_version":1,"result":"pass","exit_code":adapter.returncode,
                        "output_digest":digest(adapter.stdout),"observation":"Actual native+adapter raw capture "+str(raw)+"; "+FIXTURE_LIMIT,
                        "declared_hermeticity":"hermetic","input_declaration":declaration}}
                self.mutation("evidence","record",request)
                self.samples[-1]["dimensions"].update(run_ordinal=run,prior_completed_runs=run,
                    verification_id=declaration["verification_id"])
        self.audit_records()
    def audit_records(self):
        headers=[]; pages=[]; continuation=None
        while True:
            request={"schema_version":1,"scope":"whole_project","limit":4096}
            if continuation is not None: request["continuation"]=continuation
            page=self.cli("evidence","history",request)
            assert page["history"]["record_count"]==self.cohort["runs"]*2
            headers += [row for row in page["history"]["items"] if row["kind"]=="record_header"]
            pages.append(page)
            continuation=page["continuation"]
            if continuation is None: break
        expected={"E-"+v+"-"+str(run):self.native[run]["adapter_output_digest"]
                  for run in range(self.cohort["runs"]) for v in ["V-A","V-B"]}
        assert len(headers)==len(expected)
        assert {x["header"]["manifest"]["evidence_id"] for x in headers}==set(expected)
        assert len({x["header"]["manifest"]["fixed_diff_root"] for x in headers})==1
        assert len({x["header"]["manifest"]["implementation_commit"] for x in headers})==1
        for row in headers:
            manifest=row["header"]["manifest"]
            assert manifest["result"]=="pass" and manifest["exit_code"]==0
            assert manifest["class"]==("runtime" if self.h1 and manifest["verification_id"]=="V-B" else "targeted")
            assert manifest["task_spec_ref"]==tref(self.task_revision)
            assert manifest["output_digest"]==expected[manifest["evidence_id"]]
            assert row["counts"]["/manifest/read_entries"]==len(self.paths)
            assert row["counts"]["/command/request/observation/input_declaration/read_paths"]==len(self.paths)
        put(self.raw/"evidence-original-pages.json",packed(pages))
    def finding_header(self, identifier):
        history=self.cli("finding","history",{"schema_version":1,"plan_ref":pref(),"limit":4096})
        rows=[r["header"] for r in history["page"]["items"]
              if r["kind"]=="record_header" and r["header"]["finding_id"]==identifier]
        assert len(rows)==1, history
        return rows[0]
    def evidence_views(self):
        query={"schema_version":1,"task_id":"T-1","attempt_id":self.attempt,"inputs":self.inputs}
        for repeat in range(self.options.read_repeats):
            if self.transport=="app":
                for selection in ["current","verification_plan","current_and_plan"]:
                    self.app("evidence."+selection,evidence_output=selection)
                    self.samples[-1]["dimensions"].update(read_repeat=repeat)
                    self.app("refresh",evidence_output=selection)
                    self.samples[-1]["dimensions"].update(read_repeat=repeat,fresh_evaluation=True)
                continue
            else:
                current=self.cli("evidence","current",measured=True)
                self.samples[-1]["dimensions"].update(read_stage="terminal",read_repeat=repeat)
                plan=self.cli("evidence","verification-plan",query,measured=True)
                self.samples[-1]["dimensions"].update(read_stage="terminal",read_repeat=repeat)
                started=time.perf_counter_ns()
                complete={"current":self.cli("evidence","current"),
                    "verification_plan":self.cli("evidence","verification-plan",query)}
                encoded=packed(complete)
                wall_ns=time.perf_counter_ns()-started
                self.assert_evidence_plan(complete["verification_plan"])
                assert len(complete["current"]["current"]["rows"])==2
                self.samples.append({"lane":"cli.evidence.current_and_plan_complete",
                    "workflow_transport":self.transport,"fixture_id":self.root.name,
                    "dimensions":{"cohort":self.cohort["cohort"],"case":self.case,"sample":0,
                        "read_paths":len(self.paths),"read_stage":"terminal","read_repeat":repeat},
                    "wall_ns":wall_ns,"output_bytes":len(encoded),"output":complete,"error":None,
                    "boundary":"sequential current then plan including both complete process captures, caller encoding/decoding and combined serialization; parent persistence excluded; not atomic"})
            self.samples[-1]["dimensions"].update(read_stage="terminal",read_repeat=repeat)
            assert len(current["current"]["rows"])==2
            self.assert_evidence_plan(plan)
    def assert_evidence_output(self, output, selection):
        if selection=="current":
            assert len(output["current"]["rows"])==2
        elif selection=="verification_plan":
            self.assert_evidence_plan(output)
        else:
            assert selection=="current_and_plan"
            assert len(output["current"]["current"]["rows"])==2
            self.assert_evidence_plan(output["verification_plan"])
    def assert_evidence_plan(self, plan):
        steps={row["verification_id"]:row for row in plan["steps"]}
        assert len(plan["steps"])==2 and set(steps)=={"V-A","V-B"}, plan
        assert steps["V-A"]["class"]=="targeted" and steps["V-A"]["state"]["status"]=="reusable", plan
        if self.h1:
            assert steps["V-B"]["class"]=="runtime", plan
            assert steps["V-B"]["state"]=={"status":"fresh_required","reason":"runtime"}, plan
            assert plan["prerequisite_edges"]==[{"from":"V-A","to":"V-B"}], plan
        else:
            assert steps["V-B"]["class"]=="targeted", plan
            assert all(row["state"]["status"]=="reusable" for row in plan["steps"]), plan
            assert plan["prerequisite_edges"]==[], plan
    def assert_release(self, output, ready):
        assert self.h1 is ready
        assert output["ready_for_reconciliation"] is ready, output
        assert output["reconciliation"]["ready_for_reconciliation"] is ready, output
        capabilities=output["capability_rows"]; requirements=output["requirement_rows"]
        assert len(capabilities)==len(requirements)==1, output
        capability=capabilities[0]; requirement=requirements[0]
        assert capability["task_id"]=="T-1" and requirement["owner_task_id"]=="T-1"
        assert requirement["requirement_id"]=="R-1"
        assert capability["source"]["attempt_id"]==self.attempt
        assert capability["source"]["task_spec_ref"]==tref(self.task_revision)
        assert capability["active_task_blocker_roots"]==capability["active_plan_blocker_roots"]==[]
        assert capability["dependency_ready"] is True and capability["dependency_task_ids"]==[]
        rows=capability["verification_rows"]
        assert [(r["verification_id"],r["tier"],r["evidence_class"],r["evidence_status"],r["block_reason"])
                for r in rows]==(
            [("V-A","targeted","targeted","proven",None),("V-B","runtime","runtime","proven",None)]
            if ready else
            [("V-A","targeted","targeted","proven",None),("V-B","targeted","targeted","proven",None)]), output
        for row in [capability,requirement]:
            assert row["release_eligible"] is ready and row["test_evidence_roots"], output
            assert row["block_reasons"]==([] if ready else ["missing_behavior_evidence"]), output
            if ready:
                assert len(row["test_evidence_roots"])==len(row["behavior_evidence_roots"])==1
                assert row["test_evidence_roots"]==[rows[0]["evidence_record_root"]]
                assert row["behavior_evidence_roots"]==[rows[1]["evidence_record_root"]]
            else:
                assert len(row["test_evidence_roots"])==2 and row["behavior_evidence_roots"]==[], output
    def targeted_release_diagnostic(self):
        assert not self.h1
        output=self.cli("release","snapshot",measured=True)
        self.samples[-1]["dimensions"].update(comparison="policy_difference_only_not_H1_performance")
        self.assert_release(output,False)
        return output
    def submit(self):
        self.attempt_write("checkpoint",summary="Fix source candidate before actual evidence capture")
        git(self.impl,"add","src/task-0.rs")
        git(self.impl,"commit","-q","-m","RF fixed implementation candidate")
        self.attempt_write("submit")
    def accepted(self):
        record=self.current()["current"]["record"]
        assert record["attempt"]["state"]=="accepted", record
        return record
    def assert_handoff(self, output):
        assert output["attempt"]["current"]["record"]["attempt"]["state"]=="accepted"
        assert output["execution_handoff"]["allowed_actions"]["actions"]==[]
        if "capsule" in output:
            assert output["capsule"]["allowed_actions"]["actions"]==[]
        self.assert_evidence_plan(output["verification_plan"])
        self.assert_release(output["release"],True)
        release=output["release"]
        assert release["attempt_state_root"]==output["attempt"]["state_root"]
        assert release["evidence_state_root"]==output["evidence_current"]["state_root"]
        assert release["reconciliation"]["finding_state_root"]==output["finding"]["state_root"]
        if "version" in output:
            assert release["authority_last_sequence"]==output["version"]["prefix"]["last_sequence"]
            assert release["authority_last_event_digest"]==output["version"]["prefix"]["last_digest"]
    def handoff(self):
        assert self.h1
        # Only held batch has a same-cut composite guarantee. Fresh CLI calls
        # remain individual observations; do not relabel them an atomic handoff.
        for repeat in range(self.options.read_repeats):
            self.assert_release(self.app("release.snapshot",mode="release"),True)
            self.assert_release(self.app("refresh",mode="release"),True)
        self.assert_handoff(self.app("refresh",mode="handoff"))
        output=self.app("handoff",mode="handoff")
        self.assert_handoff(output)
        for repeat in range(self.options.read_repeats):
            started=time.perf_counter_ns()
            complete={}
            for key,group,action,request in [
                ("execution_handoff","context","execution-handoff",{"schema_version":1,"mode":"active",
                    "actor":actor("rf-implementer"),"attempt_id":self.attempt,"role":"implementer"}),
                ("attempt","attempt","current",{"schema_version":1,"task_id":"T-1"}),
                ("evidence_current","evidence","current",None),
                ("verification_plan","evidence","verification-plan",{"schema_version":1,"task_id":"T-1",
                    "attempt_id":self.attempt,"inputs":self.inputs}),
                ("finding","finding","current",{"schema_version":1,"plan_ref":pref()}),
                ("release","release","snapshot",None)]:
                complete[key]=self.cli(group,action,request,measured=True)
                self.samples[-1]["dimensions"].update(read_stage="postreview",read_repeat=repeat)
            encoded=packed(complete)
            elapsed=time.perf_counter_ns()-started
            self.assert_handoff(complete)
            self.samples.append({"lane":"cli.postreview.complete","workflow_transport":self.transport,
                "fixture_id":self.root.name,"dimensions":{"cohort":self.cohort["cohort"],"case":self.case,
                    "sample":0,"read_paths":len(self.paths),"read_stage":"postreview","read_repeat":repeat,
                    "comparison":"common_output_only; RF runtime fresh_required remains distinct"},
                "wall_ns":elapsed,"output_bytes":len(encoded),"output":complete,"error":None,
                "boundary":"sequential complete common postreview calls, process capture, decode and combined serialization; no atomic-read guarantee"})
        return output
    def release_workflow(self):
        assert self.preflight, "Only the existing 64-path/1-run preflight is extended"
        started=time.perf_counter_ns()
        reviewer,human="rf-cost-release-reviewer","rf-cost-release-human"
        def public(action, request=None):
            if self.transport=="app":
                operation="release.review_handoff" if action=="review-handoff" else "release."+action
                return self.app(operation,request,who=human,mode="mutation")
            group="context" if action=="review-handoff" else "release"
            return self.cli(group,action,request,who=human,measured=True)
        before=public("current")
        current=before["current"]
        snapshot=current["current_snapshot"]
        assert current["latest_record"] is None and current["semantic_current"] is False
        assert snapshot["ready_for_reconciliation"] is True
        draft={"schema_version":3,"actor":actor(reviewer),
            "observed_snapshot_root":snapshot["snapshot_root"],
            "release_basis_root":snapshot["release_basis_root"],
            "statement":"Review this exact synthetic H1-preflight Release only; no host acceptance."}
        handoff={"schema_version":3,"kind":"release",
            "release_request":{"review":draft,"transmitter":actor(human)}}
        proposal=public("review-handoff",handoff)
        assert proposal["source_statement"]["status"]=="proposed_input"
        source_started=time.perf_counter_ns()
        source=self.source(reviewer,proposal["source_statement"]["statement"])
        self.note("caller.release.native_source",source_started,source,
            scope="Actual existing Fixture.source encoding/writing; synthetic fixture original, not host review evidence")
        confirmed_request={**handoff,"release_request":{**handoff["release_request"],"source":source}}
        confirmed=public("review-handoff",confirmed_request)
        assert confirmed["status"]=="source_verified_review" and confirmed["human_approval"] is None
        assert confirmed["review"]["actor"]==actor(reviewer)
        assert confirmed["review"]["release_basis_root"]==snapshot["release_basis_root"]
        assert confirmed["review"]["observed_snapshot_root"]==snapshot["snapshot_root"]
        request={"schema_version":3,"operation_id":self.opid(),"actor":actor(human),
            "review_source":source,"project_id":snapshot["project_id"],
            "expected_release_state_root":before["state_root"],
            "release_basis_root":snapshot["release_basis_root"],
            "review":draft,  # The wire input must not include confirmed.review's review_origin.
            "human_approval":{"schema_version":1,"actor":actor(human),
                "observed_snapshot_root":snapshot["snapshot_root"],
                "release_basis_root":snapshot["release_basis_root"],
                "review_confirmation_root":confirmed["review_confirmation_root"],
                "statement":"Approve only this disposable fixture Release; no authorization to release the real project."}}
        pending={"before":before,"handoff":handoff,"proposal":proposal,"source":source,
            "confirmed_request":confirmed_request,"confirmed":confirmed,"request":request,
            "status":"prepared_single_send_pending","completed":False}
        original=self.raw/"release-reconcile-request.json"
        assert not original.exists()
        put(original,packed(request))
        put(self.raw/"release-workflow.json",packed(pending))
        # Exactly one mutation send. A failure retains its exact request/observations.
        reconciled=self.mutation("release","reconcile",request,who=human)
        pending.update(reconciled=reconciled,status="response_received_readback_pending")
        put(self.raw/"release-workflow.json",packed(pending))
        assert reconciled["commit"]=="committed"
        after=public("current")
        pending["after"]=after
        put(self.raw/"release-workflow.json",packed(pending))
        receipt=reconciled["receipt"]
        record=after["current"]["latest_record"]
        assert after["current"]["semantic_current"] is True
        assert record["record_root"]==receipt["record_root"]
        assert after["state_root"]==receipt["resulting_state_root"]
        assert record["review"]==confirmed["review"]
        assert record["human_approval"]==request["human_approval"]
        assert receipt["review_confirmation_root"]==confirmed["review_confirmation_root"]
        assert receipt["event_sequence"]==snapshot["authority_last_sequence"]+1
        output={"before":before,"proposal":proposal,"confirmed":confirmed,"reconciled":reconciled,"after":after}
        encoded=packed(output)
        elapsed=time.perf_counter_ns()-started
        self.samples.append({"lane":"flow.release_current_review_reconcile_current",
            "workflow_transport":self.transport,"fixture_id":self.root.name,
            "dimensions":{"cohort":self.cohort["cohort"],"case":self.case,"sample":0,
                "read_paths":len(self.paths),"completed_runs":len(self.native),"workflow_scope_version":1},
            "wall_ns":elapsed,"output_bytes":len(encoded),"output":output,"error":None,
            "boundary":"Fresh Release current through complete fresh readback and combined serialization; includes source proposal/writing/confirmation, caller formation, original recording, assertions, IPC and intermediate logging. Nested intervals are not additive; final persistence and human thinking time excluded."})
        pending.update(status="committed_and_read_back",completed=True,caller_workflow_ns=elapsed,
                       combined_output_bytes=len(encoded))
        put(self.raw/"release-workflow.json",packed(pending))
    def finish(self):
        for proc in self.children.values():
            proc.stdin.close()
            assert proc.wait()==0
        for row in self.samples:
            row["dimensions"]["diagnostic_preflight"]=self.preflight
            row["dimensions"]["fixture_cohort"]=self.cohort["cohort"]
            row["dimensions"]["same_root"]=self.options.same_root
        aligned=next(row for row in self.samples if row["lane"]=="flow.aligned_mutation_workflow")
        return {"cohort":self.cohort["cohort"],"case":self.case,"sample":0,"transport":self.transport,
            "diagnostic_preflight":self.preflight,"read_paths":len(self.paths),"real_runs":len(self.native),
            "logical_observations":len(self.native)*2,"logical_read_references":len(self.native)*2*len(self.paths),
            "setup_ns":self.setup_ns,"complete_fixture_ns":time.perf_counter_ns()-self.started_ns,
            "workflow_scope_version":3 if self.preflight else 2,
            "release_workflow_appended":self.preflight,
            "aligned_mutation_workflow_ns":aligned["wall_ns"],
            "aligned_mutation_workflow_boundary":aligned["dimensions"]["boundary"],
            "aligned_mutation_workflow_end":aligned["dimensions"]["terminal_state"],
            "aligned_mutation_workflow_execution":"production_cli" if self.transport=="cli" else "production_public_consumer",
            "aligned_mutation_workflow_scope":aligned["dimensions"]["scope"],
            "aligned_mutation_workflow_comparison":"common_outcome_only" if self.options.same_root else "topology_difference_only",
            "setup_scope":"Version 2: construction through public Plan/Task preparation and Git baseline, before initial Attempt Start",
            "complete_fixture_scope":"Construction through final selected workflow and consumer shutdown; includes caller and setup costs",
            "approved_task_sources":self.approved_task_sources,
            "same_root":self.options.same_root,"start_workspace":self.start_workspace,
            "canonical_root":str(self.root),"implementation_root":str(self.impl),"raw_root":str(self.raw),
            "manifest":self.manifest,"manifest_digest":digest(packed(self.manifest)),
            "manifest_stage":"bootstrap_before_attempt; actual fixed input digests are retained in evidence-original-pages.json read_entries",
            "native_observations":self.native,"retained":True,"fixture_source_limit":FIXTURE_LIMIT,
            "hermeticity_limit":"Declared deterministic A/B outcomes over tracked inputs and fixed executable/environment; diagnostic counter does not affect results; no sandbox or at-most-once claim",
            "samples":self.samples}

def main():
    parser=argparse.ArgumentParser()
    for name in ["cpb","held","python","output","exchange"]: parser.add_argument("--"+name,required=True,type=pathlib.Path)
    parser.add_argument("--ng-runtime-manifest",required=True,type=pathlib.Path)
    parser.add_argument("--read-repeats",type=int,default=1)
    parser.add_argument("--cohort",choices=["all","E2","E24","H1","H1-preflight","L1-CR"],default="all",
                        help="Finite journey selection; H1-preflight is 64 paths/1 run, not the formal 12-run cohort")
    parser.add_argument("--same-root",action="store_true",
                        help="E2/H1/H1-preflight/L1-CR: approve verified canonical projection and use one workspace root")
    args=parser.parse_args()
    if args.same_root and args.cohort not in {"E2","H1","H1-preflight","L1-CR"}:
        parser.error("--same-root requires --cohort E2, H1, H1-preflight or L1-CR")
    for name in ["cpb","held","python","exchange","ng_runtime_manifest"]:
        setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.resolve()
    runtime=json.loads(args.ng_runtime_manifest.read_bytes())["native"]
    assert args.python==pathlib.Path(runtime["executable"]).resolve(strict=True)
    assert digest(args.python.read_bytes())==runtime["executable_digest"]
    assert subprocess.check_output([str(args.python),"--version"]).decode().strip()=="Python "+runtime["declared_version"]
    assert args.read_repeats>0
    assert not args.output.exists(), "Use a fresh disposable output directory"
    assert hashlib.sha256(args.cpb.read_bytes()).hexdigest()==RF_BINARY_SHA256
    args.output.mkdir(parents=True)
    def preserve_partial():
        # Failure recovery is an observation packet, never a PASS or cache.
        if not (args.output/"report.json").exists():
            put(args.output/"incomplete-observations.json",packed({
                "schema_version":1,"kind":"ng006-rf-incomplete","source_commit":RF_COMMIT,
                "completed":False,"cohort_selector":args.cohort,"diagnostic_preflight":args.cohort=="H1-preflight",
                "same_root":args.same_root,
                "fixtures":[{"root":str(f.root),"implementation_root":str(f.impl),
                             "approved_task_sources":f.approved_task_sources,
                             "raw_root":str(f.raw),"case":f.case,"cohort":f.cohort["cohort"],
                             "samples":f.samples,"native_observations":f.native} for f in CREATED]}))
        for f in CREATED:
            for proc in f.children.values():
                if proc.poll() is None:
                    proc.stdin.close()
                    try: proc.wait(timeout=15)
                    except subprocess.TimeoutExpired: proc.terminate()
    atexit.register(preserve_partial)
    exchange=json.loads(args.exchange.read_bytes())
    assert exchange["id"]=="NG006-COST-EXCHANGE-2"
    cohorts={x["cohort"]:x for x in exchange["cohorts"]}
    assert set(cohorts)=={"E2","E24","H1"}
    assert (cohorts["E2"]["paths"],cohorts["E2"]["runs"])==(4,1)
    assert (cohorts["E24"]["paths"],cohorts["E24"]["runs"])==(64,12)
    assert (cohorts["H1"]["paths"],cohorts["H1"]["runs"])==(64,12)
    for key in ["native","adapter","files","source"]:
        assert cohorts["E24"][key]==cohorts["H1"][key], key
    preflight=json.loads(json.dumps(cohorts["H1"]))
    preflight.update(cohort="H1-preflight",runs=1)
    preflight["environment"]["PASS_RUNS"]="1"
    cohorts["H1-preflight"]=preflight
    selected=lambda name: args.cohort=="all" or args.cohort==name
    reports=[]
    for transport in ["cli","app"]:
        if selected("E2"):
            small=Fixture(args,cohorts["E2"],transport,"E2-L1-pass")
            workflow_started=time.perf_counter_ns()
            small.start()
            started=time.perf_counter_ns()
            put(small.impl/"src/task-0.rs",cohorts["E2"]["source"])
            small.submit(); small.run_evidence(); small.review("pass")
            accepted=small.accepted()
            small.note("flow.aligned_mutation_workflow",workflow_started,{"record":accepted},
                boundary="before_initial_start_input_through_terminal_state_assertion",terminal_state="accepted",
                scope="Initial Start through Accepted assertion; includes necessary Evidence, Git, caller input formation, assertions and logging; excludes terminal read suites and teardown")
            small.evidence_views()
            small.note("flow.L1_pass",started,{"record":accepted},workflow_scope_version=2,
                       scope="After initial Start through product edit, Submit, real Evidence, Accepted and terminal Evidence reads; version 2 moves terminal reads after acceptance")
            reports.append(small.finish())
        if selected("E24"):
            evidence=Fixture(args,cohorts["E24"],transport,"E24-evidence")
            workflow_started=time.perf_counter_ns()
            evidence.start()
            started=time.perf_counter_ns()
            put(evidence.impl/"src/task-0.rs",cohorts["E24"]["source"])
            evidence.submit(); evidence.run_evidence(); evidence.review("pass")
            accepted=evidence.accepted()
            evidence.note("flow.aligned_mutation_workflow",workflow_started,{"record":accepted},
                boundary="before_initial_start_input_through_terminal_state_assertion",terminal_state="accepted",
                scope="Initial Start through Accepted assertion; includes necessary Evidence, Git, caller input formation, assertions and logging; excludes terminal read suites and teardown")
            evidence.evidence_views()
            negative=evidence.targeted_release_diagnostic()
            evidence.note("flow.E24",started,
                {"snapshot_root":negative["snapshot_root"],"ready_for_reconciliation":negative["ready_for_reconciliation"]},
                comparison="Evidence reads comparable; targeted Release is a policy diagnostic, not H1",
                workflow_scope_version=2,
                scope="After initial Start through product edit, Submit, real Evidence, Accepted, terminal Evidence reads and targeted Release diagnostic")
            reports.append(evidence.finish())
        h1_name="H1-preflight" if args.cohort=="H1-preflight" else "H1"
        if selected("H1") or args.cohort=="H1-preflight":
            large=Fixture(args,cohorts[h1_name],transport,h1_name+"-F1")
            workload_started=time.perf_counter_ns()
            first=large.start()
            original_base=first["attempt"]["base_commit"]
            put(large.impl/"src/task-0.rs","// implemented\n")
            large.submit()
            started=time.perf_counter_ns()
            large.finding("F-BLOCK","current_ac_blocker")
            blocker=large.finding_header("F-BLOCK")
            assert (blocker["origin_role"],blocker["severity"],blocker["impact"])==("reviewer","blocking","task")
            large.review("changes_requested")
            large.attempt_write("abort",reason="Use a new approved corrective TaskSpec in the isolated F1 fixture")
            aborted=large.current()["current"]["record"]
            assert aborted["attempt"]["id"]=="A1" and aborted["attempt"]["state"]=="aborted", aborted
            large.approve_task(6)
            large.finding_write("link-corrective",corrective_kind="task_spec",corrective_task_spec_ref=tref(6))
            large.save_git("RF corrective declarations and prior candidate")
            large.attempt="A2"
            successor=large.start("A1" if args.same_root else None)
            if args.same_root:
                assert successor["continue_from"]["attempt_id"]=="A1", successor
                assert successor["continue_from"]["record_root"]==aborted["record_root"], successor
                assert successor["attempt"]["base_commit"]==original_base, successor
            put(large.impl/"src/task-0.rs",cohorts[h1_name]["source"])
            large.submit(); large.run_evidence(); large.review("pass"); large.accepted()
            large.finding_write("resolve",proof_kind="accepted_attempt",proof_attempt_id="A2")
            resolved=large.finding_header("F-BLOCK")
            assert resolved["state"]=="resolved" and resolved["corrective_task_spec_ref"]==tref(6)
            assert resolved["resolution_attempt_id"]=="A2"
            large.note("flow.aligned_mutation_workflow",workload_started,resolved,
                boundary="before_initial_start_input_through_terminal_state_assertion",terminal_state="resolved",
                scope="Initial Start through corrective Finding Resolve assertion; includes CR/Abort, new Approved corrective Task, exact same-root continuation, necessary Evidence, Git and caller work; excludes terminal read suites and teardown",
                comparison="common_outcome_only; RF corrective Task preparation and NG canonical recovery differ")
            large.note("flow.F1",started,resolved,workflow_scope_version=2,
                       scope="After initial Submit through Finding record, legal correction, Accepted and Resolve; terminal Evidence reads now follow Resolve",
                       comparison="common_output_only",corrective_task_spec=tref(6))
            large.evidence_views()
            output=large.handoff()
            large.note("flow.F1_H1_complete",workload_started,
                {"release_snapshot_root":output["release"]["snapshot_root"],
                 "accepted_attempt":output["release"]["capability_rows"][0]["source"]["attempt_id"],
                 "finding_state_root":output["finding"]["state_root"]},
                comparison="Release equivalent_design; postreview common_output_only; RF runtime freshness remains distinct",
                workflow_scope_version=2,
                scope="Version 2: initial Start through product edit/Submit, full F1 correction, Accepted/Resolve, terminal Evidence and complete H1 reads; includes Start and moves terminal Evidence reads after Resolve")
            if large.preflight:
                large.release_workflow()
            reports.append(large.finish())
        if selected("L1-CR"):
            cr=Fixture(args,cohorts["E2"],transport,"L1-CR-resume")
            workflow_started=time.perf_counter_ns()
            cr.start()
            put(cr.impl/"src/task-0.rs",cohorts["E2"]["source"])
            cr.submit()  # CR requires no Evidence; match the NG zero-Evidence precondition.
            fixed=git(cr.impl,"rev-parse","HEAD")
            started=time.perf_counter_ns()
            cr.finding("F-EDGE","edge_case")
            edge=cr.finding_header("F-EDGE")
            assert (edge["origin_role"],edge["severity"],edge["impact"])==("reviewer","minor","none")
            cr.review("changes_requested")
            cr.attempt_write("resume")
            assert git(cr.impl,"rev-parse","HEAD")==fixed
            assert not git(cr.impl,"status","--porcelain","--","src/task-0.rs","fixtures")
            resumed=cr.current()
            assert resumed["current"]["record"]["attempt"]["state"]=="in_progress", resumed
            cr.note("flow.aligned_mutation_workflow",workflow_started,resumed,
                boundary="before_initial_start_input_through_terminal_state_assertion",terminal_state="in_progress",
                scope="Initial Start through nonblocking Finding, ChangesRequested and Resume with state/Git assertions; includes caller input formation and logging; excludes teardown")
            cr.note("flow.L1_CR_resume",started,resumed,finding_record_included=True,
                    scope="After initial Submit through nonblocking Finding, ChangesRequested and Resume assertions")
            reports.append(cr.finish())
    result={"schema_version":1,"kind":"ng006-rf-public-cost-observations",
        "completed":True,"completed_scope":"selected RF journeys only; no RF P3 equivalent or omitted-journey execution claim",
        "full_default_journeys_selected":args.cohort=="all","diagnostic_preflight":args.cohort=="H1-preflight",
        "performance_acceptance":False,"task_acceptance":False,
        "invocation":{"argv":sys.argv,"cohort_selector":args.cohort,"read_repeats":args.read_repeats,
                      "same_root":args.same_root,
                      "completed_journeys":[r["case"]+"-"+r["transport"] for r in reports]},
        "source":{"commit":RF_COMMIT,
        "cpb_binary":str(args.cpb),"cpb_digest":digest(args.cpb.read_bytes()),"held_binary":str(args.held),
        "held_digest":digest(args.held.read_bytes()),"consumer_source_digest":digest(pathlib.Path(__file__).read_bytes()),
        "exchange_digest":digest(args.exchange.read_bytes()),
        "ng_runtime_manifest":str(args.ng_runtime_manifest),"ng_runtime_manifest_digest":digest(args.ng_runtime_manifest.read_bytes())},
        "limitations":[FIXTURE_LIMIT,"Uninstrumented fixed RF private work/phase counts are unknown.",
            "The same-root E2/H1/H1-preflight/L1-CR option uses a newly Approved verified-authority-v1 Task policy and explicit confirmation. F1 A2 continues the exact Aborted A1 and preserves its delivery base. Separate-worktree observations remain topology-difference diagnostics.",
            "E2/E24 are targeted/targeted. Independent H1 uses targeted/runtime and A->B; fresh_required(runtime) is not NG current satisfied.",
            "H1-preflight uses 64 paths/1 run and the full legal F1/Accepted/Resolve lifecycle; it is not the formal 64-path/12-run performance cohort.",
            "Preflight complete-fixture version 3 appends current/source proposal/native fixture source/confirmation/reconcile/current after the existing version-2 F1/H1 span. The separate encompassing caller span and individual public calls overlap; never add them.",
            "Release review and approval are actual synthetic gate inputs only, not real host review or permission to release the real project; human thinking time is unmeasured.",
            "Fixed RF private owner payload/content, ancestry-original and physical I/O sizes remain unknown; no new source open or probe is used to fill them. Complete D CLI cost is unmeasured.",
            "Measured RF transport rows precede decode/success assertions; failures retain exact response bytes as hex, request identity, elapsed time and observed child status for the existing incomplete report. App stderr remains inherited and unobserved per call. Only failure handling hex-encodes the already captured bytes; successful responses incur no extra full raw encoding. This reporting is caller overhead, outside CLI process/child public timers; no automatic resend.",
            "Completed means only the selected journeys. Full default RF runs E2/L1 PASS, E24, F1/H1 and L1 CR; P3 has no RF whole equivalent.",
            "workflow_scope_version 2 moves initial Start out of RF setup. aligned_mutation_workflow_ns covers initial Start input through Accepted, Resolve or Resume assertions on both products; it excludes terminal read suites and teardown and is not a complete Task/H1 workflow claim. Complete fixture spans retain all actual work.",
            "Terminal Evidence reads now follow Accepted/Resolve. Old workflow fields have explicit version-2 scope descriptions and are not identical-order historical comparisons.",
            "RF F1 retains CR/Abort and new corrective Task preparation; NG uses canonical recovery and a same-Task successor. Common terminal outcomes do not imply identical intermediate contracts or call counts.",
            "Targeted E24 Accepted Release must remain missing_behavior_evidence; it is a diagnostic, not the H1 performance denominator.",
            "Native+adapter is external orchestration; controlled-run and pending have no whole-operation equivalent.",
            "No ratios, acceptance decisions, reconstructed PASS records, or historical performance claims are generated."],
        "fixtures":[{k:v for k,v in r.items() if k!="samples"} for r in reports],
        "samples":[row for r in reports for row in r["samples"]]}
    put(args.output/"report.json",packed(result))
    print(json.dumps({"report":str(args.output/"report.json"),"fixtures":len(reports),"samples":len(result["samples"])}))
if __name__=="__main__": main()
"#####;

#[allow(dead_code)]
const NG006_RF_HELD_CONSUMER_RS: &str = r#####"// External finite consumer: compile against unchanged RF 9f835 public libraries.
// No private modules, test helpers, Store access, fabricated roots or lease API.
use cpb_app::OpenRequest;
use cpb_app::application::{Application, ApplicationView, ApplicationCommand, ApplicationCommandKind};
use cpb_app::attempt::mutation::AttemptMutationV1;
use cpb_app::context::{self, ContextActionV1, ContextRequestV1};
use cpb_app::finding::api::FindingActionV1;
use cpb_app::read_view::{
    AttemptReadDemand, BatchReadDemand, CapsuleReadDemand, CurrentReadDemand, EvidenceQueryDemand,
    EvidenceQueryOutput, FindingReadDemand, ReleaseReadDemand,
};
use cpb_engine::{ExecutionActorContextV1, ExecutionRoleV1};
use cpb_model::{ActorRef, AttemptId, PlanId, PlanRef, Revision, TaskId};
use serde::{ser::SerializeMap, Serializer};
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};
use std::time::Instant;

type Failure = Box<dyn std::error::Error>;
fn owned_bytes(value: Value) -> Result<Vec<u8>, Failure> {
    let bytes = serde_json::to_vec(&value)?;
    drop(value);
    Ok(bytes)
}
fn output_release(view: &ApplicationView, started: Instant, acquisition_ns: Option<u128>) -> Result<(), Box<dyn std::error::Error>> {
    let encoded = serde_json::to_vec(&view.batch().release().ok_or("unrequested Release")?.snapshot)?;
    output_bytes(encoded, started, acquisition_ns)
}
fn output_bytes(encoded: Vec<u8>, started: Instant, acquisition_ns: Option<u128>) -> Result<(), Box<dyn std::error::Error>> {
    let wall_ns = started.elapsed().as_nanos();
    let decoded: Value = serde_json::from_slice(&encoded)?;
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(
        &mut stdout,
        &json!({"ok":true,"wall_ns":wall_ns,"acquisition_ns":acquisition_ns,
            "output_bytes":encoded.len(),"output":decoded,
            "boundary":"public open/refresh, decoder/execute or getter through complete owned JSON bytes and transient output destruction; borrowed serialization; Release serializes the full typed snapshot inside timer; JSONL transport excluded"}),
    )?;
    writeln!(stdout)?;
    stdout.flush()?;
    Ok(())
}

fn projection_bytes(view: &ApplicationView, mode: &str, evidence_output: &str) -> Result<Vec<u8>, Failure> {
    let batch = view.batch();
    match mode {
        "mutation" => owned_bytes(json!({"version":batch.version(),"mode":mode})),
        "evidence" => {
            match evidence_output {
                "current" => Ok(serde_json::to_vec(batch.evidence_current().ok_or("unrequested current")?)?),
                "verification_plan" => Ok(serde_json::to_vec(batch.evidence_query().ok_or("unrequested Evidence")?
                    .verification_plan.as_ref().ok_or("unrequested plan")?)?),
                "current_and_plan" => {
                    let mut bytes = Vec::new();
                    let mut serializer = serde_json::Serializer::new(&mut bytes);
                    let mut object = serializer.serialize_map(Some(2))?;
                    object.serialize_entry("current", batch.evidence_current().ok_or("unrequested current")?)?;
                    object.serialize_entry("verification_plan", batch.evidence_query().ok_or("unrequested Evidence")?
                        .verification_plan.as_ref().ok_or("unrequested plan")?)?;
                    object.end()?;
                    Ok(bytes)
                }
                _ => Err("unsupported Evidence output".into()),
            }
        }
        "handoff" => {
            let capsule = batch.capsule().ok_or("unrequested Capsule")?;
            let evidence = batch.evidence_query().ok_or("unrequested Evidence")?;
            let mut bytes = Vec::new();
            let mut serializer = serde_json::Serializer::new(&mut bytes);
            let mut object = serializer.serialize_map(Some(10))?;
            object.serialize_entry("version", batch.version())?;
            object.serialize_entry("capsule", capsule.capsule())?;
            object.serialize_entry("execution_handoff", capsule.handoff())?;
            object.serialize_entry("attempt", batch.attempt().current().ok_or("unrequested Attempt")?)?;
            object.serialize_entry("evidence_current", batch.evidence_current().ok_or("unrequested current")?)?;
            object.serialize_entry("evidence_reuse", &evidence.reuse)?;
            object.serialize_entry("verification_plan", &evidence.verification_plan)?;
            object.serialize_entry("finding", batch.finding().current().ok_or("unrequested Finding")?)?;
            object.serialize_entry("release", &batch.release().ok_or("unrequested Release")?.snapshot)?;
            object.serialize_entry("guarantee", "one public BatchReadView; common_output_only versus NG v2")?;
            object.end()?;
            Ok(bytes)
        }
        _ => Err("unsupported projection".into()),
    }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config: Value = serde_json::from_str(
        &std::env::args()
            .nth(1)
            .ok_or("missing RF consumer config")?,
    )?;
    let mode = config["mode"].as_str().ok_or("missing finite mode")?;
    let evidence_output = config["evidence_output"].as_str().unwrap_or("current_and_plan");
    if mode == "evidence" && !matches!(evidence_output, "current" | "verification_plan" | "current_and_plan") {
        return Err("unsupported Evidence output".into());
    }
    let roots = OpenRequest {
        canonical_root: config["canonical_root"]
            .as_str()
            .ok_or("canonical_root")?
            .into(),
        implementation_root: config["implementation_root"]
            .as_str()
            .ok_or("implementation_root")?
            .into(),
    };
    let actor = ActorRef::from_json_v1(&serde_json::to_vec(&config["actor"])?)?;
    let attempt = AttemptId::new(config["attempt_id"].as_str().ok_or("attempt_id")?)?;
    let task = TaskId::new("T-1")?;
    let plan = PlanRef {
        plan_id: PlanId::new("P")?,
        revision: Revision::new(3)?,
    };
    let inputs = serde_json::from_value(config["inputs"].clone())?;
    let demand = match mode {
        "mutation" => BatchReadDemand {
            current: Some(CurrentReadDemand::Summary),
            ..Default::default()
        },
        "release" => BatchReadDemand { release: Some(ReleaseReadDemand::Snapshot), ..Default::default() },
        "evidence" | "handoff" => {
            let mut demand = BatchReadDemand {
                evidence_current: mode == "handoff" || evidence_output != "verification_plan",
                evidence_query: if mode == "handoff" || evidence_output != "current" {
                    Some(EvidenceQueryDemand {
                        task_id: task.clone(),
                        attempt_id: attempt.clone(),
                        inputs,
                        // VerificationPlan still evaluates applicability and Git inputs.
                        // Both is required only by the complete H1 reuse output.
                        output: if mode == "handoff" { EvidenceQueryOutput::Both }
                            else { EvidenceQueryOutput::VerificationPlan },
                    })
                } else { None },
                ..Default::default()
            };
            if mode == "handoff" {
                demand.capsule = Some(CapsuleReadDemand::Active {
                    attempt_id: attempt,
                    actor_context: ExecutionActorContextV1::new(
                        actor,
                        ExecutionRoleV1::Implementer,
                    ),
                });
                demand.attempt = AttemptReadDemand {
                    current: Some(task),
                    ..Default::default()
                };
                demand.finding = FindingReadDemand {
                    current: Some(plan),
                    ..Default::default()
                };
                demand.release = Some(ReleaseReadDemand::Snapshot);
            }
            demand
        }
        _ => return Err("unsupported RF mode".into()),
    };
    let started = Instant::now();
    let mut app = Application::open(roots.clone(), demand)?;
    let mut view = app.read_view();
    let acquisition_ns = started.elapsed().as_nanos();
    if mode == "release" {
        output_release(&view, started, Some(acquisition_ns))?;
    } else {
        output_bytes(projection_bytes(&view, mode, evidence_output)?, started, Some(acquisition_ns))?;
    }
    for line in io::stdin().lock().lines() {
        let line = line?;
        let wire: Value = serde_json::from_str(&line)?;
        let operation = wire["operation"].as_str().ok_or("operation")?;
        let started = Instant::now();
        let mut acquisition_ns = None;
        let bytes = match operation {
            "refresh" => {
                view = app.refresh(&view)?;
                acquisition_ns = Some(started.elapsed().as_nanos());
                if mode == "release" {
                    output_release(&view, started, acquisition_ns)?;
                    continue;
                }
                projection_bytes(&view, mode, evidence_output)?
            }
            "evidence.current_and_plan" => projection_bytes(&view, "evidence", "current_and_plan")?,
            "release.snapshot" => {
                output_release(&view, started, acquisition_ns)?;
                continue;
            }
            "evidence.current" => serde_json::to_vec(
                view.batch()
                    .evidence_current()
                    .ok_or("unrequested Evidence current")?
            )?,
            "evidence.verification_plan" => serde_json::to_vec(
                &view.batch()
                    .evidence_query()
                    .ok_or("unrequested Evidence query")?
                    .verification_plan
            )?,
            "evidence.reuse" => serde_json::to_vec(
                &view.batch()
                    .evidence_query()
                    .ok_or("unrequested Evidence query")?
                    .reuse
            )?,
            "handoff" => {
                let batch = view.batch();
                let capsule = batch.capsule().ok_or("unrequested Capsule")?;
                let evidence = batch.evidence_query().ok_or("unrequested Evidence query")?;
                let release = batch.release().ok_or("unrequested Release")?;
                let mut bytes = Vec::new();
                let mut serializer = serde_json::Serializer::new(&mut bytes);
                let mut object = serializer.serialize_map(Some(10))?;
                object.serialize_entry("version", batch.version())?;
                object.serialize_entry("capsule", capsule.capsule())?;
                object.serialize_entry("execution_handoff", capsule.handoff())?;
                object.serialize_entry("attempt", batch.attempt().current().ok_or("unrequested Attempt")?)?;
                object.serialize_entry("evidence_current", batch.evidence_current().ok_or("unrequested Evidence current")?)?;
                object.serialize_entry("evidence_reuse", &evidence.reuse)?;
                object.serialize_entry("verification_plan", &evidence.verification_plan)?;
                object.serialize_entry("finding", batch.finding().current().ok_or("unrequested Finding")?)?;
                object.serialize_entry("release", &release.snapshot)?;
                object.serialize_entry("guarantee", "one public BatchReadView version; observations grant no write authority")?;
                object.end()?;
                bytes
            }
            "release.current" if mode == "mutation" => {
                // Fresh before/after reading; do not reuse the pre-mutation view.
                let output = cpb_app::release::read(roots.clone(),
                    cpb_app::release::ReleaseReadV1::Current)?;
                let bytes = serde_json::to_vec(output.as_json())?;
                drop(output);
                bytes
            }
            "release.review_handoff" if mode == "mutation" => {
                // Proposal and source verification are distinct public calls.
                let request = ContextRequestV1::from_json_v1(ContextActionV1::ReviewHandoff,
                    wire["request_json"].as_str().ok_or("complete original request")?.as_bytes())?;
                let output = context::execute(roots.clone(), request)?;
                let bytes = serde_json::to_vec(output.as_json())?;
                drop(output);
                bytes
            }
            "evidence.record" | "attempt.start" | "attempt.checkpoint" | "attempt.submit"
            | "attempt.review" | "attempt.resume" | "attempt.abort" | "release.reconcile"
            | "finding.record" | "finding.link-corrective" | "finding.resolve" => {
                if mode != "mutation" {
                    return Err("mutation requires finite mutation mode".into());
                }
                let kind = match operation {
                    "evidence.record" => ApplicationCommandKind::EvidenceRecord,
                    "attempt.start" => ApplicationCommandKind::Attempt(AttemptMutationV1::Start),
                    "attempt.checkpoint" => ApplicationCommandKind::Attempt(AttemptMutationV1::Checkpoint),
                    "attempt.submit" => ApplicationCommandKind::Attempt(AttemptMutationV1::Submit),
                    "attempt.abort" => ApplicationCommandKind::Attempt(AttemptMutationV1::Abort),
                    "attempt.review" => ApplicationCommandKind::Attempt(AttemptMutationV1::Review),
                    "attempt.resume" => ApplicationCommandKind::Attempt(AttemptMutationV1::Resume),
                    "release.reconcile" => ApplicationCommandKind::ReleaseReconcile,
                    "finding.record" => ApplicationCommandKind::Finding(FindingActionV1::Record),
                    "finding.link-corrective" => ApplicationCommandKind::Finding(FindingActionV1::LinkCorrective),
                    "finding.resolve" => ApplicationCommandKind::Finding(FindingActionV1::Resolve),
                    _ => unreachable!(),
                };
                let request =
                    ApplicationCommand::from_json_v1(kind,
                        wire["request_json"].as_str().ok_or("complete original request")?.as_bytes())?;
                let output = app.execute(request)?;
                let bytes = serde_json::to_vec(output.as_json())?;
                drop(output);
                bytes
            }
            _ => return Err("unsupported RF finite operation".into()),
        };
        output_bytes(bytes, started, acquisition_ns)?;
    }
    Ok(())
}
"#####;

#[allow(dead_code)]
const NG006_RF_FIXTURE_EXCHANGE_JSON: &str = r#####"{"adapter_stdin":{"framing":"UTF-8 JSON header plus LF, then exactly stdout_length native stdout bytes then stderr_length native stderr bytes","header":{"kind":"evidence_adapter_input","native":{"stderr":{"digest":"sha256 of actual native stderr"},"stdout":{"digest":"sha256 of actual native stdout"}},"run_binding_root":"actual bound request digest; RF external consumer may label its own observed binding (not canonical NG claim)","schema_version":1,"stderr_length":"actual native stderr bytes","stdout_length":"actual native stdout bytes"}},"cohorts":[{"adapter":"import hashlib, json, os, pathlib, platform, shutil, sys\ncounter = pathlib.Path(os.environ['TMPDIR']) / 'adapter.launches'\nwith counter.open('a') as output:\n    output.write('launch\\n')\nassert os.environ.get('ROLE') == 'adapter'\nassert os.environ.get('NEEDED_VALUE') == 'adapter-required'\nassert os.environ.get('PATH') == '/ng006-no-tools'\nassert os.environ.get('NG006_PARENT_SENTINEL') is None\nassert shutil.which('cargo') is None and shutil.which('rustc') is None\nassert sys.argv == ['fixtures/adapter.py']\nprint(json.dumps({'executable':str(pathlib.Path(sys.executable).resolve()),'argv':sys.argv,'cwd':os.getcwd(),\n    'selected_environment':{key:os.environ.get(key) for key in ['ROLE','NEEDED_VALUE','PATH','NG006_PARENT_SENTINEL']}}),\n    file=sys.stderr, flush=True)\nheader = json.loads(sys.stdin.buffer.readline())\nassert header['kind'] == 'evidence_adapter_input' and header['schema_version'] == 1\nstdout = sys.stdin.buffer.read(header['stdout_length'])\nstderr = sys.stdin.buffer.read(header['stderr_length'])\nassert len(stdout) == header['stdout_length'] and len(stderr) == header['stderr_length']\nstdout_digest = 'sha256:' + hashlib.sha256(stdout).hexdigest()\nstderr_digest = 'sha256:' + hashlib.sha256(stderr).hexdigest()\nassert stdout_digest == header['native']['stdout']['digest']\nassert stderr_digest == header['native']['stderr']['digest']\nnative = json.loads(stdout)\ntests = []\nfor identifier in ['V-A','V-B']:\n    if identifier == 'V-B' and os.environ['OMIT_B'] == '1':\n        continue\n    tests.append({'verification_id':identifier,'test_id':'native-' + identifier,\n        'termination':'passed' if native['tests'][identifier] else 'failed',\n        'assertions':native['assertions'][identifier]})\nresult = {'protocol':'cpbn-ng/1','schema_version':1,'kind':'neutral_evidence_observation',\n    'run_binding_root':header['run_binding_root'],\n    'native_stdout_digest':stdout_digest,'native_stderr_digest':stderr_digest,\n    'native_version':{'status':'observed','value':native['version'],'source':'native_self_report'},\n    'adapter_version':{'status':'observed','value':platform.python_version(),'source':'adapter_self_report'},\n    'tests':tests,'limitations':[\n        'Child self-report is observed output, not authentication of arbitrary adapters.',\n        'The launch counter is observation-only; outcomes use fixed declared repository inputs and real process checks.'\n    ]}\nprint(json.dumps(result), flush=True)\n","cohort":"E2","environment":{"NEEDED_VALUE":"native-required or adapter-required","OMIT_B":"0","PASS_RUNS":"1","PATH":"/ng006-no-tools","ROLE":"native or adapter","TMPDIR":"absolute isolated execution directory"},"files":[{"content":"// implemented\n","path":"src/task-0.rs"},{"content":"ng006-read-input-0\n","path":"fixtures/data-0000.txt"}],"native":"import json, os, pathlib, platform, shutil, sys\ncounter = pathlib.Path(os.environ['TMPDIR']) / 'native.launches'\nwith counter.open('a') as output:\n    output.write('launch\\n')\nnumber = len(counter.read_text().splitlines())\nchecks_a = [\n    pathlib.Path('src/task-0.rs').read_text() == \"// implemented\\n\",\n    os.environ.get('ROLE') == 'native',\n    os.environ.get('NEEDED_VALUE') == 'native-required',\n    os.environ.get('PATH') == '/ng006-no-tools',\n    os.environ.get('NG006_PARENT_SENTINEL') is None,\n    shutil.which('cargo') is None and shutil.which('rustc') is None,\n    sys.argv == ['fixtures/native.py'],\n]\nchecks_b = [2 + 2 == 4, pathlib.Path('src/task-0.rs').read_text() == \"// implemented\\n\"]\nchecks_a.extend([pathlib.Path(\"fixtures/data-0000.txt\").read_text() == \"ng006-read-input-0\\n\"])\nresult = {'raw_marker':'ng006_native_raw_not_canonical_5742',\n    'version':platform.python_version(), 'executable':str(pathlib.Path(sys.executable).resolve()),\n    'argv':sys.argv, 'cwd':os.getcwd(),\n    'selected_environment':{key:os.environ.get(key) for key in ['ROLE','NEEDED_VALUE','PATH','NG006_PARENT_SENTINEL']},\n    'tests':{'V-A':all(checks_a),'V-B':all(checks_b)},\n    'assertions':{'V-A':len(checks_a),'V-B':len(checks_b)}}\nprint(json.dumps(result), flush=True)\nsys.exit(0 if all(checks_a) and all(checks_b) else 7)\n","paths":4,"runs":1,"source":"// implemented\n","obligations":[{"verification_id":"V-A","tier":"targeted","class":"targeted","prerequisites":[]},{"verification_id":"V-B","tier":"targeted","class":"targeted","prerequisites":[]}]},{"adapter":"import hashlib, json, os, pathlib, platform, shutil, sys\ncounter = pathlib.Path(os.environ['TMPDIR']) / 'adapter.launches'\nwith counter.open('a') as output:\n    output.write('launch\\n')\nassert os.environ.get('ROLE') == 'adapter'\nassert os.environ.get('NEEDED_VALUE') == 'adapter-required'\nassert os.environ.get('PATH') == '/ng006-no-tools'\nassert os.environ.get('NG006_PARENT_SENTINEL') is None\nassert shutil.which('cargo') is None and shutil.which('rustc') is None\nassert sys.argv == ['fixtures/adapter.py']\nprint(json.dumps({'executable':str(pathlib.Path(sys.executable).resolve()),'argv':sys.argv,'cwd':os.getcwd(),\n    'selected_environment':{key:os.environ.get(key) for key in ['ROLE','NEEDED_VALUE','PATH','NG006_PARENT_SENTINEL']}}),\n    file=sys.stderr, flush=True)\nheader = json.loads(sys.stdin.buffer.readline())\nassert header['kind'] == 'evidence_adapter_input' and header['schema_version'] == 1\nstdout = sys.stdin.buffer.read(header['stdout_length'])\nstderr = sys.stdin.buffer.read(header['stderr_length'])\nassert len(stdout) == header['stdout_length'] and len(stderr) == header['stderr_length']\nstdout_digest = 'sha256:' + hashlib.sha256(stdout).hexdigest()\nstderr_digest = 'sha256:' + hashlib.sha256(stderr).hexdigest()\nassert stdout_digest == header['native']['stdout']['digest']\nassert stderr_digest == header['native']['stderr']['digest']\nnative = json.loads(stdout)\ntests = []\nfor identifier in ['V-A','V-B']:\n    if identifier == 'V-B' and os.environ['OMIT_B'] == '1':\n        continue\n    tests.append({'verification_id':identifier,'test_id':'native-' + identifier,\n        'termination':'passed' if native['tests'][identifier] else 'failed',\n        'assertions':native['assertions'][identifier]})\nresult = {'protocol':'cpbn-ng/1','schema_version':1,'kind':'neutral_evidence_observation',\n    'run_binding_root':header['run_binding_root'],\n    'native_stdout_digest':stdout_digest,'native_stderr_digest':stderr_digest,\n    'native_version':{'status':'observed','value':native['version'],'source':'native_self_report'},\n    'adapter_version':{'status':'observed','value':platform.python_version(),'source':'adapter_self_report'},\n    'tests':tests,'limitations':[\n        'Child self-report is observed output, not authentication of arbitrary adapters.',\n        'The launch counter is observation-only; outcomes use fixed declared repository inputs and real process checks.'\n    ]}\nprint(json.dumps(result), flush=True)\n","cohort":"E24","environment":{"NEEDED_VALUE":"native-required or adapter-required","OMIT_B":"0","PASS_RUNS":"12","PATH":"/ng006-no-tools","ROLE":"native or adapter","TMPDIR":"absolute isolated execution directory"},"files":[{"content":"// corrected\n","path":"src/task-0.rs"},{"content":"ng006-read-input-0\n","path":"fixtures/data-0000.txt"},{"content":"ng006-read-input-1\n","path":"fixtures/data-0001.txt"},{"content":"ng006-read-input-2\n","path":"fixtures/data-0002.txt"},{"content":"ng006-read-input-3\n","path":"fixtures/data-0003.txt"},{"content":"ng006-read-input-4\n","path":"fixtures/data-0004.txt"},{"content":"ng006-read-input-5\n","path":"fixtures/data-0005.txt"},{"content":"ng006-read-input-6\n","path":"fixtures/data-0006.txt"},{"content":"ng006-read-input-7\n","path":"fixtures/data-0007.txt"},{"content":"ng006-read-input-8\n","path":"fixtures/data-0008.txt"},{"content":"ng006-read-input-9\n","path":"fixtures/data-0009.txt"},{"content":"ng006-read-input-10\n","path":"fixtures/data-0010.txt"},{"content":"ng006-read-input-11\n","path":"fixtures/data-0011.txt"},{"content":"ng006-read-input-12\n","path":"fixtures/data-0012.txt"},{"content":"ng006-read-input-13\n","path":"fixtures/data-0013.txt"},{"content":"ng006-read-input-14\n","path":"fixtures/data-0014.txt"},{"content":"ng006-read-input-15\n","path":"fixtures/data-0015.txt"},{"content":"ng006-read-input-16\n","path":"fixtures/data-0016.txt"},{"content":"ng006-read-input-17\n","path":"fixtures/data-0017.txt"},{"content":"ng006-read-input-18\n","path":"fixtures/data-0018.txt"},{"content":"ng006-read-input-19\n","path":"fixtures/data-0019.txt"},{"content":"ng006-read-input-20\n","path":"fixtures/data-0020.txt"},{"content":"ng006-read-input-21\n","path":"fixtures/data-0021.txt"},{"content":"ng006-read-input-22\n","path":"fixtures/data-0022.txt"},{"content":"ng006-read-input-23\n","path":"fixtures/data-0023.txt"},{"content":"ng006-read-input-24\n","path":"fixtures/data-0024.txt"},{"content":"ng006-read-input-25\n","path":"fixtures/data-0025.txt"},{"content":"ng006-read-input-26\n","path":"fixtures/data-0026.txt"},{"content":"ng006-read-input-27\n","path":"fixtures/data-0027.txt"},{"content":"ng006-read-input-28\n","path":"fixtures/data-0028.txt"},{"content":"ng006-read-input-29\n","path":"fixtures/data-0029.txt"},{"content":"ng006-read-input-30\n","path":"fixtures/data-0030.txt"},{"content":"ng006-read-input-31\n","path":"fixtures/data-0031.txt"},{"content":"ng006-read-input-32\n","path":"fixtures/data-0032.txt"},{"content":"ng006-read-input-33\n","path":"fixtures/data-0033.txt"},{"content":"ng006-read-input-34\n","path":"fixtures/data-0034.txt"},{"content":"ng006-read-input-35\n","path":"fixtures/data-0035.txt"},{"content":"ng006-read-input-36\n","path":"fixtures/data-0036.txt"},{"content":"ng006-read-input-37\n","path":"fixtures/data-0037.txt"},{"content":"ng006-read-input-38\n","path":"fixtures/data-0038.txt"},{"content":"ng006-read-input-39\n","path":"fixtures/data-0039.txt"},{"content":"ng006-read-input-40\n","path":"fixtures/data-0040.txt"},{"content":"ng006-read-input-41\n","path":"fixtures/data-0041.txt"},{"content":"ng006-read-input-42\n","path":"fixtures/data-0042.txt"},{"content":"ng006-read-input-43\n","path":"fixtures/data-0043.txt"},{"content":"ng006-read-input-44\n","path":"fixtures/data-0044.txt"},{"content":"ng006-read-input-45\n","path":"fixtures/data-0045.txt"},{"content":"ng006-read-input-46\n","path":"fixtures/data-0046.txt"},{"content":"ng006-read-input-47\n","path":"fixtures/data-0047.txt"},{"content":"ng006-read-input-48\n","path":"fixtures/data-0048.txt"},{"content":"ng006-read-input-49\n","path":"fixtures/data-0049.txt"},{"content":"ng006-read-input-50\n","path":"fixtures/data-0050.txt"},{"content":"ng006-read-input-51\n","path":"fixtures/data-0051.txt"},{"content":"ng006-read-input-52\n","path":"fixtures/data-0052.txt"},{"content":"ng006-read-input-53\n","path":"fixtures/data-0053.txt"},{"content":"ng006-read-input-54\n","path":"fixtures/data-0054.txt"},{"content":"ng006-read-input-55\n","path":"fixtures/data-0055.txt"},{"content":"ng006-read-input-56\n","path":"fixtures/data-0056.txt"},{"content":"ng006-read-input-57\n","path":"fixtures/data-0057.txt"},{"content":"ng006-read-input-58\n","path":"fixtures/data-0058.txt"},{"content":"ng006-read-input-59\n","path":"fixtures/data-0059.txt"},{"content":"ng006-read-input-60\n","path":"fixtures/data-0060.txt"}],"native":"import json, os, pathlib, platform, shutil, sys\ncounter = pathlib.Path(os.environ['TMPDIR']) / 'native.launches'\nwith counter.open('a') as output:\n    output.write('launch\\n')\nnumber = len(counter.read_text().splitlines())\nchecks_a = [\n    pathlib.Path('src/task-0.rs').read_text() == \"// corrected\\n\",\n    os.environ.get('ROLE') == 'native',\n    os.environ.get('NEEDED_VALUE') == 'native-required',\n    os.environ.get('PATH') == '/ng006-no-tools',\n    os.environ.get('NG006_PARENT_SENTINEL') is None,\n    shutil.which('cargo') is None and shutil.which('rustc') is None,\n    sys.argv == ['fixtures/native.py'],\n]\nchecks_b = [2 + 2 == 4, pathlib.Path('src/task-0.rs').read_text() == \"// corrected\\n\"]\nchecks_a.extend([pathlib.Path(\"fixtures/data-0000.txt\").read_text() == \"ng006-read-input-0\\n\", pathlib.Path(\"fixtures/data-0001.txt\").read_text() == \"ng006-read-input-1\\n\", pathlib.Path(\"fixtures/data-0002.txt\").read_text() == \"ng006-read-input-2\\n\", pathlib.Path(\"fixtures/data-0003.txt\").read_text() == \"ng006-read-input-3\\n\", pathlib.Path(\"fixtures/data-0004.txt\").read_text() == \"ng006-read-input-4\\n\", pathlib.Path(\"fixtures/data-0005.txt\").read_text() == \"ng006-read-input-5\\n\", pathlib.Path(\"fixtures/data-0006.txt\").read_text() == \"ng006-read-input-6\\n\", pathlib.Path(\"fixtures/data-0007.txt\").read_text() == \"ng006-read-input-7\\n\", pathlib.Path(\"fixtures/data-0008.txt\").read_text() == \"ng006-read-input-8\\n\", pathlib.Path(\"fixtures/data-0009.txt\").read_text() == \"ng006-read-input-9\\n\", pathlib.Path(\"fixtures/data-0010.txt\").read_text() == \"ng006-read-input-10\\n\", pathlib.Path(\"fixtures/data-0011.txt\").read_text() == \"ng006-read-input-11\\n\", pathlib.Path(\"fixtures/data-0012.txt\").read_text() == \"ng006-read-input-12\\n\", pathlib.Path(\"fixtures/data-0013.txt\").read_text() == \"ng006-read-input-13\\n\", pathlib.Path(\"fixtures/data-0014.txt\").read_text() == \"ng006-read-input-14\\n\", pathlib.Path(\"fixtures/data-0015.txt\").read_text() == \"ng006-read-input-15\\n\", pathlib.Path(\"fixtures/data-0016.txt\").read_text() == \"ng006-read-input-16\\n\", pathlib.Path(\"fixtures/data-0017.txt\").read_text() == \"ng006-read-input-17\\n\", pathlib.Path(\"fixtures/data-0018.txt\").read_text() == \"ng006-read-input-18\\n\", pathlib.Path(\"fixtures/data-0019.txt\").read_text() == \"ng006-read-input-19\\n\", pathlib.Path(\"fixtures/data-0020.txt\").read_text() == \"ng006-read-input-20\\n\", pathlib.Path(\"fixtures/data-0021.txt\").read_text() == \"ng006-read-input-21\\n\", pathlib.Path(\"fixtures/data-0022.txt\").read_text() == \"ng006-read-input-22\\n\", pathlib.Path(\"fixtures/data-0023.txt\").read_text() == \"ng006-read-input-23\\n\", pathlib.Path(\"fixtures/data-0024.txt\").read_text() == \"ng006-read-input-24\\n\", pathlib.Path(\"fixtures/data-0025.txt\").read_text() == \"ng006-read-input-25\\n\", pathlib.Path(\"fixtures/data-0026.txt\").read_text() == \"ng006-read-input-26\\n\", pathlib.Path(\"fixtures/data-0027.txt\").read_text() == \"ng006-read-input-27\\n\", pathlib.Path(\"fixtures/data-0028.txt\").read_text() == \"ng006-read-input-28\\n\", pathlib.Path(\"fixtures/data-0029.txt\").read_text() == \"ng006-read-input-29\\n\", pathlib.Path(\"fixtures/data-0030.txt\").read_text() == \"ng006-read-input-30\\n\", pathlib.Path(\"fixtures/data-0031.txt\").read_text() == \"ng006-read-input-31\\n\", pathlib.Path(\"fixtures/data-0032.txt\").read_text() == \"ng006-read-input-32\\n\", pathlib.Path(\"fixtures/data-0033.txt\").read_text() == \"ng006-read-input-33\\n\", pathlib.Path(\"fixtures/data-0034.txt\").read_text() == \"ng006-read-input-34\\n\", pathlib.Path(\"fixtures/data-0035.txt\").read_text() == \"ng006-read-input-35\\n\", pathlib.Path(\"fixtures/data-0036.txt\").read_text() == \"ng006-read-input-36\\n\", pathlib.Path(\"fixtures/data-0037.txt\").read_text() == \"ng006-read-input-37\\n\", pathlib.Path(\"fixtures/data-0038.txt\").read_text() == \"ng006-read-input-38\\n\", pathlib.Path(\"fixtures/data-0039.txt\").read_text() == \"ng006-read-input-39\\n\", pathlib.Path(\"fixtures/data-0040.txt\").read_text() == \"ng006-read-input-40\\n\", pathlib.Path(\"fixtures/data-0041.txt\").read_text() == \"ng006-read-input-41\\n\", pathlib.Path(\"fixtures/data-0042.txt\").read_text() == \"ng006-read-input-42\\n\", pathlib.Path(\"fixtures/data-0043.txt\").read_text() == \"ng006-read-input-43\\n\", pathlib.Path(\"fixtures/data-0044.txt\").read_text() == \"ng006-read-input-44\\n\", pathlib.Path(\"fixtures/data-0045.txt\").read_text() == \"ng006-read-input-45\\n\", pathlib.Path(\"fixtures/data-0046.txt\").read_text() == \"ng006-read-input-46\\n\", pathlib.Path(\"fixtures/data-0047.txt\").read_text() == \"ng006-read-input-47\\n\", pathlib.Path(\"fixtures/data-0048.txt\").read_text() == \"ng006-read-input-48\\n\", pathlib.Path(\"fixtures/data-0049.txt\").read_text() == \"ng006-read-input-49\\n\", pathlib.Path(\"fixtures/data-0050.txt\").read_text() == \"ng006-read-input-50\\n\", pathlib.Path(\"fixtures/data-0051.txt\").read_text() == \"ng006-read-input-51\\n\", pathlib.Path(\"fixtures/data-0052.txt\").read_text() == \"ng006-read-input-52\\n\", pathlib.Path(\"fixtures/data-0053.txt\").read_text() == \"ng006-read-input-53\\n\", pathlib.Path(\"fixtures/data-0054.txt\").read_text() == \"ng006-read-input-54\\n\", pathlib.Path(\"fixtures/data-0055.txt\").read_text() == \"ng006-read-input-55\\n\", pathlib.Path(\"fixtures/data-0056.txt\").read_text() == \"ng006-read-input-56\\n\", pathlib.Path(\"fixtures/data-0057.txt\").read_text() == \"ng006-read-input-57\\n\", pathlib.Path(\"fixtures/data-0058.txt\").read_text() == \"ng006-read-input-58\\n\", pathlib.Path(\"fixtures/data-0059.txt\").read_text() == \"ng006-read-input-59\\n\", pathlib.Path(\"fixtures/data-0060.txt\").read_text() == \"ng006-read-input-60\\n\"])\nresult = {'raw_marker':'ng006_native_raw_not_canonical_5742',\n    'version':platform.python_version(), 'executable':str(pathlib.Path(sys.executable).resolve()),\n    'argv':sys.argv, 'cwd':os.getcwd(),\n    'selected_environment':{key:os.environ.get(key) for key in ['ROLE','NEEDED_VALUE','PATH','NG006_PARENT_SENTINEL']},\n    'tests':{'V-A':all(checks_a),'V-B':all(checks_b)},\n    'assertions':{'V-A':len(checks_a),'V-B':len(checks_b)}}\nprint(json.dumps(result), flush=True)\nsys.exit(0 if all(checks_a) and all(checks_b) else 7)\n","paths":64,"runs":12,"source":"// corrected\n","obligations":[{"verification_id":"V-A","tier":"targeted","class":"targeted","prerequisites":[]},{"verification_id":"V-B","tier":"targeted","class":"targeted","prerequisites":[]}]}],"id":"NG006-COST-EXCHANGE-2","kind":"fixture_exchange","outputs":{"adapter_stdout":"actual neutral_evidence_observation JSON tests[{verification_id,test_id,termination,assertions}], raw digests, reported versions, limitations","native_stdout":"JSON tests.V-A/V-B bool and assertions counts, version, executable, argv, cwd, selected_environment","rf_records":"one actual A record and one actual B record per same native+adapter output; no prefilled PASS; report different canonical/spawn guarantees"},"source":"Fixed E2/E24 bytes; export derives H1 from E24 by changing only the cohort and B runtime/prerequisite declaration; source export only, not execution or PASS","tool":"canonical actual Python path/version/digest observed at setup; native argv ['fixtures/native.py'], adapter argv ['fixtures/adapter.py']; cwd isolated implementation root; env_clear","selection":{"default":"all","h1_preflight":{"base":"H1","paths":64,"runs":1,"performance_cohort":false}}}"#####;
