// Finite production public consumer. No fixture constructors or private owners.
// Build with the exported producer against the exact normal-release Cargo artifact.
use keelume_app::{OpenRequest, application::{Application, ApplicationView, ApplicationCommand, ApplicationCommandKind},
    attempt::mutation::{self, AttemptMutationV1}, context::{ContextActionV1, ContextRequestV1},
    evidence::run::{self, EvidenceRunCancellation, VerificationRunRequestV1},
    finding::api::FindingActionV1,
    read_view::EvidenceRunPreparationV1,
    read_view::{BatchReadDemand, CurrentReadDemand, ControlledEvidenceReadDemandV1, ReleaseReadDemand}};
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
fn projection_bytes(view: &ApplicationView, mode: &str, evidence_output: &str) -> Result<Vec<u8>, Failure> {
    let batch = view.batch();
    match mode {
        "mutation" => owned_bytes(json!({"version":batch.version(),"mode":mode})),
        "evidence" => {
            let evidence = batch.controlled_evidence().ok_or("unrequested Evidence")?;
            match evidence_output {
                "current" => Ok(serde_json::to_vec(evidence.current().ok_or("unrequested current")?)?),
                "verification_plan" => Ok(serde_json::to_vec(evidence.verification_plan().ok_or("unrequested plan")?)?),
                "current_and_plan" => {
                    let mut bytes = Vec::new();
                    let mut serializer = serde_json::Serializer::new(&mut bytes);
                    let mut object = serializer.serialize_map(Some(2))?;
                    object.serialize_entry("current", evidence.current().ok_or("unrequested current")?)?;
                    object.serialize_entry("verification_plan", evidence.verification_plan().ok_or("unrequested plan")?)?;
                    object.end()?;
                    Ok(bytes)
                }
                _ => Err("unsupported Evidence output".into()),
            }
        }
        "handoff" => {
            let evidence = batch.controlled_evidence().ok_or("unrequested Evidence")?;
            let postreview = batch.postreview_context().ok_or("unrequested postreview")?.handoff_output();
            let mut bytes = Vec::new();
            let mut serializer = serde_json::Serializer::new(&mut bytes);
            let mut object = serializer.serialize_map(Some(5))?;
            object.serialize_entry("postreview", &postreview)?;
            object.serialize_entry("evidence_current", evidence.current().ok_or("unrequested current")?)?;
            object.serialize_entry("verification_plan", evidence.verification_plan().ok_or("unrequested plan")?)?;
            object.serialize_entry("release", batch.current_release().ok_or("unrequested Release")?)?;
            object.serialize_entry("comparison", "common_output_only; includes NG v2 facts and bindings")?;
            object.end()?;
            // This public output is necessarily owned. Its construction and
            // destruction both remain inside the operation timer.
            drop(postreview);
            Ok(bytes)
        }
        _ => Err("unsupported projection".into()),
    }
}
fn emit_release(view: &ApplicationView, started: Instant, acquisition_ns: Option<u128>) -> Result<(), Failure> {
    // Reuse this reading's canonical serialization; allocate and copy the full
    // owned output inside the timer, just as the other lanes own their bytes.
    let bytes = view.batch().current_release_snapshot()
        .ok_or("unrequested Release snapshot")?.as_bytes().to_vec();
    emit_bytes(bytes, started, acquisition_ns)
}
fn emit_bytes(bytes: Vec<u8>, started: Instant, acquisition_ns: Option<u128>) -> Result<(), Failure> {
    let wall_ns = started.elapsed().as_nanos();
    let output: Value = serde_json::from_slice(&bytes)?;
    let response = json!({"ok":true,"wall_ns":wall_ns,"acquisition_ns":acquisition_ns,
        "output_bytes":bytes.len(),"output":output,"error":null,
        "boundary":"public open/refresh, decoder/execute or getter through complete owned JSON bytes and transient output destruction; borrowed serialization; Release copies same-reading canonical serialization inside timer; JSONL transport excluded"});
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, &response)?;
    writeln!(stdout)?;
    stdout.flush()?;
    Ok(())
}

fn argv_app_call(roots: OpenRequest, group: &str, action: &str, bytes: &[u8])
    -> Result<keelume_app::AppOutput, Failure>
{
    use keelume_app::planning::api::{PlanningActionV1 as Plan, PlanningRequestV1};
    let output = if group == "work_package" {
        if !matches!(action, "save" | "freeze" | "review-packet" | "submission-prepare"
            | "review-record" | "review-correct" | "readiness" | "approval-prepare"
            | "approve" | "preparation-context") {
            return Err("unsupported bounded WorkPackage action".into());
        }
        keelume_app::work_package_spec::live::execute_json(roots, action, bytes)
    } else if group == "query" && matches!(action, "plan" | "work_package") {
        keelume_app::query::current_owner_json(roots, action, bytes)
    } else if group == "project" && action == "validate" {
        keelume_app::project::validate(roots)
    } else {
        let action = match (group, action) {
            ("draft", "plan-save") => Plan::SavePlan,
            ("plan", "freeze") => Plan::Freeze,
            ("plan", "review-packet") => Plan::ReviewPacket,
            ("plan", "submission-prepare") => Plan::SubmissionPrepare,
            ("plan", "review-record") => Plan::ReviewRecord,
            ("plan", "readiness") => Plan::Readiness,
            ("plan", "approval-prepare") => Plan::ApprovalPrepare,
            ("plan", "approve") => Plan::Approve,
            ("plan", "selection-prepare") => Plan::SelectionPrepare,
            ("plan", "select") => Plan::Select,
            ("plan", "commitment-prepare") => Plan::CommitmentPrepare,
            ("issue", "record") => Plan::IssueRecord,
            ("issue", "change") => Plan::IssueChange,
            ("issue", "decision-prepare") => Plan::IssueDecisionPrepare,
            ("issue", "current") => Plan::IssueCurrent,
            ("issue", "list") => Plan::IssueList,
            ("issue", "history") => Plan::IssueHistory,
            _ => return Err("unsupported bounded App action".into()),
        };
        PlanningRequestV1::from_json_v1(action, bytes)
            .and_then(|request| keelume_app::planning::api::execute(roots, request))
    };
    output.map_err(|error| Box::new(error) as Failure)
}

fn argv_app_main(arguments: &[String]) -> Result<(), Failure> {
    use std::io::Read;
    if arguments.len() != 9 || arguments[0] != "--project-root"
        || arguments[2] != "--implementation-root" || arguments[4] != "--json"
        || arguments[7] != "--request" || arguments[8] != "-" {
        return Err("exact bounded App child argv required".into());
    }
    let roots = OpenRequest {
        canonical_root: arguments[1].clone().into(),
        implementation_root: arguments[3].clone().into(),
    };
    let group = arguments[5].as_str();
    let action = arguments[6].as_str();
    let mut request_bytes = Vec::new();
    io::stdin().read_to_end(&mut request_bytes)?;
    let started = Instant::now();
    let result = argv_app_call(roots.clone(), group, action, &request_bytes);
    let (bytes, error) = match result {
        Ok(output) => {
            let bytes = serde_json::to_vec(output.as_json())?;
            drop(output);
            (bytes, Value::Null)
        }
        Err(error) => {
            let value = error.downcast_ref::<keelume_app::error::AppError>()
                .map(serde_json::to_value).transpose()?
                .unwrap_or_else(|| json!({"detail":error.to_string()}));
            (Vec::new(), value)
        }
    };
    let public_operation_ns = started.elapsed().as_nanos();
    let data = if error.is_null() { serde_json::from_slice(&bytes)? } else { Value::Null };
    let operation_succeeded = error.is_null();
    let mut readback = Value::Null;
    // The original fixture ends its Plan approval span at this child's stdout.
    // Read back immediately, before the fixture's later Select operation.
    if operation_succeeded && group == "plan" && action == "approve" {
        let request: Value = serde_json::from_slice(&request_bytes)?;
        let reference = &request["frozen_ref"];
        let selector = json!({"protocol":"keelume/1","schema_version":1,
            "project_id":request["project_id"],"generation_id":request["generation_id"],
            "plan_id":reference["plan_id"]});
        let selector_bytes = serde_json::to_vec(&selector)?;
        let read_started = Instant::now();
        let result = keelume_app::query::current_owner_json(roots, "plan", &selector_bytes);
        let (read_bytes, read_error) = match result {
            Ok(output) => {
                let bytes = serde_json::to_vec(output.as_json())?;
                drop(output);
                (bytes, Value::Null)
            }
            Err(error) => (Vec::new(), serde_json::to_value(error)?),
        };
        let read_ns = read_started.elapsed().as_nanos();
        let output: Value = if read_error.is_null() {
            serde_json::from_slice(&read_bytes)?
        } else { Value::Null };
        let expected_revision = reference["revision"].as_u64()
            .and_then(|revision| revision.checked_add(1));
        let matched = read_error.is_null()
            && output["facts"]["head"]["plan_id"] == reference["plan_id"]
            && output["facts"]["head"]["revision"].as_u64() == expected_revision
            && output["facts"]["latest_approval"]["coordinate"]["operation_id"] == request["operation_id"];
        readback = json!({"request":selector,"output":output,"error":read_error,
            "public_read_ns":read_ns,"output_bytes":read_bytes.len(),"matched":matched,
            "scope":"Additional fresh public Plan read after the returned approval; separate from approval endpoint."});
    }
    let completed = operation_succeeded
        && (readback.is_null() || readback["matched"] == true);
    let response = json!({"ok":operation_succeeded,"data":data,"error":error,
        "observation":{"execution":"production_app_child","group":group,"action":action,
            "completed":completed,"operation_succeeded":operation_succeeded,
            "public_operation_ns":public_operation_ns,"output_bytes":bytes.len(),
            "request_bytes":request_bytes.len(),"readback":readback,
            "boundary":"Public request decoder and execution through complete owned compact JSON and output destruction. stdin/process/outer envelope are excluded; parent process capture and caller workflow account for them.",
            "unknown":{"owner_passes":null,"physical_io_bytes":null,"hash_cpu_ns":null,"rss_bytes":null}}});
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, &response)?;
    writeln!(stdout)?;
    stdout.flush()?;
    if !operation_succeeded { std::process::exit(1); }
    Ok(())
}

fn main() -> Result<(), Failure> {
    assert!(!cfg!(test), "normal public consumer only");
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if arguments.first().is_some_and(|value| value == "--project-root") {
        return argv_app_main(&arguments);
    }
    let config: Value = serde_json::from_str(&std::env::args().nth(1).ok_or("config")?)?;
    let mode = config["mode"].as_str().ok_or("mode")?;
    let evidence_output = config["evidence_output"].as_str().unwrap_or("current_and_plan");
    if mode == "evidence" && !matches!(evidence_output, "current" | "verification_plan" | "current_and_plan") {
        return Err("unsupported Evidence output".into());
    }
    let roots = OpenRequest {
        canonical_root:config["canonical_root"].as_str().ok_or("canonical_root")?.into(),
        implementation_root:config["implementation_root"].as_str().ok_or("implementation_root")?.into(),
    };
    let mut demand = match mode {
        // NG uses delivered Active; fixed RF keeps its narrower Summary demand.
        "mutation" => BatchReadDemand { current:Some(CurrentReadDemand::Active), ..Default::default() },
        "release" => BatchReadDemand { release:Some(ReleaseReadDemand::Snapshot), ..Default::default() },
        "evidence" => BatchReadDemand::default(),
        "handoff" => {
            let mut demand = ContextRequestV1::from_json_v1(ContextActionV1::ExecutionHandoff,
                &serde_json::to_vec(&config["context_request"])?)?.read_demand()?;
            demand.release = Some(ReleaseReadDemand::Snapshot);
            demand
        }
        _ => return Err("unsupported finite mode".into()),
    };
    if matches!(mode, "evidence" | "handoff") {
        demand.controlled_evidence = Some(ControlledEvidenceReadDemandV1 {
            current:mode == "handoff" || evidence_output != "verification_plan",
            verification_plan:if mode == "handoff" || evidence_output != "current" {
                Some(EvidenceRunPreparationV1::from_json_v1(
                    &serde_json::to_vec(&config["evidence_request"])?)?)
            } else { None },
        });
    }
    let started = Instant::now();
    let mut app = Application::open(roots.clone(), demand)?;
    let mut view = app.read_view();
    let acquisition_ns = started.elapsed().as_nanos();
    if mode == "release" {
        emit_release(&view, started, Some(acquisition_ns))?;
    } else {
        emit_bytes(projection_bytes(&view, mode, evidence_output)?, started, Some(acquisition_ns))?;
    }
    for line in io::stdin().lock().lines() {
        let wire: Value = serde_json::from_str(&line?)?;
        let operation = wire["operation"].as_str().ok_or("operation")?;
        let started = Instant::now();
        let mut acquisition_ns = None;
        let bytes = match operation {
            "refresh" => {
                view = app.refresh(&view)?;
                acquisition_ns = Some(started.elapsed().as_nanos());
                if mode == "release" {
                    emit_release(&view, started, acquisition_ns)?;
                    continue;
                }
                projection_bytes(&view, mode, evidence_output)?
            }
            "evidence.current" => serde_json::to_vec(view.batch().controlled_evidence()
                .ok_or("Evidence")?.current().ok_or("current")?)?,
            "evidence.verification_plan" => serde_json::to_vec(view.batch().controlled_evidence()
                .ok_or("Evidence")?.verification_plan().ok_or("plan")?)?,
            "evidence.current_and_plan" => projection_bytes(&view, "evidence", "current_and_plan")?,
            "release.snapshot" => {
                emit_release(&view, started, acquisition_ns)?;
                continue;
            }
            "handoff" => projection_bytes(&view, "handoff", "current_and_plan")?,
            "postreview.overview" if mode == "handoff" => owned_bytes(view.batch().postreview_context()
                .ok_or("postreview")?.overview_output())?,
            "postreview.sections" if mode == "handoff" => {
                let request: Value = serde_json::from_str(
                    wire["request_json"].as_str().ok_or("held selectors")?)?;
                let selectors: Vec<String> = serde_json::from_value(request["selectors"].clone())?;
                let context = view.batch().postreview_context().ok_or("postreview")?;
                // Held projection uses this view's exact reading, including after refresh.
                owned_bytes(context.sections_output(context.context_digest(), &selectors)
                    .map_err(|error| format!("held sections: {error:?}"))?)?
            }
            "release.current" if mode == "mutation" => {
                // Fresh before/after reading; do not reuse the pre-mutation view.
                let output = keelume_app::release::read(roots.clone(),
                    keelume_app::release::ReleaseReadV1::Current)?;
                let bytes = serde_json::to_vec(output.as_json())?;
                drop(output);
                bytes
            }
            "release.review_confirmation" if mode == "mutation" => {
                let output = keelume_app::release::review_confirmation_json(roots.clone(),
                    wire["request_json"].as_str().ok_or("complete original request")?.as_bytes())?;
                let bytes = serde_json::to_vec(output.as_json())?;
                drop(output);
                bytes
            }
            "attempt.start" | "attempt.checkpoint" | "attempt.submit"
            | "attempt.review" | "attempt.resume" | "release.reconcile"
            | "finding.record" | "finding.link-corrective" | "finding.resolve"
                if mode == "mutation" => {
                let kind = match operation {
                    "attempt.start" => ApplicationCommandKind::Attempt(AttemptMutationV1::Start),
                    "attempt.checkpoint" => ApplicationCommandKind::Attempt(AttemptMutationV1::Checkpoint),
                    "attempt.submit" => ApplicationCommandKind::Attempt(AttemptMutationV1::Submit),
                    "attempt.review" => ApplicationCommandKind::Attempt(AttemptMutationV1::Review),
                    "attempt.resume" => ApplicationCommandKind::Attempt(AttemptMutationV1::Resume),
                    "release.reconcile" => ApplicationCommandKind::ReleaseReconcile,
                    "finding.record" => ApplicationCommandKind::Finding(FindingActionV1::Record),
                    "finding.link-corrective" => ApplicationCommandKind::Finding(FindingActionV1::LinkCorrective),
                    "finding.resolve" => ApplicationCommandKind::Finding(FindingActionV1::Resolve),
                    _ => unreachable!(),
                };
                let request = ApplicationCommand::from_json_v1(kind,
                    wire["request_json"].as_str().ok_or("complete original request")?.as_bytes())?;
                let output = app.execute(request)?;
                let bytes = serde_json::to_vec(output.as_json())?;
                drop(output);
                bytes
            }
            "attempt.recover" if mode == "mutation" => {
                // Canonical-only recovery has its own public action decoder.
                // Mapping this request to AttemptMutationV1::Abort would reject it.
                let output = mutation::execute_current_json(roots.clone(), "recover",
                    wire["request_json"].as_str().ok_or("complete original request")?.as_bytes())?;
                let bytes = serde_json::to_vec(output.as_json())?;
                drop(output);
                bytes
            }
            "evidence.run_preparation" if mode == "mutation" => {
                let output = run::prepare(roots.clone(),
                    wire["request_json"].as_str().ok_or("complete original request")?.as_bytes())?;
                let bytes = serde_json::to_vec(output.as_json())?;
                drop(output);
                bytes
            }
            "evidence.native_and_adapter_run" if mode == "mutation" => {
                let request = VerificationRunRequestV1::from_json_v1(
                    wire["request_json"].as_str().ok_or("complete original request")?.as_bytes())?;
                let output = run::execute(roots.clone(), request, &EvidenceRunCancellation::new())?;
                let bytes = serde_json::to_vec(output.as_json())?;
                drop(output);
                bytes
            }
            _ => return Err("unsupported finite operation/mode".into()),
        };
        emit_bytes(bytes, started, acquisition_ns)?;
    }
    Ok(())
}
