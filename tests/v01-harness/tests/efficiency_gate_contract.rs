mod support;

use keelume_v01_harness::pipeline::{
    PipelineModeV1, PipelineReceiptV1, PipelineStageStateV1, PipelineStageV1,
};
use std::fs;
use std::process::Command;

#[test]
fn retired_normal_pipeline_refuses_before_running_stages() {
    use std::os::unix::fs::PermissionsExt;

    let workspace = tempfile::tempdir().expect("isolated retired pipeline workspace");
    let root = workspace.path();
    fs::write(root.join("Cargo.toml"), "[workspace]\n").unwrap();
    let fixture = root.join("fixtures/cpb-v01/scale.json");
    fs::create_dir_all(fixture.parent().unwrap()).unwrap();
    fs::write(
        &fixture,
        include_bytes!("../../../fixtures/cpb-v01/scale.json"),
    )
    .unwrap();

    // The first sealed stage calls Cargo. This tripwire makes an accidental
    // stage launch observable without running any real historical command.
    let commands = root.join("commands");
    fs::create_dir(&commands).unwrap();
    let cargo = commands.join("cargo");
    let marker = root.join("stage-was-started");
    fs::write(
        &cargo,
        "#!/bin/sh\nprintf started > \"$KEELUME_RETIRED_PIPELINE_MARKER\"\nexit 91\n",
    )
    .unwrap();
    fs::set_permissions(&cargo, fs::Permissions::from_mode(0o700)).unwrap();

    let missing_workspace = root.join("missing-workspace");
    let missing_fixture = root.join("missing-fixture");
    for (workspace, input) in [
        (root, fixture.as_path()),
        (root, missing_fixture.as_path()),
        (missing_workspace.as_path(), fixture.as_path()),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_v01_pipeline"))
            .arg("--workspace")
            .arg(workspace)
            .arg("--fixture")
            .arg(input)
            .env_clear()
            .env("PATH", &commands)
            .env("KEELUME_RETIRED_PIPELINE_MARKER", &marker)
            .output()
            .expect("run retired-mode refusal witness");

        assert_eq!(output.status.code(), Some(2));
        assert!(
            output.stdout.is_empty(),
            "refusal must not emit a pipeline receipt"
        );
        assert_eq!(
            output.stderr,
            b"historical normal pipeline is retired; use cargo xtask check quick|affected|full\n"
        );
        assert!(!marker.exists(), "historical stage command was started");
    }
}

#[test]
fn control_pipeline_failure_reporting_is_independent_of_live_owners() {
    assert_control_pipeline_reporting();
}

fn assert_control_pipeline_reporting() {
    let success = run_control_binary("none");
    assert_eq!(success.mode, PipelineModeV1::ControlProbe);
    assert_eq!(success.blocking_stage, None);
    assert_eq!(success.decisive_evidence_elapsed_ns, None);
    assert!(
        success
            .stages
            .iter()
            .all(|stage| stage.state == PipelineStageStateV1::Passed)
    );
    assert_monotonic_completion(&success);

    for blocked_at in PipelineStageV1::ALL {
        let report = run_control_binary(stage_name(blocked_at));
        assert_eq!(report.mode, PipelineModeV1::ControlProbe);
        assert_eq!(report.blocking_stage, Some(blocked_at));
        assert!(
            report
                .decisive_evidence_elapsed_ns
                .is_some_and(|elapsed| elapsed > 0)
        );
        let blocked_index = report
            .stages
            .iter()
            .position(|row| row.stage == blocked_at)
            .expect("blocking stage receipt");
        assert_eq!(
            report.stages[blocked_index].state,
            PipelineStageStateV1::Blocked
        );
        assert_eq!(report.stages[blocked_index].exit_code, Some(1));
        assert!(
            report.stages[blocked_index + 1..]
                .iter()
                .all(|row| row.state == PipelineStageStateV1::NotRun)
        );
        assert_monotonic_completion(&report);
        assert!(
            report.decisive_evidence_elapsed_ns
                >= report.stages[blocked_index].completed_at_elapsed_ns
        );
        println!(
            "{}",
            serde_json::to_string(&report).expect("control pipeline JSON")
        );
    }

    let final_failure = run_control_binary("V06");
    assert_eq!(final_failure.blocking_stage, Some(PipelineStageV1::V06));
    assert_eq!(
        final_failure
            .stages
            .iter()
            .map(|row| (row.stage, row.state, row.exit_code, &row.output_digest))
            .collect::<Vec<_>>(),
        run_control_binary("V06")
            .stages
            .iter()
            .map(|row| (row.stage, row.state, row.exit_code, &row.output_digest))
            .collect::<Vec<_>>(),
        "control failure disposition must be deterministic independent of timing"
    );
}

fn run_control_binary(blocked: &str) -> PipelineReceiptV1 {
    let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .expect("workspace root")
        .canonicalize()
        .expect("canonical workspace");
    let output = Command::new(env!("CARGO_BIN_EXE_v01_pipeline"))
        .args([
            "--workspace",
            workspace.to_str().expect("UTF-8 workspace"),
            "--control-probe",
            blocked,
        ])
        .output()
        .expect("run pipeline control binary");
    assert_eq!(output.status.success(), blocked == "none");
    let receipt: PipelineReceiptV1 =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "control receipt JSON: {error}; stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
    for row in receipt
        .stages
        .iter()
        .filter(|row| row.state != PipelineStageStateV1::NotRun)
    {
        assert_ne!(
            row.executed_command_digest.as_ref(),
            Some(&row.sealed_command_digest),
            "control probes must be visibly distinct from domain commands"
        );
    }
    receipt
}

fn assert_monotonic_completion(receipt: &PipelineReceiptV1) {
    let completed = receipt
        .stages
        .iter()
        .filter_map(|row| row.completed_at_elapsed_ns)
        .collect::<Vec<_>>();
    assert!(completed.windows(2).all(|window| window[0] <= window[1]));
}

const fn stage_name(stage: PipelineStageV1) -> &'static str {
    match stage {
        PipelineStageV1::V01 => "V01",
        PipelineStageV1::V02 => "V02",
        PipelineStageV1::V03 => "V03",
        PipelineStageV1::V04 => "V04",
        PipelineStageV1::V05 => "V05",
        PipelineStageV1::V06 => "V06",
    }
}
