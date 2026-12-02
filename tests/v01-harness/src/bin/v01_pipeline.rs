use keelume_v01_harness::pipeline::{
    PipelineStageStateV1, PipelineStageV1, RETIRED_NORMAL_PIPELINE_MESSAGE, run_control_pipeline,
};
use std::env;
use std::path::PathBuf;

fn main() {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    let (workspace, receipt) = match args.as_slice() {
        [workspace_flag, _, fixture_flag, _]
            if workspace_flag == "--workspace" && fixture_flag == "--fixture" =>
        {
            eprintln!("{RETIRED_NORMAL_PIPELINE_MESSAGE}");
            std::process::exit(2);
        }
        [workspace_flag, workspace, control_flag, blocked]
            if workspace_flag == "--workspace" && control_flag == "--control-probe" =>
        {
            let workspace = canonical_workspace(workspace);
            let blocked = blocked.to_str().expect("UTF-8 control stage");
            let block_at = if blocked == "none" {
                None
            } else {
                Some(PipelineStageV1::parse(blocked).expect("fixed control stage"))
            };
            (workspace, run_control_pipeline(block_at))
        }
        _ => panic!(
            "usage: v01_pipeline --workspace <root> --fixture fixtures/keelume-v01/scale.json | --control-probe none|V01|V02|V03|V04|V05|V06"
        ),
    };

    assert!(workspace.join("Cargo.toml").is_file());
    println!(
        "{}",
        serde_json::to_string(&receipt).expect("render pipeline receipt")
    );
    if receipt
        .stages
        .iter()
        .any(|stage| stage.state == PipelineStageStateV1::Blocked)
    {
        std::process::exit(1);
    }
}

fn canonical_workspace(path: &std::ffi::OsStr) -> PathBuf {
    PathBuf::from(path)
        .canonicalize()
        .expect("canonical v0.1 workspace")
}
