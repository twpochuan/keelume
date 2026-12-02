use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::process::{Command, Output};
use std::time::Instant;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum PipelineStageV1 {
    V01,
    V02,
    V03,
    V04,
    V05,
    V06,
}

impl PipelineStageV1 {
    pub const ALL: [Self; 6] = [
        Self::V01,
        Self::V02,
        Self::V03,
        Self::V04,
        Self::V05,
        Self::V06,
    ];

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "V01" => Some(Self::V01),
            "V02" => Some(Self::V02),
            "V03" => Some(Self::V03),
            "V04" => Some(Self::V04),
            "V05" => Some(Self::V05),
            "V06" => Some(Self::V06),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineModeV1 {
    Normal,
    ControlProbe,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineStageStateV1 {
    Passed,
    Blocked,
    NotRun,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PipelineStageReceiptV1 {
    pub stage: PipelineStageV1,
    pub sealed_command_digest: String,
    pub executed_command_digest: Option<String>,
    pub state: PipelineStageStateV1,
    pub exit_code: Option<i32>,
    pub output_digest: Option<String>,
    pub elapsed_ns: Option<u128>,
    pub completed_at_elapsed_ns: Option<u128>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PipelineReceiptV1 {
    pub schema_version: u64,
    pub mode: PipelineModeV1,
    pub stages: Vec<PipelineStageReceiptV1>,
    pub blocking_stage: Option<PipelineStageV1>,
    pub decisive_evidence_elapsed_ns: Option<u128>,
    pub receipt_root: String,
}

#[derive(Clone, Copy)]
struct StageSpec {
    stage: PipelineStageV1,
    command: &'static str,
    command_digest: &'static str,
}

// Synthetic sealed examples for the process-control witness.
const STAGES: [StageSpec; 6] = [
    StageSpec {
        stage: PipelineStageV1::V01,
        command: "cargo test --locked --workspace",
        command_digest: "sha256:142cc323d555a44010ba64e9b0020cdadaf4154216fa9c0cd2eaf4dd3a5c2246",
    },
    StageSpec {
        stage: PipelineStageV1::V02,
        command: "cargo fmt --all --check",
        command_digest: "sha256:2d009b4c2fff7c140a0e853344ad59d7dd2bd2a362627a962da72a2e39704a8f",
    },
    StageSpec {
        stage: PipelineStageV1::V03,
        command: "cargo check --locked",
        command_digest: "sha256:14439523afee1b9a2fa2451385cc28c71dd79aec18e462cd026725016c23d48c",
    },
    StageSpec {
        stage: PipelineStageV1::V04,
        command: "cargo test --locked --doc",
        command_digest: "sha256:5408a47969053195ca744550e2683462baf4f42cf3766bde8f6a0ae3fc4a718c",
    },
    StageSpec {
        stage: PipelineStageV1::V05,
        command: "cargo build --locked --release",
        command_digest: "sha256:5b28776f1756fee3da74170d331353f4f00c0543bc7c52332c931b9ce7b69c70",
    },
    StageSpec {
        stage: PipelineStageV1::V06,
        command: "cargo clippy --locked --workspace",
        command_digest: "sha256:410ee0d2870939bbb004bf85f8c4a132e1f29c9abb18ebbb8ed89e68c6a14617",
    },
];

pub fn verify_sealed_stage_table() {
    for spec in STAGES {
        assert_eq!(digest(spec.command.as_bytes()), spec.command_digest);
    }
}

pub const RETIRED_NORMAL_PIPELINE_MESSAGE: &str =
    "historical normal pipeline is retired; use cargo xtask check quick|affected|full";

pub fn run_control_pipeline(block_at: Option<PipelineStageV1>) -> PipelineReceiptV1 {
    verify_sealed_stage_table();
    run_pipeline(PipelineModeV1::ControlProbe, |spec| {
        let program = if block_at == Some(spec.stage) {
            "/usr/bin/false"
        } else {
            "/usr/bin/true"
        };
        let output = Command::new(program)
            .output()
            .expect("run real control subprocess");
        (digest(program.as_bytes()), output)
    })
}

fn run_pipeline(
    mode: PipelineModeV1,
    mut execute: impl FnMut(StageSpec) -> (String, Output),
) -> PipelineReceiptV1 {
    let pipeline_started = Instant::now();
    let mut receipts = Vec::with_capacity(STAGES.len());
    let mut blocking_stage = None;
    let mut decisive_evidence_elapsed_ns = None;

    for spec in STAGES {
        if blocking_stage.is_some() {
            receipts.push(PipelineStageReceiptV1 {
                stage: spec.stage,
                sealed_command_digest: spec.command_digest.to_owned(),
                executed_command_digest: None,
                state: PipelineStageStateV1::NotRun,
                exit_code: None,
                output_digest: None,
                elapsed_ns: None,
                completed_at_elapsed_ns: None,
            });
            continue;
        }

        let stage_started = Instant::now();
        let (executed_command_digest, output) = execute(spec);
        let elapsed_ns = stage_started.elapsed().as_nanos();
        let completed_at_elapsed_ns = pipeline_started.elapsed().as_nanos();
        let exit_code = output.status.code().unwrap_or(-1);
        let state = if output.status.success() {
            PipelineStageStateV1::Passed
        } else {
            blocking_stage = Some(spec.stage);
            decisive_evidence_elapsed_ns = Some(pipeline_started.elapsed().as_nanos());
            PipelineStageStateV1::Blocked
        };
        receipts.push(PipelineStageReceiptV1 {
            stage: spec.stage,
            sealed_command_digest: spec.command_digest.to_owned(),
            executed_command_digest: Some(executed_command_digest),
            state,
            exit_code: Some(exit_code),
            output_digest: Some(output_digest(&output)),
            elapsed_ns: Some(elapsed_ns),
            completed_at_elapsed_ns: Some(completed_at_elapsed_ns),
        });
    }

    let mut receipt = PipelineReceiptV1 {
        schema_version: 1,
        mode,
        stages: receipts,
        blocking_stage,
        decisive_evidence_elapsed_ns,
        receipt_root: String::new(),
    };
    receipt.receipt_root = digest(&serde_json::to_vec(&receipt).expect("pipeline receipt JSON"));
    receipt
}

fn output_digest(output: &Output) -> String {
    let mut bytes = Vec::with_capacity(output.stdout.len() + output.stderr.len() + 32);
    bytes.extend_from_slice(b"stdout\0");
    bytes.extend_from_slice(&(output.stdout.len() as u64).to_be_bytes());
    bytes.extend_from_slice(&output.stdout);
    bytes.extend_from_slice(b"stderr\0");
    bytes.extend_from_slice(&(output.stderr.len() as u64).to_be_bytes());
    bytes.extend_from_slice(&output.stderr);
    digest(&bytes)
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}
