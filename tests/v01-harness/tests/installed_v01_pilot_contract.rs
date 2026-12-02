use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn successful(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "command failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn release_binary() -> PathBuf {
    let verifier =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/architecture/installed-binary.mjs");
    let bytes = successful(
        Command::new("node")
            .arg(verifier)
            .arg("verify")
            .output()
            .unwrap(),
    );
    let receipt: Value = serde_json::from_slice(&bytes).unwrap();
    let binary = PathBuf::from(receipt["binary"].as_str().unwrap());
    assert_eq!(
        format!("{:x}", Sha256::digest(fs::read(&binary).unwrap())),
        receipt["digest"].as_str().unwrap()
    );
    binary
}

#[test]
#[ignore = "the standalone pilot supplies a verified release executable and build receipt"]
fn installed_ordinary_project_contract() {
    let binary = release_binary();
    let temporary = tempfile::tempdir().unwrap();
    let base = temporary.path().canonicalize().unwrap();
    let home = base.join("home");
    let project = base.join("project");
    let implementation = base.join("implementation");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&project).unwrap();
    let git = |args: &[&str]| {
        successful(
            Command::new("/usr/bin/git")
                .env_clear()
                .env("HOME", &home)
                .env("PATH", "/usr/bin:/bin")
                .current_dir(&project)
                .args(args)
                .output()
                .unwrap(),
        );
    };
    git(&["init", "-q", "-b", "main"]);
    git(&[
        "-c",
        "user.name=Pilot",
        "-c",
        "user.email=pilot@example.invalid",
        "commit",
        "-qm",
        "Initialize practice repository",
        "--allow-empty",
    ]);
    git(&[
        "worktree",
        "add",
        "-qb",
        "practice",
        implementation.to_str().unwrap(),
        "HEAD",
    ]);

    let request = base.join("init.json");
    let original = json!({
        "protocol":"keelume/1", "schema_version":2, "generation_id":null, "operation_epoch":null,
        "operation_id":format!("sha256:{:064x}",1), "actor_reference":"practice/operator",
        "project":{"schema_version":1,"id":"Practice","name":"Practice"},
        "markdown_body":"# Practice\n", "provenance":[]
    });
    fs::write(&request, serde_json::to_vec(&original).unwrap()).unwrap();
    let call = |group: &str, action: &str, with_request: bool| {
        let mut cmd = Command::new(&binary);
        cmd.env_clear()
            .env("HOME", &home)
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&implementation)
            .arg("--json")
            .arg("--project-root")
            .arg(&project)
            .arg("--implementation-root")
            .arg(&implementation)
            .args([group, action]);
        if with_request {
            cmd.arg("--request").arg(&request);
        }
        let result: Value = serde_json::from_slice(&successful(cmd.output().unwrap())).unwrap();
        assert_eq!(result["ok"], true);
        assert_eq!(result["command"], json!({"group":group,"action":action}));
        result["data"].clone()
    };

    let created = call("init", "project", true);
    assert_eq!(created["project_id"], "Practice");
    assert_eq!(created["event"]["operation_id"], original["operation_id"]);
    let before = call("status", "project", false);
    assert_eq!(before["state"], "initialized");
    assert_eq!(before["project"]["id"], "Practice");
    assert_eq!(before["generation_id"], created["generation_id"]);
    let read = call("query", "operation", true);
    assert_eq!(read["outcome"], "exact");
    assert_eq!(read["source_observation"], "settled");
    assert_eq!(read["write_authorized"], false);
    assert_eq!(read["receipt"], created);
    assert_eq!(
        call("status", "project", false)["read_prefix"],
        before["read_prefix"]
    );
}
