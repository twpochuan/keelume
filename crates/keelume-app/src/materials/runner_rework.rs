//! Read a managed runner's historical full-repeat signal from this checkout.
//! The locator only selects its originals. No payload or consent comes from the caller.
use crate::error::AppError;
use crate::evidence::originals::open_material_file;
use keelume_git::PhysicalRoots;
use keelume_model::{
    Sha256Digest,
    artifact::ArtifactRef,
    canonical::{canonicalize_json_value_v1, parse_json_strict},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{File, Metadata};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const RUNS: &str = ".keelume-local/runner/verification-runs";

fn invalid(reason: &str) -> AppError {
    AppError::cli("runner_rework_source_changed", reason)
}

fn hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn private_original(root: &Path, path: &Path) -> Result<(File, Metadata), AppError> {
    let file = open_material_file(root, path)?;
    let metadata = file
        .metadata()
        .map_err(|e| AppError::io("runner_rework_original", path, e))?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.mode() & 0o777 != 0o600
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(invalid("runner original ownership or file type differs"));
    }
    Ok((file, metadata))
}

fn full_bytes(mut file: File, path: &Path) -> Result<Vec<u8>, AppError> {
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| AppError::io("runner_rework_read", path, e))?;
    Ok(bytes)
}

fn same_file(identity: &Value, stat: &Metadata) -> bool {
    identity["device"] == stat.dev().to_string() && identity["inode"] == stat.ino().to_string()
}

fn run_directory(name: &str) -> Result<PathBuf, AppError> {
    if !name.strip_prefix("run-").is_some_and(|suffix| {
        suffix.len() == 6 && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
    }) {
        return Err(invalid("expected a managed run directory name"));
    }
    Ok(Path::new(RUNS).join(name))
}

fn published(root: &Path, directory: &Path, digest: &str) -> Result<Value, AppError> {
    let path = directory.join("verification.json");
    let (file, stat) = private_original(root, &path)?;
    let bytes = full_bytes(file, &path)?;
    if hex(&bytes) != digest {
        return Err(invalid("the retained runner report bytes differ"));
    }
    let report = parse_json_strict(&bytes)?;
    let owner = &report["input_generation"];
    let control_path = directory.join("retention.control");
    let (control, control_stat) = private_original(root, &control_path)?;
    let id = owner["id"]
        .as_str()
        .filter(|s| s.len() == 36 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
        .ok_or_else(|| invalid("invalid run generation"))?;
    let header = format!("keelume-run-generation/1\n{id}\n");
    let mut prefix = vec![0; header.len() + 65];
    control
        .take(prefix.len() as u64)
        .read_exact(&mut prefix)
        .map_err(|e| AppError::io("runner_rework_publication", &control_path, e))?;
    if owner["path"] != json!(root.join(control_path))
        || !same_file(owner, &control_stat)
        || !same_file(&owner["result_file"], &stat)
        || !prefix.starts_with(header.as_bytes())
        || &prefix[header.len() + 1..] != digest.as_bytes()
        || report["schema_version"] != 3
        || report["kind"] != "verification-run"
        || report["result_record"]["producer"] != "managed-node-runner/1"
        || report["result_record"]["status"] != report["status"]
        || report["result_record"]["pass"] != report["pass"]
        || report["basis"]["inputs"]["profile"] != "full"
        || report["output"]["runRoot"] != json!(root.join(".keelume-local/runner"))
    {
        return Err(invalid(
            "the original runner publication does not bind this report",
        ));
    }
    Ok(report)
}

pub(crate) fn read(
    roots: &PhysicalRoots,
    project: &ArtifactRef,
    id: &Sha256Digest,
) -> Result<Option<Value>, AppError> {
    let root = roots.implementation_root();
    let short = &id.as_str()[7..];
    let locator = Path::new(RUNS).join(format!("rework-{short}.json"));
    match std::fs::symlink_metadata(root.join(&locator)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(AppError::io("runner_rework_locator", &locator, e)),
        Ok(_) => {}
    }
    let pointer = parse_json_strict(&full_bytes(private_original(root, &locator)?.0, &locator)?)?;
    let repeat_dir = run_directory(pointer["repeat_run"].as_str().unwrap_or(""))?;
    let repeated = published(
        root,
        &repeat_dir,
        pointer["repeat_digest"].as_str().unwrap_or(""),
    )?;
    let signal = &repeated["repeat"]["rework_signal"];
    let original = &signal["original_result"];
    let original_path = Path::new(original["path"].as_str().unwrap_or(""));
    let run_name = original_path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .ok_or_else(|| invalid("missing original run name"))?;
    let prior_dir = run_directory(run_name)?;
    if original_path != root.join(&prior_dir).join("verification.json") || prior_dir == repeat_dir {
        return Err(invalid("the completed result belongs to another runner"));
    }
    let previous = published(
        root,
        &prior_dir,
        original["report_digest"].as_str().unwrap_or(""),
    )?;
    let project_path = Path::new(".keelume/project.md");
    let declaration = full_bytes(
        open_material_file(roots.canonical_root(), project_path)?,
        project_path,
    )?;
    let declaration_digest = hex(&declaration);
    if project.raw_digest.as_str().strip_prefix("sha256:") != Some(declaration_digest.as_str()) {
        return Err(invalid(
            "the current Project declaration differs from the Work source",
        ));
    }
    let binding = json!([".keelume/project.md", declaration_digest]);
    let at_project = |report: &Value| {
        report["source"]["files"]
            .as_array()
            .is_some_and(|rows| rows.contains(&binding))
    };
    let expected = hex(&canonicalize_json_value_v1(&json!([
        "keelume.full-repeat.v1",
        previous["source"]["commit"],
        previous["basis"]["digest"],
        previous["result_record"]["digest"]
    ]))?);
    if pointer["schema_version"] != 1
        || pointer["signal_id"] != id.as_str()
        || signal["signal_id"] != id.as_str()
        || expected != short
        || !at_project(&previous)
        || !at_project(&repeated)
        || previous["basis"] != repeated["basis"]
        || previous["source"]["commit"] != repeated["source"]["commit"]
        || previous["pass"] != true
        || previous["execution_started"] != true
        || previous["status"] != "completed"
        || previous["source"]["commit"] != signal["candidate_commit"]
        || repeated["output"]["kind"] != "project_private"
        || previous["output"]["kind"] != "project_private"
        || repeated["pass"] != false
        || repeated["repeat"]["allowed"] != false
        || repeated["repeat"]["trigger"]["digest"] != original["report_digest"]
        || repeated["status"] != "refused"
        || repeated["execution_started"] != false
        || repeated["repeat"]["reason"] != "repeat_requires_disposition"
        || repeated["repeat"]["result_history"]["status"] != "available"
        || original["result_digest"] != previous["result_record"]["digest"]
        || signal["kind"] != "repeated_full_verification"
        || signal["operation"] != "check full"
        || signal["disclosure"] != "local_only"
        || signal["write_authorized"] != false
        || signal["decision"]
            .as_str()
            .is_none_or(|decision| decision.trim().is_empty())
        || signal["basis_digest"] != previous["basis"]["digest"]
        || signal["source_digest"] != previous["source"]["digest"]
    {
        return Err(invalid(
            "the two fixed results do not describe a full repeat for this Project",
        ));
    }
    let completion = &previous["completion"];
    let count = completion["required"]
        .as_u64()
        .filter(|n| *n > 0)
        .ok_or_else(|| invalid("the original selection has no completed witnesses"))?;
    if completion["pass"] != true
        || completion["observed"].as_u64() != Some(count)
        || previous["result_record"]["completion"] != *completion
        || previous["results"].as_array().is_none_or(|rows| {
            rows.len() as u64 != count || rows.iter().any(|row| row["status"] != "passed")
        })
    {
        return Err(invalid(
            "the original result does not support its declared completed scope",
        ));
    }
    roots.revalidate()?;
    Ok(Some(
        json!({"kind":"repeated_full_verification","status":"recurring","signal_id":id,"generation_id":project.generation_id,
        "work_path":format!(".keelume/materials/work/rework/{short}.md"),"operation":"check full","decision":signal["decision"],
        "candidate_commit":previous["source"]["commit"],"source_digest":signal["source_digest"],"basis_digest":signal["basis_digest"],
        "completed_witnesses":count,"evidence_limits":previous["result_record"]["limits"],
        "original_result":{"report_path":prior_dir.join("verification.json"),"report_digest":original["report_digest"],"result_digest":original["result_digest"]},
        "repeated_operation":{"report_path":repeat_dir.join("verification.json"),"report_digest":pointer["repeat_digest"],"status":"refused"},
        "disclosure":"local_only","write_authorized":false}),
    ))
}
