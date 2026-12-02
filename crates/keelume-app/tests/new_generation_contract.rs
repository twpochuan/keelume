use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

use keelume_app::{
    OpenRequest,
    project_bootstrap::{BootstrapRequest, initialize, query_operation},
};
use keelume_store::{Store, StoreRoot, fsops::StoreIoProbe};
use serde_json::{Value, json};

fn current_profile() -> keelume_model::current::profile::CurrentProfile {
    use keelume_model::current::profile::{CurrentOwner, CurrentProfile};
    CurrentProfile {
        state_format: 3,
        enabled_owners: vec![
            CurrentOwner::Bootstrap,
            CurrentOwner::Planning,
            CurrentOwner::Review,
            CurrentOwner::WorkPackage,
            CurrentOwner::Attempt,
            CurrentOwner::Finding,
            CurrentOwner::Evidence,
            CurrentOwner::Release,
        ],
    }
}

fn git(root: &Path, args: &[&str]) {
    let result = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn repository() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    git(root.path(), &["init", "-q"]);
    git(
        root.path(),
        &[
            "-c",
            "user.name=NG contract",
            "-c",
            "user.email=ng@example.invalid",
            "commit",
            "--allow-empty",
            "-q",
            "-m",
            "base",
        ],
    );
    root
}

fn roots(root: &Path) -> OpenRequest {
    OpenRequest {
        canonical_root: root.to_owned(),
        implementation_root: root.to_owned(),
    }
}

fn original() -> Value {
    json!({
        "schema_version": 2, "protocol": "keelume/1",
        "generation_id": null, "operation_epoch": null,
        "project": {"schema_version": 1, "id": "P", "name": "Project P"},
        "operation_id": format!("sha256:{}", "1".repeat(64)),
        "actor_reference": "codex/worker", "markdown_body": "# P\r\nOriginal bytes.\n",
        "provenance": []
    })
}

fn request(value: &Value) -> BootstrapRequest {
    BootstrapRequest::from_json(&serde_json::to_vec(value).unwrap()).unwrap()
}

fn error_code(error: keelume_app::error::AppError) -> String {
    serde_json::to_value(error).unwrap()["code"]
        .as_str()
        .unwrap()
        .to_owned()
}

// Bytes, modes and link targets; directories are included so extra cache/temp
// paths cannot disappear from the observation.
fn snapshot(path: &Path) -> BTreeMap<String, (u32, Vec<u8>)> {
    fn walk(root: &Path, path: &Path, result: &mut BTreeMap<String, (u32, Vec<u8>)>) {
        let metadata = fs::symlink_metadata(path).unwrap();
        let key = path
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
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
        result.insert(key, (metadata.permissions().mode(), bytes));
        if metadata.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                walk(root, &entry.unwrap().path(), result);
            }
        }
    }
    let mut result = BTreeMap::new();
    walk(path, path, &mut result);
    result
}

#[test]
fn same_root_generation_requires_a_saved_genesis_not_only_a_staged_replacement() {
    use keelume_app::attempt::acquire_saved_generation_baseline;
    use keelume_model::{GenerationId, GitCommitId};
    let root = repository();
    let current_head = || {
        let output = Command::new("git")
            .current_dir(root.path())
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        assert!(output.status.success());
        GitCommitId::new(String::from_utf8(output.stdout).unwrap().trim()).unwrap()
    };
    let commit = |message: &str| {
        git(
            root.path(),
            &[
                "-c",
                "user.name=NG contract",
                "-c",
                "user.email=ng@example.invalid",
                "commit",
                "-q",
                "-m",
                message,
            ],
        );
    };
    let first = initialize(roots(root.path()), request(&original())).unwrap();
    let generation = GenerationId::new(first.as_json()["generation_id"].as_str().unwrap()).unwrap();
    let initial_head = current_head();
    let check = |generation: &GenerationId, expected: bool| {
        let before = snapshot(&root.path().join(".keelume"));
        let index = fs::read(root.path().join(".git/index")).ok();
        let result =
            acquire_saved_generation_baseline(roots(root.path()), generation, current_head());
        assert_eq!(result.is_ok(), expected, "{result:?}");
        assert_eq!(snapshot(&root.path().join(".keelume")), before);
        assert_eq!(fs::read(root.path().join(".git/index")).ok(), index);
        result
    };
    assert!(check(&generation, false).is_err());
    git(
        root.path(),
        &[
            "add",
            "-f",
            ".keelume/project.md",
            ".keelume/segments-v1",
            ".keelume/current-v3",
            ".keelume/content-v1",
        ],
    );
    assert!(check(&generation, false).is_err());
    commit("save first generation genesis");
    let facts = check(&generation, true).unwrap();
    assert_eq!(facts.source.generation_id(), &generation);
    assert_eq!(facts.source.sequence(), 1);
    assert!(
        acquire_saved_generation_baseline(roots(root.path()), &generation, initial_head).is_err()
    );
    let foreign = GenerationId::new(format!("sha256:{}", "f".repeat(64))).unwrap();
    assert!(check(&foreign, false).is_err());
    git(
        root.path(),
        &["update-index", "--chmod=+x", ".keelume/project.md"],
    );
    assert!(check(&generation, false).is_err());
    git(
        root.path(),
        &["update-index", "--chmod=-x", ".keelume/project.md"],
    );
    git(
        root.path(),
        &["rm", "--cached", "--", ".keelume/project.md"],
    );
    assert!(check(&generation, false).is_err());
    git(root.path(), &["add", "-f", ".keelume/project.md"]);
    assert!(check(&generation, true).is_ok());

    // Synthetic same-root cutover only. The real project authority is untouched.
    // Old bytes remain available, but neither old Git content nor old IDs prove
    // that the new generation has been saved.
    let archive = root.path().join("archived-authority");
    fs::rename(root.path().join(".keelume"), &archive).unwrap();
    let archived = snapshot(&archive);
    let mut second_request = original();
    second_request["operation_id"] = json!(format!("sha256:{}", "9".repeat(64)));
    let second = initialize(roots(root.path()), request(&second_request)).unwrap();
    let second_generation =
        GenerationId::new(second.as_json()["generation_id"].as_str().unwrap()).unwrap();
    assert_ne!(generation, second_generation);
    assert!(check(&second_generation, false).is_err());
    git(
        root.path(),
        &[
            "add",
            "-A",
            "-f",
            "--",
            ".keelume/project.md",
            ".keelume/segments-v1",
            ".keelume/current-v3",
            ".keelume/content-v1",
        ],
    );
    assert!(check(&second_generation, false).is_err());
    commit("save replacement generation genesis");
    assert!(check(&second_generation, true).is_ok());
    assert!(check(&generation, false).is_err());
    assert_eq!(snapshot(&archive), archived);

    let project = fs::read(root.path().join(".keelume/project.md")).unwrap();
    fs::write(
        root.path().join(".keelume/project.md"),
        b"arbitrary replacement",
    )
    .unwrap();
    assert!(check(&second_generation, false).is_err());
    fs::write(root.path().join(".keelume/project.md"), &project).unwrap();
    fs::rename(
        root.path().join(".keelume/project.md"),
        root.path().join("project-copy.md"),
    )
    .unwrap();
    std::os::unix::fs::symlink(
        "../project-copy.md",
        root.path().join(".keelume/project.md"),
    )
    .unwrap();
    assert!(check(&second_generation, false).is_err());
}

#[test]
fn saved_generation_policy_keeps_append_classification_and_rejects_mixed_or_unpinned_facts() {
    use keelume_engine::attempt::workspace::{
        AttemptCanonicalContentV2 as Content, AttemptCanonicalSourceV2 as Source,
    };
    use keelume_engine::attempt::workspace::{
        AttemptCanonicalDispositionV1 as D, classify_canonical_path,
        validate_saved_generation_baseline,
    };
    use keelume_model::{CanonicalSegmentedContentV1 as C, GenerationId, RepoRelativePath};
    let root = repository();
    let first = initialize(roots(root.path()), request(&original())).unwrap();
    git(
        root.path(),
        &[
            "add",
            "-f",
            ".keelume/project.md",
            ".keelume/segments-v1",
            ".keelume/current-v3",
            ".keelume/content-v1",
        ],
    );
    git(
        root.path(),
        &[
            "-c",
            "user.name=NG contract",
            "-c",
            "user.email=ng@example.invalid",
            "commit",
            "-q",
            "-m",
            "save genesis",
        ],
    );
    let head = Command::new("git")
        .current_dir(root.path())
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert!(head.status.success());
    let commit =
        keelume_model::GitCommitId::new(String::from_utf8(head.stdout).unwrap().trim()).unwrap();
    let generation = GenerationId::new(first.as_json()["generation_id"].as_str().unwrap()).unwrap();
    let authority = keelume_git::WorkspaceAuthority::bind(keelume_git::WorkspaceRequest {
        locator: keelume_git::ProjectLocator {
            project_id: keelume_model::ProjectId::new("P").unwrap(),
            canonical_root: root.path().to_owned(),
        },
        implementation_root: root.path().to_owned(),
        base_commit: commit.clone(),
    })
    .unwrap();
    let valid = keelume_app::attempt::acquire_saved_generation_baseline(
        roots(root.path()),
        &generation,
        commit,
    )
    .unwrap();
    let Source::Segmented(valid_source) = &valid.source else {
        panic!("segmented source required")
    };
    let ledger = RepoRelativePath::new(format!(
        ".keelume/segments-v1/{:020}.jsonl",
        valid_source.head.active.ordinal
    ))
    .unwrap();
    let genesis = RepoRelativePath::new(".keelume/segments-v1/00000000000000000000.jsonl").unwrap();
    // Explicit pure-policy facts for a later active-segment append, not a
    // legal owner event or proof of Store production. The saved base/head stay fixed.
    let mut appended = valid.clone();
    let Source::Segmented(source) = &mut appended.source else {
        unreachable!()
    };
    source.cut.sequence = 2;
    source.cut.encoded_byte_count += 100;
    source.cut.event_digest =
        Some(keelume_model::Sha256Digest::new(format!("sha256:{}", "a".repeat(64))).unwrap());
    let Some(Content::Segmented(C::SegmentPrefix { prefix })) = &mut appended
        .paths
        .get_mut(&ledger)
        .unwrap()
        .live
        .as_mut()
        .unwrap()
        .content
    else {
        panic!("actual active segment prefix required")
    };
    prefix.through = source.cut.clone();
    prefix.byte_length += 100;
    prefix.bytes_digest =
        keelume_model::Sha256Digest::new(format!("sha256:{}", "b".repeat(64))).unwrap();
    let appended_prefix = prefix.clone();
    validate_saved_generation_baseline(&generation, authority.binding(), &appended).unwrap();
    assert_eq!(
        classify_canonical_path(
            &appended.source,
            authority.binding(),
            &ledger,
            appended.paths.get(&ledger)
        ),
        D::SegmentPrefix
    );
    for field in [
        "generation",
        "source",
        "base",
        "head",
        "missing",
        "empty",
        "regression",
    ] {
        let mut bad = appended.clone();
        match field {
            "generation" => {
                let Source::Segmented(source) = &mut bad.source else {
                    unreachable!()
                };
                source.generation_id =
                    GenerationId::new(format!("sha256:{}", "c".repeat(64))).unwrap();
            }
            "source" => bad.source_revalidated = false,
            "base" => bad.base_commit = keelume_model::GitCommitId::new("d".repeat(40)).unwrap(),
            "head" => bad.head_commit = keelume_model::GitCommitId::new("e".repeat(40)).unwrap(),
            "missing" => bad.paths.get_mut(&genesis).unwrap().base = None,
            "empty" => {
                let Some(Content::Segmented(C::SegmentPrefix { prefix })) = &mut bad
                    .paths
                    .get_mut(&genesis)
                    .unwrap()
                    .base
                    .as_mut()
                    .unwrap()
                    .content
                else {
                    unreachable!()
                };
                prefix.through = prefix.start.before.clone();
                prefix.byte_length = 0;
                prefix.bytes_digest =
                    keelume_model::Sha256Digest::new(format!("sha256:{}", "b".repeat(64))).unwrap();
            }
            "regression" => {
                bad.paths
                    .get_mut(&ledger)
                    .unwrap()
                    .head
                    .as_mut()
                    .unwrap()
                    .content = Some(Content::Segmented(C::SegmentPrefix {
                    prefix: appended_prefix.clone(),
                }));
            }
            _ => unreachable!(),
        }
        assert!(
            validate_saved_generation_baseline(&generation, authority.binding(), &bad).is_err(),
            "{field}"
        );
    }
    let unrelated = RepoRelativePath::new(".keelume/unrecognized.md").unwrap();
    assert_eq!(
        classify_canonical_path(&valid.source, authority.binding(), &unrelated, None),
        D::MissingFacts
    );
}

#[test]
fn public_genesis_exact_status_and_query_preserve_original_receipt_without_a_writer() {
    let root = repository();
    let raw = original();
    let first = initialize(roots(root.path()), request(&raw)).unwrap();
    assert_eq!(first.as_json()["event"]["sequence"], 1);
    assert_eq!(first.as_json()["protocol"], "keelume/1");
    let generation = first.as_json()["generation_id"].clone();
    assert_eq!(first.as_json()["event"]["generation_id"], generation);
    let retry = initialize(roots(root.path()), request(&raw)).unwrap();
    assert_eq!(retry.as_json(), first.as_json());

    let (store, _) =
        Store::open_current_v2(StoreRoot::new(root.path().to_owned()), &current_profile()).unwrap();
    let lease = store.acquire_current_writer_v2(&current_profile()).unwrap();
    let before = snapshot(&root.path().join(".keelume"));
    let probe = StoreIoProbe::start(&root.path().join(".keelume/.runtime")).unwrap();
    let status = keelume_app::project::status(roots(root.path())).unwrap();
    assert_eq!(status.as_json()["state"], "initialized");
    assert_eq!(status.as_json()["generation_id"], generation);
    assert_eq!(status.as_json()["operation_epoch"], 1);
    assert_eq!(
        status.as_json()["profile"],
        json!({"state_format":3,"enabled_owners":["bootstrap","planning","review","work_package","attempt","finding","evidence","release"]})
    );
    assert_eq!(status.as_json()["capabilities"]["planning"], "current_v2");
    assert_eq!(status.as_json()["capabilities"]["review"], "current_v2");
    for owner in ["plan_approval_selection", "work_package"] {
        assert_eq!(status.as_json()["capabilities"][owner], "current_v2");
    }
    assert_eq!(
        status.as_json()["capabilities"]["attempt"],
        "review_resume_current_v3"
    );
    assert_eq!(
        status.as_json()["capabilities"]["attempt_review"],
        "current_v3"
    );
    assert_eq!(
        status.as_json()["capabilities"]["attempt_resume"],
        "current_v2"
    );
    assert_eq!(
        status.as_json()["capabilities"]["evidence"],
        "controlled_run_current_v1"
    );
    assert_eq!(
        status.as_json()["capabilities"]["finding"],
        "record_link_resolve_invalidate_current_v4"
    );
    assert_eq!(status.as_json()["capabilities"]["postreview"], "current_v2");
    assert_eq!(status.as_json()["capabilities"]["release"], "current_v1");
    assert!(status.as_json()["selected_plan"].is_null());
    assert!(status.as_json().get("work_package_specs").is_none());
    assert_eq!(status.as_json()["write_authorized"], false);
    let found = query_operation(roots(root.path()), request(&raw)).unwrap();
    assert_eq!(found.as_json()["outcome"], "exact");
    assert_eq!(found.as_json()["operation_epoch"], 1);
    assert_eq!(found.as_json()["receipt"], *first.as_json());
    assert_eq!(found.as_json()["audit_event"]["actor"], "codex/worker");
    assert_eq!(found.as_json()["read_prefix"]["generation_id"], generation);
    assert_eq!(found.as_json()["excludes_in_flight"], false);
    assert_eq!(probe.snapshot().write_chunks, 0);
    assert_eq!(snapshot(&root.path().join(".keelume")), before);
    drop(lease);
}

#[test]
fn complete_same_operation_conflicts_do_not_rewrite_audit_or_authority() {
    let root = repository();
    let raw = original();
    initialize(roots(root.path()), request(&raw)).unwrap();
    let before = snapshot(&root.path().join(".keelume"));
    let mut variants = Vec::new();
    for (key, value) in [
        ("actor_reference", json!("codex/other")),
        ("markdown_body", json!("# P\nChanged")),
        (
            "provenance",
            json!([{"kind":"other","locator":"different","observed_digest":null}]),
        ),
        (
            "project",
            json!({"schema_version":1,"id":"P","name":"Changed"}),
        ),
    ] {
        let mut changed = raw.clone();
        changed[key] = value;
        variants.push(changed);
    }
    for changed in variants {
        let query = query_operation(roots(root.path()), request(&changed)).unwrap();
        assert_eq!(query.as_json()["outcome"], "conflict");
        assert!(initialize(roots(root.path()), request(&changed)).is_err());
        assert_eq!(snapshot(&root.path().join(".keelume")), before);
    }
    let mut foreign = raw;
    foreign["operation_id"] = json!(format!("sha256:{}", "2".repeat(64)));
    assert_eq!(
        error_code(query_operation(roots(root.path()), request(&foreign)).unwrap_err()),
        "generation_mismatch"
    );
    assert_eq!(snapshot(&root.path().join(".keelume")), before);
}

#[test]
fn identifiable_project_orphan_is_missing_at_prefix_and_resumes_only_original_init() {
    let root = repository();
    let raw = original();
    let parsed =
        keelume_engine::BootstrapInitRequest::from_json(&serde_json::to_vec(&raw).unwrap())
            .unwrap();
    let prepared = parsed.prepare().unwrap();
    let (store, lease, _) = Store::initialize_current_v2(
        StoreRoot::new(root.path().to_owned()),
        keelume_store::artifact::ArtifactDraft {
            protocol: prepared.protocol().to_owned(),
            generation_id: prepared.generation_id().clone(),
            work_package_candidate_publication: None,
            plan_candidate_publication: None,
            project_init: Some(prepared.project_init()),
            payload: prepared.declaration(),
            semantic_json: prepared.semantic_json().clone(),
            markdown_body: prepared.markdown_body().to_owned(),
        },
        &current_profile(),
    )
    .unwrap();
    let before = snapshot(&root.path().join(".keelume"));
    let query = query_operation(roots(root.path()), request(&raw)).unwrap();
    assert_eq!(query.as_json()["outcome"], "missing");
    assert_eq!(query.as_json()["read_prefix"]["last_sequence"], 0);
    assert_eq!(
        keelume_app::project::status(roots(root.path()))
            .unwrap()
            .as_json()["state"],
        "bootstrap_pending"
    );
    assert_eq!(snapshot(&root.path().join(".keelume")), before);
    drop(lease);
    drop(store);
    let result = initialize(roots(root.path()), request(&raw)).unwrap();
    assert_eq!(result.as_json()["event"]["sequence"], 1);
    assert_eq!(
        initialize(roots(root.path()), request(&raw))
            .unwrap()
            .as_json(),
        result.as_json()
    );
}

#[test]
fn malformed_or_retired_init_contract_never_creates_authority() {
    let root = repository();
    let raw = original();
    let valid = serde_json::to_string(&raw).unwrap();
    let duplicate = valid.replacen(
        "\"protocol\":",
        "\"protocol\":\"keelume/1\",\"protocol\":",
        1,
    );
    let nested_duplicate = valid.replacen("\"name\":", "\"name\":\"duplicate\",\"name\":", 1);
    for bytes in [duplicate.as_bytes(), nested_duplicate.as_bytes()] {
        assert!(BootstrapRequest::from_json(bytes).is_err());
    }
    for key in [
        "schema_version",
        "protocol",
        "generation_id",
        "operation_epoch",
        "operation_id",
        "actor_reference",
        "project",
        "provenance",
    ] {
        let mut missing = raw.clone();
        missing.as_object_mut().unwrap().remove(key);
        assert!(
            BootstrapRequest::from_json(&serde_json::to_vec(&missing).unwrap()).is_err(),
            "{key}"
        );
    }
    for (key, value) in [
        ("schema_version", json!(1)),
        ("schema_version", json!(3)),
        ("operation_epoch", json!(0)),
        ("operation_epoch", json!(1)),
        ("operation_epoch", json!("1")),
        ("protocol", json!("keelume-ng/2")),
        ("generation_id", json!(format!("sha256:{}", "0".repeat(64)))),
        ("source", json!({})),
        ("locator", json!({})),
        ("proof", json!({})),
        ("actor", json!({"session_id":"old","agent_id":null})),
    ] {
        let mut changed = raw.clone();
        changed[key] = value;
        assert!(
            BootstrapRequest::from_json(&serde_json::to_vec(&changed).unwrap()).is_err(),
            "{key}"
        );
    }
    assert!(!root.path().join(".keelume").exists());
}

#[test]
fn unrecognized_scaffold_and_symlink_are_refused_without_changing_either_root() {
    for partial in [false, true] {
        let root = repository();
        let authority = root.path().join(".keelume");
        fs::create_dir(&authority).unwrap();
        if partial {
            fs::write(
                authority.join("project.md"),
                b"+++\nschema_version = 1\n+++\n# Legacy\n",
            )
            .unwrap();
            fs::write(authority.join("events.jsonl"), b"old ledger\n").unwrap();
        } else {
            fs::write(
                authority.join("unrecognized.txt"),
                b"not a recognized managed-root component\n",
            )
            .unwrap();
        }
        let before = snapshot(&authority);
        assert!(initialize(roots(root.path()), request(&original())).is_err());
        assert_eq!(snapshot(&authority), before);
    }
    let root = repository();
    let other = tempfile::tempdir().unwrap();
    fs::write(other.path().join("sentinel"), b"unchanged").unwrap();
    std::os::unix::fs::symlink(other.path(), root.path().join(".keelume")).unwrap();
    let before = snapshot(other.path());
    assert!(initialize(roots(root.path()), request(&original())).is_err());
    assert_eq!(snapshot(other.path()), before);
    assert!(
        fs::symlink_metadata(root.path().join(".keelume"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn recovery_rejects_wrong_generation_and_duplicate_keys_before_effects() {
    let root = repository();
    initialize(roots(root.path()), request(&original())).unwrap();
    let before = snapshot(&root.path().join(".keelume"));
    let request = json!({
        "protocol":"keelume/1", "generation_id":format!("sha256:{}", "0".repeat(64)),
        "expected_last_sequence":1, "expected_last_digest":null, "confirmation":"rebuild_cache"
    });
    let bytes = serde_json::to_vec(&request).unwrap();
    let session = keelume_app::recovery::mutation::RecoverySessionV1::open(root.path()).unwrap();
    let error = session
        .execute(
            keelume_app::recovery::mutation::RecoveryMutationV1::CacheRebuild,
            &bytes,
        )
        .unwrap_err();
    assert_eq!(error_code(error), "generation_mismatch");
    let duplicated = String::from_utf8(bytes).unwrap().replacen(
        "\"protocol\":",
        "\"protocol\":\"keelume/1\",\"protocol\":",
        1,
    );
    let session = keelume_app::recovery::mutation::RecoverySessionV1::open(root.path()).unwrap();
    assert!(
        session
            .execute(
                keelume_app::recovery::mutation::RecoveryMutationV1::CacheRebuild,
                duplicated.as_bytes()
            )
            .is_err()
    );
    assert_eq!(snapshot(&root.path().join(".keelume")), before);
}

#[test]
fn bootstrap_current_reads_do_not_walk_unrelated_retired_runtime_outputs() {
    let root = repository();
    let raw = original();
    initialize(roots(root.path()), request(&raw)).unwrap();
    let unrelated = root
        .path()
        .join(".keelume/.runtime/retired-verification-fixture/deep");
    fs::create_dir_all(&unrelated).unwrap();
    fs::write(
        unrelated.join("first.log"),
        b"old non-authoritative verification output",
    )
    .unwrap();
    let measure = || {
        let started = std::time::Instant::now();
        let probe = StoreIoProbe::start(&root.path().join(".keelume/.runtime")).unwrap();
        let status = keelume_app::project::status(roots(root.path())).unwrap();
        let query = query_operation(roots(root.path()), request(&raw)).unwrap();
        let work = probe.snapshot();
        eprintln!(
            "NG001 bootstrap current elapsed_ns={} work={}",
            started.elapsed().as_nanos(),
            serde_json::to_string(&work).unwrap()
        );
        assert_eq!(status.as_json()["state"], "initialized");
        assert_eq!(query.as_json()["outcome"], "exact");
        assert_eq!(work.write_chunks, 0);
        work
    };
    let small = measure();
    for index in 0..256 {
        fs::write(
            unrelated.join(format!("{index}.log")),
            b"unrelated old output",
        )
        .unwrap();
    }
    let large = measure();
    assert_eq!(large.metadata_calls, small.metadata_calls);
    assert_eq!(large.directory_reads, small.directory_reads);
    assert_eq!(large.directory_entries, small.directory_entries);
    assert_eq!(large.completed_read_bytes, small.completed_read_bytes);
    fs::remove_file(unrelated.join("first.log")).unwrap();
    let retired = measure();
    assert_eq!(retired.completed_read_bytes, small.completed_read_bytes);
    // This proves Bootstrap current ignores unrelated runtime output, not that
    // later owners already implemented accepted-support retirement.
}

#[test]
fn recovery_requires_explicit_nullable_digests_without_acquiring_writer() {
    use keelume_app::recovery::mutation::{RecoveryMutationV1, RecoverySessionV1};
    let root = repository();
    let receipt = initialize(roots(root.path()), request(&original())).unwrap();
    let generation = receipt.as_json()["generation_id"].clone();
    let profile = current_profile();
    let (store, _) =
        Store::open_current_v2(StoreRoot::new(root.path().to_owned()), &profile).unwrap();
    let _lease = store.acquire_current_writer_v2(&profile).unwrap();
    // Derive the complete current request before changing one nullable field.
    // Missing newly required segment fields must not mask this decode witness.
    {
        use std::io::Write;
        fs::OpenOptions::new()
            .append(true)
            .open(current_active_segment_path(root.path()))
            .unwrap()
            .write_all(b"{\"partial\":")
            .unwrap();
    }
    let mut tail_request = RecoverySessionV1::open(root.path())
        .unwrap()
        .tail_plan()
        .unwrap()
        .as_json()
        .clone();
    tail_request["confirmation"] = json!(format!(
        "apply_tail_repair:{}",
        tail_request["plan_digest"].as_str().unwrap()
    ));
    let before = snapshot(&root.path().join(".keelume"));
    for (kind, value, field) in [
        (
            RecoveryMutationV1::CacheRebuild,
            json!({
                "protocol":"keelume/1", "generation_id":generation,
                "expected_last_sequence":1,
                "expected_last_digest":receipt.as_json()["event"]["event_digest"],
                "confirmation":"rebuild_cache"
            }),
            "expected_last_digest",
        ),
        (
            RecoveryMutationV1::TailApply,
            tail_request,
            "prefix_last_digest",
        ),
    ] {
        for replacement in [None, Some(json!(7)), Some(json!({}))] {
            let mut malformed = value.clone();
            match replacement {
                None => {
                    malformed.as_object_mut().unwrap().remove(field);
                }
                Some(replacement) => {
                    malformed[field] = replacement;
                }
            }
            let error = RecoverySessionV1::open(root.path())
                .unwrap()
                .execute(kind, &serde_json::to_vec(&malformed).unwrap())
                .unwrap_err();
            assert_eq!(error_code(error), "invalid_request", "{field}");
            assert_eq!(snapshot(&root.path().join(".keelume")), before);
        }
    }
}

#[test]
fn same_generation_tail_recovery_is_stale_safe_and_exact_without_reappend() {
    use keelume_app::recovery::mutation::{RecoveryMutationV1, RecoverySessionV1};
    use std::io::Write;
    let root = repository();
    initialize(roots(root.path()), request(&original())).unwrap();
    let ledger = current_active_segment_path(root.path());
    let committed = fs::read(&ledger).unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(&ledger)
        .unwrap()
        .write_all(b"{\"protocol\":")
        .unwrap();
    let inspection = keelume_app::recovery::inspect(root.path()).unwrap();
    let mut plan = inspection.as_json()["tail_repair_plan"].clone();
    assert!(plan.is_object());
    assert!(query_operation(roots(root.path()), request(&original())).is_err());
    plan["protocol"] = json!("keelume/1");
    plan["confirmation"] = json!(format!(
        "apply_tail_repair:{}",
        plan["plan_digest"].as_str().unwrap()
    ));
    let mut stale = plan.clone();
    stale["original_len"] = json!(0);
    let before = snapshot(&root.path().join(".keelume"));
    assert!(
        RecoverySessionV1::open(root.path())
            .unwrap()
            .execute(
                RecoveryMutationV1::TailApply,
                &serde_json::to_vec(&stale).unwrap()
            )
            .is_err()
    );
    assert_eq!(snapshot(&root.path().join(".keelume")), before);
    for expected in ["applied", "already_applied"] {
        let result = RecoverySessionV1::open(root.path())
            .unwrap()
            .execute(
                RecoveryMutationV1::TailApply,
                &serde_json::to_vec(&plan).unwrap(),
            )
            .unwrap();
        assert_eq!(result.as_json()["outcome"], expected);
        assert_eq!(fs::read(&ledger).unwrap(), committed);
    }
    assert_eq!(
        query_operation(roots(root.path()), request(&original()))
            .unwrap()
            .as_json()["outcome"],
        "exact"
    );
}

#[test]
fn same_generation_cache_rebuild_preserves_authority_and_does_not_publish_a_lease() {
    use keelume_app::recovery::mutation::{RecoveryMutationV1, RecoverySessionV1};
    let root = repository();
    let receipt = initialize(roots(root.path()), request(&original())).unwrap();
    let ledger = current_segment_snapshot(root.path());
    let project = fs::read(root.path().join(".keelume/project.md")).unwrap();
    fs::write(
        root.path()
            .join(".keelume/.runtime/operations-v3/manifest.json"),
        b"corrupt locator",
    )
    .unwrap();
    let inspection = keelume_app::recovery::inspect(root.path()).unwrap();
    assert_eq!(
        inspection.as_json()["locator"]["state"],
        "recovery_required"
    );
    assert_eq!(
        inspection.as_json()["recoverable_action"],
        "recover cache-rebuild"
    );
    let input = json!({"protocol":"keelume/1", "generation_id":receipt.as_json()["generation_id"],
        "expected_last_sequence":inspection.as_json()["authority"]["last_sequence"],
        "expected_last_digest":inspection.as_json()["authority"]["last_digest"],
        "confirmation":"rebuild_cache"});
    let result = RecoverySessionV1::open(root.path())
        .unwrap()
        .execute(
            RecoveryMutationV1::CacheRebuild,
            &serde_json::to_vec(&input).unwrap(),
        )
        .unwrap();
    assert_eq!(
        result.as_json()["locator"],
        "rebuilt",
        "{}",
        result.as_json()
    );
    assert_eq!(current_segment_snapshot(root.path()), ledger);
    assert_eq!(
        fs::read(root.path().join(".keelume/project.md")).unwrap(),
        project
    );
    assert!(
        !root
            .path()
            .join(".keelume/.runtime/codex/lease.json")
            .exists()
    );
    assert_eq!(result.as_json()["domain_mutation"], false);
    assert_eq!(result.as_json()["write_authorized"], false);
    assert_eq!(
        query_operation(roots(root.path()), request(&original()))
            .unwrap()
            .as_json()["receipt"],
        receipt.as_json().clone()
    );
    assert_eq!(
        keelume_app::project::status(roots(root.path()))
            .unwrap()
            .as_json()["state"],
        "initialized"
    );
}

#[test]
fn unsupported_owner_refuses_current_use_but_allows_physical_tail_repair() {
    use keelume_app::recovery::mutation::{RecoveryMutationV1, RecoverySessionV1};
    use keelume_model::current::{
        BeforeRoots, CurrentEventPayload, OwnerDelta, profile::CurrentOwner,
    };
    use keelume_model::{
        DeclaredRef, NG_PROTOCOL, Sha256Digest, ValidatedText, canonical::CanonicalPayload,
    };
    use std::io::Write;
    for typed_current in [false, true] {
        let root = repository();
        initialize(roots(root.path()), request(&original())).unwrap();
        let current = keelume_app::project::status(roots(root.path())).unwrap();
        let (store, source) =
            Store::open_current_v2(StoreRoot::new(root.path().to_owned()), &current_profile())
                .unwrap();
        let mut lease = store.acquire_current_writer_v2(&current_profile()).unwrap();
        let operation = Sha256Digest::new(format!("sha256:{}", "3".repeat(64))).unwrap();
        let payload = if typed_current {
            CurrentEventPayload {
                payload_version: 3,
                profile: current_profile(),
                operation_address: keelume_model::event::OperationAddress::Public(
                    keelume_model::event::OperationKey {
                        generation_id: store.generation_id().clone(),
                        operation_epoch: keelume_model::OperationEpoch::new(
                            current.as_json()["operation_epoch"].as_u64().unwrap(),
                        )
                        .unwrap(),
                        operation_id: operation.clone(),
                    },
                ),
                route: ValidatedText::new("fixture.unsupported_owner").unwrap(),
                request_fingerprint: operation.clone(),
                before_roots: BeforeRoots::Initialized(source.roots().to_vec()),
                after_roots: source.roots().to_vec(),
                deltas: vec![OwnerDelta {
                    owner: CurrentOwner::Bootstrap,
                    delta_version: 3,
                    payload: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
                }],
                first_result: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
            }
            .to_payload()
            .unwrap()
        } else {
            CanonicalPayload::new(b"{}".to_vec()).unwrap()
        };
        let draft = keelume_store::ledger::EventDraft {
            protocol: NG_PROTOCOL.to_owned(),
            generation_id: store.generation_id().clone(),
            operation_id: operation,
            actor: DeclaredRef::new("unmigrated/fixture").unwrap(),
            action: ValidatedText::new("fixture.unsupported_owner").unwrap(),
            subjects: vec![],
            artifacts: vec![],
            payload,
        };
        let (expected_sequence, expected_event_digest) = if typed_current {
            let (event, is_new, locator) = store
                .append_current_v2(&mut lease, &source, draft, None)
                .unwrap()
                .into_parts();
            assert!(is_new);
            locator.unwrap();
            (event.event().sequence, event.event().event_digest.clone())
        } else {
            // A complete legacy-format event in the actual current tail is
            // deliberately invalid. A separate obsolete events.jsonl file
            // would exercise the wrong trigger after segmented initialization.
            let preview = draft
                .canonical_bytes_preview(
                    source.cut().last_sequence + 1,
                    source.cut().last_digest.clone(),
                )
                .unwrap();
            let path = current_active_segment_path(root.path());
            fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(preview.bytes())
                .unwrap();
            (
                source.cut().last_sequence + 1,
                preview.anticipated_event_digest().clone(),
            )
        };
        drop(lease);
        let expected = "recovery_required";
        // A physical current envelope is not a delivered owner. Exercise live
        // Bootstrap readers, not the intentionally unavailable aggregate API.
        let before = snapshot(&root.path().join(".keelume"));
        let current_error = keelume_app::project::status(roots(root.path())).unwrap_err();
        assert_eq!(current_error.code(), expected);
        assert_eq!(
            error_code(keelume_app::project::validate(roots(root.path())).unwrap_err()),
            expected
        );
        assert_eq!(
            error_code(query_operation(roots(root.path()), request(&original())).unwrap_err()),
            expected
        );
        assert_eq!(snapshot(&root.path().join(".keelume")), before);
        let ledger = current_active_segment_path(root.path());
        let complete_prefix = fs::read(&ledger).unwrap();
        if typed_current {
            // A complete physical tail and a damaged locator isolate owner
            // qualification from the separate partial-tail proposal guard.
            fs::write(
                root.path()
                    .join(".keelume/.runtime/operations-v3/manifest.json"),
                b"corrupt locator",
            )
            .unwrap();
            let before_doctor = snapshot(root.path());
            let doctor = keelume_app::recovery::inspect(root.path()).unwrap();
            let doctor = doctor.as_json();
            assert!(doctor["tail_repair_plan"].is_null());
            assert_eq!(doctor["locator"]["state"], "recovery_required");
            assert_eq!(doctor["recoverable_action"], "recover cache-rebuild");
            assert_eq!(doctor["owner_qualification"]["state"], "unavailable");
            assert_eq!(
                doctor["owner_qualification"]["source"],
                json!(current_error.source_kind())
            );
            assert_eq!(doctor["owner_qualification"]["code"], current_error.code());
            assert_eq!(
                doctor["owner_qualification"]["detail"],
                current_error.detail()
            );
            assert_eq!(doctor["authority"]["last_sequence"], expected_sequence);
            assert_eq!(
                doctor["authority"]["last_digest"],
                json!(expected_event_digest)
            );
            assert!(doctor["cache_rebuild_proposal"].is_null());
            assert_eq!(doctor["write_authorized"], false);
            assert_eq!(snapshot(root.path()), before_doctor);
        }
        let cache = json!({"protocol":NG_PROTOCOL, "generation_id":store.generation_id(),
            "expected_last_sequence":expected_sequence,
            "expected_last_digest":expected_event_digest, "confirmation":"rebuild_cache"});
        let error = RecoverySessionV1::open(root.path())
            .and_then(|session| {
                session.execute(
                    RecoveryMutationV1::CacheRebuild,
                    &serde_json::to_vec(&cache).unwrap(),
                )
            })
            .unwrap_err();
        assert_eq!(error.code(), expected);
        if typed_current {
            let error = json!(error);
            assert_eq!(error["object"]["derived_effects"]["locator"], "rebuilt");
            assert_eq!(
                error["object"]["derived_effects"]["current_base"],
                "unchanged"
            );
            assert_eq!(error["object"]["domain_event_cut"], "unchanged");
            assert_eq!(error["object"]["domain_mutation_requested"], false);
        } else {
            assert_eq!(snapshot(&root.path().join(".keelume")), before);
        }
        assert_eq!(fs::read(&ledger).unwrap(), complete_prefix);
        fs::OpenOptions::new()
            .append(true)
            .open(current_active_segment_path(root.path()))
            .unwrap()
            .write_all(b"{\"partial\":")
            .unwrap();
        let before = snapshot(&root.path().join(".keelume"));
        if typed_current {
            let doctor = keelume_app::recovery::inspect(root.path()).unwrap();
            assert_eq!(
                doctor.as_json()["owner_qualification"]["state"],
                "unavailable"
            );
            assert_eq!(doctor.as_json()["recoverable_action"], "recover tail-apply");
            assert_eq!(
                doctor.as_json()["authority"]["last_sequence"],
                expected_sequence
            );
            assert_eq!(snapshot(&root.path().join(".keelume")), before);
            let mut plan = RecoverySessionV1::open(root.path())
                .unwrap()
                .tail_plan()
                .unwrap()
                .as_json()
                .clone();
            plan["confirmation"] = json!(format!(
                "apply_tail_repair:{}",
                plan["plan_digest"].as_str().unwrap()
            ));
            let repaired = RecoverySessionV1::open(root.path())
                .unwrap()
                .execute(
                    RecoveryMutationV1::TailApply,
                    &serde_json::to_vec(&plan).unwrap(),
                )
                .unwrap();
            assert_eq!(repaired.as_json()["outcome"], "applied");
            assert_eq!(fs::read(&ledger).unwrap(), complete_prefix);
            let physical = store.acquire_current_v2(&current_profile()).unwrap();
            assert_eq!(physical.cut().last_sequence, expected_sequence);
            assert_eq!(
                physical.cut().last_digest.as_ref(),
                Some(&expected_event_digest)
            );
            assert_eq!(
                keelume_app::recovery::inspect(root.path())
                    .unwrap()
                    .as_json()["owner_qualification"]["state"],
                "unavailable"
            );
            assert_eq!(
                error_code(keelume_app::project::status(roots(root.path())).unwrap_err()),
                expected
            );
        } else {
            // A complete malformed current envelope is not a semantic-only
            // failure; physical recovery must not erase it to reach the suffix.
            assert_eq!(
                store
                    .inspect_current_recovery_v2(&current_profile())
                    .err()
                    .unwrap()
                    .code,
                keelume_store::StoreErrorCode::RecoveryRequired,
            );
            assert_eq!(
                error_code(
                    RecoverySessionV1::open(root.path())
                        .and_then(RecoverySessionV1::tail_plan)
                        .unwrap_err()
                ),
                expected,
            );
            assert_eq!(
                error_code(keelume_app::recovery::inspect(root.path()).unwrap_err()),
                expected
            );
            let error = RecoverySessionV1::open(root.path())
                .and_then(|session| {
                    session.execute(
                        RecoveryMutationV1::TailApply,
                        // Opening must refuse the complete bad envelope before
                        // request decoding; this intentionally invalid request
                        // must never become invalid_request or an executable plan.
                        b"{}",
                    )
                })
                .unwrap_err();
            assert_eq!(error_code(error), expected);
            assert_eq!(snapshot(&root.path().join(".keelume")), before);
        }
    }
}

#[test]
fn read_acquisition_and_refresh_validate_the_complete_genesis_owner() {
    use keelume_model::current::BeforeRoots;
    use keelume_model::{DeclaredRef, NG_PROTOCOL, Sha256Digest, ValidatedText};
    for route in ["fixture.other_owner", "project_init"] {
        let root = repository();
        let receipt = initialize(roots(root.path()), request(&original())).unwrap();
        let clean = snapshot(&root.path().join(".keelume"));
        // The delivered reader refreshes by reopening the same current provider.
        // Retired aggregate ReadView/Application/QuerySession refresh contracts
        // remain downstream obligations; this witness does not claim them.
        let status = keelume_app::project::status(roots(root.path())).unwrap();
        let validated = keelume_app::project::validate(roots(root.path())).unwrap();
        let exact = query_operation(roots(root.path()), request(&original())).unwrap();
        assert_eq!(exact.as_json()["outcome"], "exact");
        assert_eq!(exact.as_json()["receipt"], receipt.as_json().clone());
        let saved_outputs = (
            status.as_json().clone(),
            validated.as_json().clone(),
            exact.as_json().clone(),
        );
        assert_eq!(
            keelume_app::project::status(roots(root.path()))
                .unwrap()
                .as_json(),
            status.as_json()
        );
        assert_eq!(
            keelume_app::project::validate(roots(root.path()))
                .unwrap()
                .as_json(),
            validated.as_json()
        );
        assert_eq!(
            query_operation(roots(root.path()), request(&original()))
                .unwrap()
                .as_json(),
            exact.as_json()
        );
        assert_eq!(snapshot(&root.path().join(".keelume")), clean);

        let (store, source) =
            Store::open_current_v2(StoreRoot::new(root.path().to_owned()), &current_profile())
                .unwrap();
        let saved_cut = source.cut().clone();
        let saved_roots = source.roots().to_vec();
        let mut payload = source
            .base_payload()
            .or_else(|| source.checked_tail().next().map(|(_, payload)| payload))
            .unwrap()
            .clone();
        payload.before_roots = BeforeRoots::Initialized(saved_roots.clone());
        payload.route = ValidatedText::new(route).unwrap();
        payload.request_fingerprint =
            Sha256Digest::new(format!("sha256:{}", "5".repeat(64))).unwrap();
        payload.operation_address =
            keelume_model::event::OperationAddress::Public(keelume_model::event::OperationKey {
                generation_id: store.generation_id().clone(),
                operation_epoch: payload.operation_address.operation().operation_epoch,
                operation_id: payload.request_fingerprint.clone(),
            });
        let mut writer = store.acquire_current_writer_v2(&current_profile()).unwrap();
        // The original typed delta/root is deliberately replayed at a second
        // physical cut. This is never a legal second Bootstrap or owner success.
        let (_, is_new, locator) = store
            .append_current_v2(
                &mut writer,
                &source,
                keelume_store::ledger::EventDraft {
                    protocol: NG_PROTOCOL.to_owned(),
                    generation_id: store.generation_id().clone(),
                    operation_id: payload.request_fingerprint.clone(),
                    actor: DeclaredRef::new("read/fixture").unwrap(),
                    action: ValidatedText::new(if route == "project_init" {
                        "keelume.project.initialized.v1"
                    } else {
                        "fixture.other_owner"
                    })
                    .unwrap(),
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
        let before = snapshot(&root.path().join(".keelume"));
        assert_eq!(
            store.check_current_v2(&source).unwrap_err().code,
            keelume_store::StoreErrorCode::ReadSourceChanged
        );
        let fresh = store.acquire_current_v2(&current_profile()).unwrap();
        assert_eq!(fresh.cut().last_sequence, saved_cut.last_sequence + 1);
        assert_eq!(source.cut(), &saved_cut);
        assert_eq!(source.roots(), saved_roots);
        macro_rules! refused {
            ($call:expr) => {{
                assert_eq!(
                    error_code($call.map(|_| ()).unwrap_err()),
                    "recovery_required",
                    "{route}"
                );
                assert_eq!(snapshot(&root.path().join(".keelume")), before);
            }};
        }
        refused!(keelume_app::project::validate(roots(root.path())));
        refused!(keelume_app::project::status(roots(root.path())));
        refused!(query_operation(roots(root.path()), request(&original())));
        let doctor = keelume_app::recovery::inspect(root.path()).unwrap();
        assert_eq!(
            doctor.as_json()["owner_qualification"]["state"],
            "unavailable"
        );
        assert_eq!(doctor.as_json()["authority"], json!(fresh.cut()));
        assert_eq!(snapshot(&root.path().join(".keelume")), before);
        assert_eq!(
            (
                status.as_json().clone(),
                validated.as_json().clone(),
                exact.as_json().clone()
            ),
            saved_outputs
        );
        // Holding the real writer throughout demonstrates that reads do not
        // acquire a writer or silently repair the now-invalid owner state.
        drop(writer);
    }
}

#[test]
fn retired_attempt_and_hook_requests_stop_before_side_effects() {
    let root = repository();
    initialize(roots(root.path()), request(&original())).unwrap();
    let before = snapshot(&root.path().join(".keelume"));
    let install = tempfile::tempdir().unwrap();
    let install_before = snapshot(install.path());
    for retired in [
        json!({"schema_version":1}),
        json!({"hook_event_name":"SessionStart"}),
        json!({"schema_version":1,"codex_home":install.path()}),
    ] {
        let error = keelume_app::workspace_edit::issue_lease(roots(root.path()), &serde_json::to_vec(&retired).unwrap()).unwrap_err();
        assert_eq!(error_code(error), "invalid_request");
    }
    let invalid_evidence = keelume_app::evidence::mutation::EvidenceRecordRequestV1::from_json_v1(
        br#"{"operation_id":7}"#,
    )
    .err()
    .expect("the operation ID must be a string");
    assert_eq!(invalid_evidence.code(), "invalid_request");
    assert_eq!(invalid_evidence.detail(), "operation_id is required");
    // NG Start is now connected through Application. The retained legacy
    // envelope must fail at its owner decoder, never fall back or write. Real
    // NG Start success is covered by the public runtime/CLI lifecycles.
    let error = keelume_app::attempt::mutation::AttemptMutationRequestV1::from_json_v1(
        keelume_app::attempt::mutation::AttemptMutationV1::Start,
        &serde_json::to_vec(&json!({
            "schema_version":1, "operation_id":format!("sha256:{}", "2".repeat(64)),
            "actor":{"session_id":"legacy","agent_id":null},
            "expected_root":format!("sha256:{}", "0".repeat(64)),
            "attempt_id":"A1", "work_package_id":"T1", "confirmation":"synthetic test only"
        }))
        .unwrap(),
    )
    .err()
    .expect("retired Attempt wire must not decode");
    assert_eq!(error_code(error), "corrupt_attempt_event");
    for action in [
        keelume_app::attempt::mutation::AttemptMutationV1::Review,
        keelume_app::attempt::mutation::AttemptMutationV1::Resume,
    ] {
        let error =
            keelume_app::attempt::mutation::AttemptMutationRequestV1::from_json_v1(action, b"{}")
                .err()
                .expect("delivered Attempt actions reject malformed current requests");
        assert_eq!(error_code(error), "corrupt_attempt_event");
    }
    assert_eq!(snapshot(&root.path().join(".keelume")), before);
    assert_eq!(snapshot(install.path()), install_before);
}

#[test]
fn public_current_plan_flow_uses_validate_bindings_without_private_source_access() {
    use keelume_app::planning::api::{PlanningActionV1 as Action, PlanningRequestV1};
    use sha2::{Digest, Sha256};
    let root = repository();
    let init = initialize(roots(root.path()), request(&original())).unwrap();
    git(root.path(), &["add", ".keelume"]);
    git(
        root.path(),
        &[
            "-c",
            "user.name=NG contract",
            "-c",
            "user.email=ng@example.invalid",
            "commit",
            "-q",
            "-m",
            "Save genuine public genesis",
        ],
    );
    let run = |action, input: &Value| {
        let request =
            PlanningRequestV1::from_json_v1(action, &serde_json::to_vec(input).unwrap()).unwrap();
        keelume_app::planning::api::execute(roots(root.path()), request)
            .unwrap()
            .as_json()
            .clone()
    };
    let digest_text = |text: &str| {
        format!(
            "sha256:{:x}",
            Sha256::digest(serde_json::to_vec(text).unwrap())
        )
    };
    let clauses = [
        ("observable_success", "Current Review is durably queryable"),
        ("non_goals", "No approval or Attempt authority"),
        ("constraints", "Use only public current inputs"),
        ("assumptions", "The saved Git genesis is available"),
        (
            "unacceptable_failures",
            "Never replace a known receipt with Missing",
        ),
    ];
    let exit = "The current Frozen candidate has a durable Review result";
    let mut sources = vec![
        json!({"kind":"goal"}),
        json!({"kind":"requirement","requirement_id":"R"}),
        json!({"kind":"milestone_outcome","milestone_id":"M"}),
        json!({"kind":"milestone_exit","milestone_id":"M","text_digest":digest_text(exit)}),
    ];
    sources.extend(clauses.iter().map(
        |(section, text)| json!({"kind":"text","section":section,"text_digest":digest_text(text)}),
    ));
    let mut candidate = json!({
        "schema_version":1,"id":"P","project_id":"P","revision":1,"state":"draft",
        "goal":"Deliver public current Plan and Review",
        "observable_success":[],"non_goals":[],"constraints":[],"assumptions":[],
        "unacceptable_failures":[],
        "requirements":[{"id":"R","title":"Expose current Review","kind":"behavior","owner_work_package_id":"T"}],
        "milestones":[{"id":"M","title":"Current flow","outcome":"Review is durable",
            "exit_conditions":[exit],"work_package_ids":["T"]}],
        "execution_dependencies":[],"selected_frontier":["T"],"sources":[],
        "responsibility_contract":{"version":1,"definitions":[{
            "id":"delivery","source_refs":sources,"owner_work_package_id":"T",
            "required_support":{"kind":"all_work_packages"}
        }]}
    });
    for (section, text) in clauses {
        candidate[section] = json!([text]);
    }
    let mut originals = Vec::new();
    for (revision, state, action, route) in [
        (1, "draft", Action::SavePlan, "plan_save_draft"),
        (2, "frozen", Action::Freeze, "plan_freeze"),
    ] {
        let validated = keelume_app::project::validate(roots(root.path())).unwrap();
        let current = validated.as_json();
        assert!(
            current["operation_epoch"]
                .as_u64()
                .is_some_and(|epoch| epoch > 0)
        );
        assert!(current["planning_root"].is_string());
        assert!(current["review_state_root"].is_string());
        assert!(current["workspace_binding_digest"].is_string());
        candidate["revision"] = json!(revision);
        candidate["state"] = json!(state);
        let input = json!({
            "protocol":"keelume/1","schema_version":2,
            "generation_id":current["generation_id"],"project_id":current["project_id"],
            "operation_epoch":current["operation_epoch"],
            "operation_id":format!("sha256:{:064x}", revision + 100),
            "route":route,"actor_reference":"plan-courier","author_reference":"plan-author",
            "confirmation":{"actor_reference":"plan-courier","statement":"Publish this exact fixture candidate"},
            "expected_planning_root":current["planning_root"],
            "workspace_binding_digest":current["workspace_binding_digest"],
            "previous":if revision == 1 {Value::Null} else {json!({"plan_id":"P","revision":1})},
            "candidate":candidate,"markdown_body":"# Public current Plan\n","additional_contributions":[]
        });
        let committed = run(action, &input);
        assert_eq!(committed["commit"], "committed");
        originals.push((action, input, committed["receipt"].clone()));
    }
    let selector = json!({
        "protocol":"keelume/1","schema_version":1,
        "generation_id":init.as_json()["generation_id"],"project_id":"P",
        "candidate_ref":{"plan_id":"P","revision":2}
    });
    let packet_read = run(Action::ReviewPacket, &selector);
    let packet = &packet_read["packets"][0]["packet"];
    let current = keelume_app::project::validate(roots(root.path())).unwrap();
    let input = json!({
        "protocol":"keelume/1","schema_version":3,
        "generation_id":selector["generation_id"],"project_id":"P",
        "request":{
            "operation_epoch":current.as_json()["operation_epoch"],
            "operation_id":format!("sha256:{:064x}", 103),
            "route":"plan_review_record","candidate_ref":selector["candidate_ref"],
            "packet_root":packet["packet_root"],"slot":packet["slot"],
            "reviewer_reference":"independent-reviewer","courier_reference":"review-courier",
            "verdict":"pass","summary":"Consider the complete assigned packet",
            "passed_obligations":packet["obligations"].as_array().unwrap().iter().map(|row| {
                let row = row.get("$ref").and_then(Value::as_str)
                    .map_or(row, |pointer| packet_read.pointer(pointer)
                        .expect("public response-local obligation resolves"));
                json!({"obligation_key":row["key"],"obligation_root":row["obligation_root"]})
            }).collect::<Vec<_>>(),
            "findings":[],"predecessor_dispositions":[],"supporting_context":[]
        },
        "bindings":{
            "workspace_binding_digest":null,"candidate_root":null,"participant_basis_root":null,
            "review_coverage_root":null,"expected_planning_root":null,
            "expected_review_state_root":null,"predecessor_batch_root":null
        }
    });
    let before = snapshot(&root.path().join(".keelume"));
    for epoch in [None, Some(Value::Null), Some(json!(0))] {
        let mut invalid = input.clone();
        match epoch {
            None => {
                invalid["request"]
                    .as_object_mut()
                    .unwrap()
                    .remove("operation_epoch");
            }
            Some(value) => invalid["request"]["operation_epoch"] = value,
        }
        assert!(
            PlanningRequestV1::from_json_v1(
                Action::SubmissionPrepare,
                &serde_json::to_vec(&invalid).unwrap(),
            )
            .is_err()
        );
        assert_eq!(snapshot(&root.path().join(".keelume")), before);
    }
    let prepared = run(Action::SubmissionPrepare, &input);
    assert_eq!(prepared["write_authorized"], false);
    assert_eq!(
        prepared["request_template"]["operation_epoch"],
        input["request"]["operation_epoch"]
    );
    assert_eq!(prepared["request_template"]["schema_version"], 3);
    assert_eq!(snapshot(&root.path().join(".keelume")), before);
    let committed = run(Action::ReviewRecord, &prepared["request_template"]);
    originals.push((
        Action::ReviewRecord,
        prepared["request_template"].clone(),
        committed["receipt"].clone(),
    ));
    let before = snapshot(&root.path().join(".keelume"));
    let git_before = snapshot(&root.path().join(".git"));
    for (action, original, receipt) in &originals {
        let found = keelume_app::planning::api::query_operation_json(
            roots(root.path()),
            &serde_json::to_vec(&original).unwrap(),
        )
        .unwrap();
        assert_eq!(found.as_json()["outcome"], "exact");
        assert_eq!(&found.as_json()["receipt"], receipt);
        assert_eq!(
            found.as_json()["operation_epoch"],
            original["operation_epoch"]
        );
        for epoch in [None, Some(Value::Null), Some(json!(0))] {
            let mut invalid = original.clone();
            match epoch {
                None => {
                    invalid.as_object_mut().unwrap().remove("operation_epoch");
                }
                Some(value) => invalid["operation_epoch"] = value,
            }
            let bytes = serde_json::to_vec(&invalid).unwrap();
            assert!(PlanningRequestV1::from_json_v1(*action, &bytes).is_err());
            assert!(
                keelume_app::planning::api::query_operation_json(roots(root.path()), &bytes)
                    .is_err()
            );
            assert_eq!(snapshot(&root.path().join(".keelume")), before);
        }
        let mut old_schema = original.clone();
        old_schema["schema_version"] = json!(original["schema_version"].as_u64().unwrap() - 1);
        let bytes = serde_json::to_vec(&old_schema).unwrap();
        assert!(PlanningRequestV1::from_json_v1(*action, &bytes).is_err());
        assert!(
            keelume_app::planning::api::query_operation_json(roots(root.path()), &bytes).is_err()
        );
        assert_eq!(snapshot(&root.path().join(".keelume")), before);
    }

    let (action, original, receipt) = &originals[0];
    let mut conflict = original.clone();
    conflict["markdown_body"] = json!("# Different original bytes");
    let conflict_query = keelume_app::planning::api::query_operation_json(
        roots(root.path()),
        &serde_json::to_vec(&conflict).unwrap(),
    )
    .unwrap();
    assert_eq!(conflict_query.as_json()["outcome"], "conflict");
    assert_eq!(snapshot(&root.path().join(".keelume")), before);

    let mut missing = original.clone();
    missing["operation_id"] = json!(format!("sha256:{:064x}", 104));
    let missing_query = keelume_app::planning::api::query_operation_json(
        roots(root.path()),
        &serde_json::to_vec(&missing).unwrap(),
    )
    .unwrap();
    assert_eq!(missing_query.as_json()["outcome"], "missing");
    assert_eq!(
        missing_query.as_json()["operation_epoch"],
        original["operation_epoch"]
    );
    assert_eq!(missing_query.as_json()["write_authorized"], false);
    assert_eq!(snapshot(&root.path().join(".keelume")), before);

    // This is a future-epoch no-alias witness. It does not retire data, close
    // an epoch, or stand in for the later public retention lifecycle.
    let mut future = original.clone();
    future["operation_epoch"] = json!(current.as_json()["operation_epoch"].as_u64().unwrap() + 1);
    let future_bytes = serde_json::to_vec(&future).unwrap();
    let error = keelume_app::planning::api::query_operation_json(roots(root.path()), &future_bytes)
        .unwrap_err();
    assert_eq!(error.code(), "operation_epoch_future");
    let parsed = PlanningRequestV1::from_json_v1(*action, &future_bytes).unwrap();
    let error = keelume_app::planning::api::execute(roots(root.path()), parsed).unwrap_err();
    assert_eq!(error.code(), "operation_epoch_future");
    assert_eq!(snapshot(&root.path().join(".keelume")), before);
    let unchanged = keelume_app::planning::api::query_operation_json(
        roots(root.path()),
        &serde_json::to_vec(original).unwrap(),
    )
    .unwrap();
    assert_eq!(unchanged.as_json()["outcome"], "exact");
    assert_eq!(&unchanged.as_json()["receipt"], receipt);
    assert_eq!(snapshot(&root.path().join(".keelume")), before);
    assert_eq!(snapshot(&root.path().join(".git")), git_before);
    assert_eq!(
        keelume_app::project::validate(roots(root.path()))
            .unwrap()
            .as_json()["valid"],
        true
    );
}

#[test]
fn public_declared_participant_provider_consumes_genesis_without_owner_workflows() {
    use keelume_engine::identity::{
        DeclaredParticipantBasisV1 as Basis, declared_reference_is_excluded as excluded,
    };
    use keelume_model::{DeclaredContributionV1, DeclaredRef, GenerationId, Sha256Digest};
    use sha2::{Digest, Sha256};

    // External consumer of the public common API, not a review/Attempt/release
    // lifecycle and not a replacement for the separate Engine unit suite.
    let root = repository();
    let raw = original();
    let receipt = initialize(roots(root.path()), request(&raw)).unwrap();
    let init_query = query_operation(roots(root.path()), request(&raw)).unwrap();
    assert_eq!(init_query.as_json()["operation_epoch"], 1);
    let generation =
        GenerationId::new(receipt.as_json()["generation_id"].as_str().unwrap()).unwrap();
    let digest = |digit: char| {
        Sha256Digest::new(format!("sha256:{}", digit.to_string().repeat(64))).unwrap()
    };
    let reference = |name| DeclaredRef::new(name).unwrap();
    let content = digest('2');
    let author = DeclaredContributionV1::from_json_v1(
        &serde_json::to_vec(&json!({
            "declared_reference": "Org/Author", "role": "preparer",
            "source_operation_id": raw["operation_id"],
            "source_operation_epoch": init_query.as_json()["operation_epoch"],
            "target": {"kind": "candidate_content", "content_root": content},
        }))
        .unwrap(),
    )
    .unwrap();
    let initial = Basis::extend(
        generation.clone(),
        None,
        content.clone(),
        vec![author.clone()],
    )
    .unwrap();
    let worker_value = json!({
        "declared_reference": "Org/Worker", "role": "implementer",
        "source_operation_id": digest('3'),
        "source_operation_epoch": init_query.as_json()["operation_epoch"],
        "target": {"kind": "attempt", "attempt_id": "A1"},
    });
    let worker =
        DeclaredContributionV1::from_json_v1(&serde_json::to_vec(&worker_value).unwrap()).unwrap();
    let next_content = digest('4');
    let next = Basis::extend(
        generation.clone(),
        Some(&initial),
        next_content.clone(),
        vec![worker.clone()],
    )
    .unwrap();
    let decoded = Basis::from_json(&serde_json::to_vec(&next).unwrap()).unwrap();
    decoded
        .validate_successor(
            Some(&initial),
            &generation,
            &next_content,
            &[worker.clone()],
        )
        .unwrap();
    assert_eq!(decoded.participants().len(), 2);
    assert!(decoded.participants().contains(&author));
    assert!(
        decoded
            .validate_successor(Some(&initial), &generation, &next_content, &[])
            .is_err()
    );
    assert!(
        decoded
            .validate_successor(None, &generation, &next_content, &[worker.clone()])
            .is_err()
    );
    assert!(excluded(&generation, &reference("Org/Author"), &[&decoded], &[]).unwrap());
    assert!(
        !excluded(
            &generation,
            &reference("Org/Author/Child"),
            &[&decoded],
            &[]
        )
        .unwrap()
    );
    assert!(!excluded(&generation, &reference("org/Author"), &[&decoded], &[]).unwrap());
    let pass_reviewer = reference("Review/Pass");
    assert!(!excluded(&generation, &pass_reviewer, &[&decoded], &[]).unwrap());
    assert!(
        excluded(
            &generation,
            &pass_reviewer,
            &[&decoded],
            &[pass_reviewer.clone()]
        )
        .unwrap()
    );
    assert_eq!(
        decoded.participants().len(),
        2,
        "extra exclusions are not producers"
    );
    let foreign = Basis::extend(
        GenerationId::new(digest('9').as_str()).unwrap(),
        None,
        content.clone(),
        vec![],
    )
    .unwrap();
    assert!(
        excluded(
            &generation,
            &reference("Org/Author"),
            &[&decoded, &foreign],
            &[]
        )
        .is_err()
    );

    // Rehash a complete wire document independently: shape alone is not lineage.
    let mut shrink = serde_json::to_value(&next).unwrap();
    shrink["participants"] = json!([worker]);
    let mut preimage = shrink.clone();
    preimage.as_object_mut().unwrap().remove("root");
    preimage["algorithm"] = json!("keelume-declared-participant-basis-v2");
    let preimage = keelume_model::canonicalize_json_value_v1(&preimage).unwrap();
    shrink["root"] = json!(format!("sha256:{:x}", Sha256::digest(&preimage)));
    let shrink = Basis::from_json(&serde_json::to_vec(&shrink).unwrap()).unwrap();
    assert!(
        shrink
            .validate_successor(
                Some(&initial),
                &generation,
                &next_content,
                &[worker.clone()]
            )
            .is_err()
    );

    for role in ["preparer", "implementer", "contributor"] {
        let mut row_value = worker_value.clone();
        row_value["role"] = json!(role);
        let row =
            DeclaredContributionV1::from_json_v1(&serde_json::to_vec(&row_value).unwrap()).unwrap();
        let basis = Basis::extend(generation.clone(), None, content.clone(), vec![row]).unwrap();
        let mut malformed = serde_json::to_value(&basis).unwrap();
        malformed["participants"][0]["role"] = json!({role: null});
        // Keep the original valid root to detect unwanted normalization.
        assert!(Basis::from_json(&serde_json::to_vec(&malformed).unwrap()).is_err());
    }
    let encoded = serde_json::to_string(&next).unwrap();
    let duplicate = encoded.replacen(
        "\"schema_version\":2",
        "\"schema_version\":2,\"schema_version\":2",
        1,
    );
    assert_ne!(duplicate, encoded);
    assert!(Basis::from_json(duplicate.as_bytes()).is_err());
    let before = snapshot(&root.path().join(".keelume"));
    for courier in ["Courier/One", "Courier/Two", "Org/Author"] {
        assert_eq!(
            excluded(&generation, &reference(courier), &[&decoded], &[]).unwrap(),
            courier == "Org/Author"
        );
        assert_eq!(Basis::from_json(encoded.as_bytes()).unwrap(), decoded);
    }
    assert_eq!(
        query_operation(roots(root.path()), request(&raw))
            .unwrap()
            .as_json()["outcome"],
        "exact"
    );
    assert_eq!(snapshot(&root.path().join(".keelume")), before);
}

// Physical observation of this small disposable fixture, including rotation controls.
fn current_segment_snapshot(root: &std::path::Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(root.join(".keelume/segments-v1"))
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            (
                path.file_name().unwrap().to_str().unwrap().to_owned(),
                std::fs::read(path).unwrap(),
            )
        })
        .collect()
}

fn current_active_segment_path(root: &std::path::Path) -> std::path::PathBuf {
    let head: serde_json::Value = serde_json::from_slice(
        &std::fs::read(root.join(".keelume/segments-v1/head.json")).unwrap(),
    )
    .unwrap();
    let ordinal = head["active"]["ordinal"].as_u64().unwrap();
    root.join(format!(".keelume/segments-v1/{ordinal:020}.jsonl"))
}
