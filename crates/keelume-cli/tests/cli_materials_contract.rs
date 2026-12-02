use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

fn invoke(root: Option<&Path>, group: &str, action: &str, request: &Value) -> (bool, Value) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_keelume"));
    command.arg("--json");
    if let Some(root) = root {
        command.arg("--project-root").arg(root);
    }
    let mut child = command
        .args([group, action, "--request", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(request).unwrap())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&output.stderr)));
    (output.status.success(), value)
}

#[test]
fn typed_materials_cli_preserves_request_and_installation_boundaries() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(fixture.path()).unwrap();
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(["init", "--quiet"])
            .status()
            .unwrap()
            .success()
    );
    let write = json!({"protocol":"keelume/1","schema_version":1,"host":"codex",
        "operation_id":format!("sha256:{:064x}",1),"path":".keelume/materials/work/current.md","action":"create","text":"text"});
    let (ok, uninstalled) = invoke(None, "materials", "write", &write);
    assert!(!ok);
    assert_eq!(uninstalled["error"]["code"], "materials_project_required");
    assert_eq!(
        invoke(Some(&root), "materials", "write", &write).1["error"]["code"],
        "unexpected_root"
    );
    let mut invalid = write.clone();
    invalid["generation_id"] = json!("invented");
    assert_eq!(
        invoke(None, "materials", "write", &invalid).1["error"]["code"],
        "materials_project_required"
    );
    assert_eq!(
        invoke(None, "materials", "execute", &write).1["error"]["code"],
        "not_yet_migrated"
    );
    let read = json!({"protocol":"keelume/1","schema_version":1,"host":"codex","path":".keelume/materials/work/current.md"});
    let (ok, unavailable) = invoke(None, "materials", "read", &read);
    assert!(!ok);
    assert_eq!(unavailable["error"]["code"], "materials_original_required");
    let mut retained = read.clone();
    retained["expected_canonical_root"] = json!(root);
    retained["expected_content_sha256"] = json!(format!("sha256:{:064x}", 4));
    assert_eq!(
        invoke(None, "materials", "read", &retained).1["error"]["code"],
        "installation_conflict"
    );
    assert_eq!(
        invoke(Some(&root), "materials", "read", &read).1["error"]["code"],
        "unexpected_root"
    );
    for (key, value) in [
        ("protocol", json!("legacy/1")),
        ("schema_version", json!(2)),
        ("host", json!("other")),
        ("operation_id", json!(format!("sha256:{:064x}", 3))),
        ("actor_reference", json!("reader")),
        ("attempt_id", json!("invented")),
        ("mode", json!("materials-text-v1")),
        ("expected_content_sha256", Value::Null),
        ("canonical_root", json!(root)),
    ] {
        let mut invalid = read.clone();
        invalid[key] = value;
        let (ok, refused) = invoke(None, "materials", "read", &invalid);
        assert!(!ok);
        assert_eq!(refused["error"]["code"], "invalid_request", "{key}");
    }
    assert!(!root.join(".keelume").exists());
    let init = json!({"protocol":"keelume/1","schema_version":2,"generation_id":null,"operation_epoch":null,
        "operation_id":format!("sha256:{:064x}",2),"project":{"schema_version":1,"id":"P","name":"P"},
        "actor_reference":"cli-materials","markdown_body":"# P","provenance":[]});
    let (ok, inspection) = invoke(Some(&root), "project", "defaults-inspect", &init);
    assert!(ok, "{inspection}");
    assert_eq!(inspection["data"]["write_authorized"], false);
    assert!(!root.join(".keelume").exists());
}

fn git(root: &Path, args: &[&str]) -> Vec<u8> {
    let result = Command::new("git")
        .args([
            "-C",
            root.to_str().unwrap(),
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{:?}",
        String::from_utf8_lossy(&result.stderr)
    );
    result.stdout
}

fn privacy_response(root: &Path, state: &Path, action: Value) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_keelume"))
        .current_dir(root)
        .env("XDG_STATE_HOME", state)
        .args([
            "--json",
            "--project-root",
            root.to_str().unwrap(),
            "project",
            "privacy",
            "--request",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let bytes =
        serde_json::to_vec(&json!({"protocol":"keelume/1","schema_version":1,"action":action}))
            .unwrap();
    child.stdin.take().unwrap().write_all(&bytes).unwrap();
    let result = child.wait_with_output().unwrap();
    let value: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(result.status.success(), value["ok"].as_bool().unwrap());
    value
}

fn privacy(root: &Path, state: &Path, action: Value) -> Value {
    let value = privacy_response(root, state, action);
    assert_eq!(value["ok"], true, "{value}");
    value["data"].clone()
}

#[test]
fn fresh_private_genesis_and_saved_source_choice_survive_reopen_without_new_workset_files() {
    let fixture = tempfile::tempdir().unwrap();
    let base = fixture.path().canonicalize().unwrap();
    let public = base.join("ordinary");
    let private = base.join("private");
    let state = base.join("state");
    fs::create_dir(&public).unwrap();
    fs::create_dir(&state).unwrap();
    git(&public, &["init", "-q"]);
    let bootstrap = json!({"protocol":"keelume/1","schema_version":2,"generation_id":null,"operation_epoch":null,
        "operation_id":format!("sha256:{}","1".repeat(64)),"actor_reference":"fixture-owner","project":{"schema_version":1,"id":"PRIVATE","name":"Private CLI fixture"},"markdown_body":"# Private fixture\n","provenance":[]});
    let enrollment = json!({"kind":"enroll","retain":true,"private_canonical_root":private,"private_implementation_root":private,"bootstrap":bootstrap});
    let enrolled = privacy(&public, &state, enrollment.clone());
    let head = git(&private, &["rev-parse", "HEAD"]);
    let missing = base.join("absent-private-component").join("leaf");
    let reopened = privacy(&public, &state, json!({"kind":"open"}));
    let refused = privacy_response(
        &public,
        &state,
        json!({"kind":"enroll","retain":true,"private_canonical_root":private,
            "private_implementation_root":private,"private_evidence_roots":[missing]}),
    );
    assert_eq!(refused["ok"], false);
    assert_eq!(refused["error"]["code"], "evidence_execution");
    let errno = std::io::Error::from_raw_os_error(libc::ENOENT);
    assert_eq!(
        refused["error"]["detail"],
        format!("material directory component no-follow open failed: {errno}")
    );
    assert!(!missing.parent().unwrap().exists());
    assert_eq!(git(&private, &["rev-parse", "HEAD"]), head);
    assert_eq!(privacy(&public, &state, json!({"kind":"open"})), reopened);
    assert_eq!(
        enrolled["private_genesis_commit"],
        std::str::from_utf8(&head).unwrap().trim()
    );
    assert!(!git(&private, &["show", "HEAD:.keelume/project.md"]).is_empty());
    assert!(
        !git(
            &private,
            &[
                "show",
                "HEAD:.keelume/materials/work/project-privacy/association.md"
            ]
        )
        .is_empty()
    );
    assert_eq!(
        privacy(&public, &state, json!({"kind":"open"}))["generation_id"],
        enrolled["generation_id"]
    );
    assert_eq!(
        privacy(&public, &state, enrollment)["private_genesis_commit"],
        enrolled["private_genesis_commit"]
    );
    let workset = || git(&private, &["ls-files", "--others", "-z"]);
    let before = workset();
    let choice = privacy(
        &public,
        &state,
        json!({"kind":"source_delivery","request":{"kind":"select","retain":true,"choice":{
            "decision_id":format!("sha256:{}","2".repeat(64)),"actor_reference":"fixture-owner","recipient":"local reader","purpose":"source review",
            "delivery_root":public,"source_paths":["sample.txt"],"private_history_paths":[]
        }}}),
    );
    assert_eq!(choice["state"], "selected");
    let default = privacy(
        &public,
        &state,
        json!({"kind":"source_delivery","request":{"kind":"use_for_future_saves","choice_digest":choice["choice_digest"],"previous_choice":null}}),
    );
    assert_eq!(default["state"], "source_choice_saved");

    // A new, separate account base must reconcile the existing choices before
    // it publishes its association. An incomplete private listing blocks it.
    let second_state = base.join("second-state");
    fs::create_dir(&second_state).unwrap();
    let reopen = json!({"kind":"enroll", "retain":true,
        "private_canonical_root":private,"private_implementation_root":private});
    let source_choices = private
        .join(".git/keelume-private")
        .join(
            enrolled["generation_id"]
                .as_str()
                .unwrap()
                .strip_prefix("sha256:")
                .unwrap(),
        )
        .join("source-choices");
    let incomplete = source_choices.join("incomplete-test-entry");
    fs::write(&incomplete, b"").unwrap();
    let refused = privacy_response(&public, &second_state, reopen.clone());
    assert_eq!(refused["ok"], false);
    assert!(!second_state.join("keelume/private-projects").exists());
    fs::remove_file(incomplete).unwrap();

    let second = privacy(&public, &second_state, reopen);
    assert_eq!(second["generation_id"], enrolled["generation_id"]);
    for base in [&state, &second_state] {
        assert_eq!(
            privacy(&public, base, json!({"kind":"open"}))["generation_id"],
            enrolled["generation_id"]
        );
    }
    assert_ne!(second["association_path"], enrolled["association_path"]);
    assert_eq!(before, workset());
    assert!(git(&public, &["ls-files", "--cached", "--others", "-z"]).is_empty());
    assert!(git(&public, &["for-each-ref"]).is_empty());
}

#[test]
fn declined_retention_precedes_the_dependent_save_and_confirmation_covers_only_its_exact_decision()
{
    let fixture = tempfile::tempdir().unwrap();
    let base = fixture.path().canonicalize().unwrap();
    let public = base.join("ordinary");
    let private = base.join("private");
    let state = base.join("state");
    fs::create_dir(&public).unwrap();
    fs::create_dir(&state).unwrap();
    git(&public, &["init", "-q"]);
    let init = json!({"protocol":"keelume/1","schema_version":2,"generation_id":null,"operation_epoch":null,
        "operation_id":format!("sha256:{:064x}",1),"actor_reference":"fixture-owner","project":{"schema_version":1,"id":"INTERPRET","name":"Private interpretation fixture"},
        "markdown_body":"# Test project","provenance":[]});
    let enrolled = privacy(
        &public,
        &state,
        json!({"kind":"enroll","retain":true,"bootstrap":init,
        "private_canonical_root":private,"private_implementation_root":private}),
    );
    let issue_intent = json!({"protocol":"keelume/1","schema_version":1,"kind":"issue_operation_preparation",
        "operation_id":format!("sha256:{:064x}",72),"actor_reference":"fixture-owner","confirmation":"Keep this synthetic decision private.",
        "intent":{"action":"record","record":{"kind":"general","source":{"kind":"implementer","original_proposer":"fixture-owner",
        "registered_by":"fixture-owner","relay":[],"source_reference":"fixture://private/issue"},"content":"A private synthetic Issue.",
        "impact_bindings":[],"links":[]}},"decision":null,"observed_revocations":[]});
    let (ok, prepared) = invoke(Some(&private), "issue", "record-prepare", &issue_intent);
    assert!(ok, "{prepared}");
    let request = &prepared["data"]["request"];
    let lookup = json!({"kind":"read_operation","request":request});
    let missing = privacy(&public, &state, lookup.clone());
    assert_eq!(missing["outcome"], "missing");
    let pending = privacy(
        &public,
        &state,
        json!({"kind":"write_operation","request":request,"retain":false}),
    );
    assert_eq!(pending["state"], "pending");
    let still_missing = privacy(&public, &state, lookup.clone());
    assert_eq!(missing["read_prefix"], still_missing["read_prefix"]);
    assert_eq!(still_missing["outcome"], "missing");
    let success = privacy(
        &public,
        &state,
        json!({"kind":"write_operation","request":request,"retain":true}),
    );
    assert_eq!(success["commit"], "committed");
    let exact = privacy(&public, &state, lookup);
    assert_eq!(exact["outcome"], "exact");
    assert_eq!(exact["receipt"], success["receipt"]);
    let generation = enrolled["generation_id"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap();
    let records = private.join(".git/keelume-private").join(generation);
    let before = git(
        &private,
        &["status", "--porcelain=v1", "--untracked-files=all"],
    );
    let decision = json!({"clause":"LOCAL-READ","version":"1","subject":"synthetic note","owner_reference":"fixture-owner",
        "english":"Allow a local read.","reason":"Check the synthetic note.","limits":"Only inside the fixture.",
        "verification":"Compare the checked local record.","retention_scope":"Until this fixture check is complete."});
    let mut interpretation = json!({"decision":decision,"retain_original":true,"retain_confirmation":true,
        "source":{"kind":"confirm","original":"I approve this local read — only here.","confirmed_by":"fixture-owner","confirmation":"I confirm this version and meaning."}});
    let declaration = json!({"actor_reference":"fixture-owner","subject":"synthetic note","source":"local fixture",
        "restrictions":"Within this fixture only.","text":"I approve this local read — only here."});
    for (field, reason) in [
        ("retain_original", "original_retention_declined"),
        ("retain_confirmation", "confirmation_retention_declined"),
    ] {
        interpretation[field] = json!(false);
        let pending = privacy(
            &public,
            &state,
            json!({"kind":"save","observations":{},"declaration":declaration,
            "interpretation":interpretation,"retain":true}),
        );
        assert_eq!(
            pending,
            json!({"state":"pending","reason":reason,"delivered":false})
        );
        assert!(!records.join("interpretations").exists());
        assert!(!records.join("saves").exists());
        assert_eq!(
            git(
                &private,
                &["status", "--porcelain=v1", "--untracked-files=all"]
            ),
            before
        );
        interpretation[field] = json!(true);
    }
    let completed = privacy(
        &public,
        &state,
        json!({"kind":"interpret","request":interpretation}),
    );
    let original = privacy(&public, &state, completed["read_binding"].clone());
    assert_eq!(original["decision"], decision);
    assert_eq!(original["original"], interpretation["source"]["original"]);
    assert_eq!(original["confirmed_by"], "fixture-owner");
    assert_eq!(
        original["confirmation"],
        interpretation["source"]["confirmation"]
    );
    interpretation["source"] =
        json!({"kind":"reuse","confirmation_digest":completed["confirmation_digest"]});
    assert_eq!(
        privacy(
            &public,
            &state,
            json!({"kind":"interpret","request":interpretation})
        ),
        completed
    );
    for (field, value) in [
        ("version", "2"),
        ("english", "Allow a wider read."),
        ("retention_scope", "Retain permanently."),
    ] {
        let mut changed = interpretation.clone();
        changed["decision"][field] = json!(value);
        let refused = privacy_response(
            &public,
            &state,
            json!({"kind":"interpret","request":changed}),
        );
        assert_eq!(refused["ok"], false);
    }
    assert_eq!(
        fs::read_dir(records.join("interpretations"))
            .unwrap()
            .count(),
        1
    );
    assert!(git(&public, &["ls-files", "--cached", "--others", "-z"]).is_empty());
}

#[test]
fn standalone_material_read_reopens_only_the_enrolled_owner_generation_and_checkout() {
    use sha2::{Digest, Sha256};

    let temporary = tempfile::tempdir().unwrap();
    let base = temporary.path().canonicalize().unwrap();
    let ordinary = base.join("ordinary");
    let private = base.join("private");
    let state = base.join("owner-state");
    let other_state = base.join("unassociated-state");
    let home = base.join("home");
    for directory in [&ordinary, &state, &other_state, &home] {
        fs::create_dir(directory).unwrap();
    }
    git(&ordinary, &["init", "-q"]);
    let bootstrap = json!({"protocol":"keelume/1","schema_version":2,"generation_id":null,"operation_epoch":null,
        "operation_id":format!("sha256:{:064x}", 1),"actor_reference":"local-owner","project":{"schema_version":1,"id":"LOCAL","name":"Local owner fixture"},
        "markdown_body":"# Local owner fixture","provenance":[]});
    let owner = privacy(
        &ordinary,
        &state,
        json!({"kind":"enroll","retain":true,"bootstrap":bootstrap,
        "private_canonical_root":private,"private_implementation_root":private}),
    );
    let alternate = base.join("linked-workspace");
    git(
        &private,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            alternate.to_str().unwrap(),
            "HEAD",
        ],
    );
    let path = ".keelume/materials/reports/owner-read.md";
    let report = private.join(path);
    fs::create_dir_all(report.parent().unwrap()).unwrap();
    let content = "  Fixture secret α\r\n";
    fs::write(&report, content).unwrap();
    let digest = format!("sha256:{:x}", Sha256::digest(content.as_bytes()));
    let request = json!({"protocol":"keelume/1","schema_version":2,"authorization":{
        "kind":"local_project_owner","ordinary_checkout":ordinary},"project_id":owner["project_id"],
        "generation_id":owner["generation_id"],"path":path});

    let read_from = |cwd: &Path, workspace: &Path, account: &Path, request: &Value| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_keelume"))
            .current_dir(cwd)
            .env_clear()
            .env("HOME", &home)
            .env("XDG_STATE_HOME", account)
            .env("PATH", "/usr/bin:/bin")
            .args(["--json", "--project-root"])
            .arg(&private)
            .arg("--implementation-root")
            .arg(workspace)
            .args(["materials", "read", "--request", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(request).unwrap())
            .unwrap();
        let result = child.wait_with_output().unwrap();
        let response: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(result.status.success(), response["ok"].as_bool().unwrap());
        response
    };
    let read = |workspace: &Path, account: &Path, request: &Value| {
        read_from(&ordinary, workspace, account, request)
    };
    let observe = || {
        (
            git(&private, &["rev-parse", "HEAD"]),
            git(
                &private,
                &["status", "--porcelain=v1", "--untracked-files=all"],
            ),
            git(&alternate, &["rev-parse", "HEAD"]),
            fs::read(&report).unwrap(),
            privacy(&ordinary, &state, json!({"kind":"open"})),
        )
    };
    let before = observe();
    let refusal = read_from(&alternate, &private, &state, &request);
    assert_eq!(refusal["error"]["code"], "materials_workspace_mismatch");
    assert!(refusal.get("data").is_none());
    assert_eq!(observe(), before);
    let success = read(&private, &state, &request);
    assert_eq!(success["ok"], true, "{success}");
    let data = &success["data"];
    assert_eq!(data["text"], content);
    assert_eq!(
        data["target"]["state"]["content"]["byte_length"],
        content.len()
    );
    assert_eq!(data["target"]["state"]["content"]["sha256"], digest);
    assert_eq!(data["write_authorized"], false);
    let bound = &data["next_requests"]["read"];
    assert_eq!(bound["expected_content_sha256"], digest);
    assert_eq!(read(&private, &state, bound), success);
    let mut wrong_generation = bound.clone();
    wrong_generation["generation_id"] = json!(format!("sha256:{:064x}", 42));
    let mut other_workspace = bound.clone();
    other_workspace["expected_workspace_sha256"] = json!(format!("sha256:{:064x}", 44));
    let mut changed = bound.clone();
    changed["expected_content_sha256"] = json!(format!("sha256:{:064x}", 43));
    for (workspace, account, reader, code) in [
        (
            &private,
            &state,
            &wrong_generation,
            "materials_project_mismatch",
        ),
        (&alternate, &state, bound, "materials_workspace_mismatch"),
        (
            &private,
            &state,
            &other_workspace,
            "materials_workspace_mismatch",
        ),
        (&private, &other_state, bound, "materials_owner_unavailable"),
        (&private, &state, &changed, "materials_content_changed"),
    ] {
        let refused = read(workspace, account, reader);
        assert_eq!(refused["error"]["code"], code, "{refused}");
        assert!(refused.get("data").is_none());
        assert!(!refused.to_string().contains("Fixture secret"));
        assert_eq!(observe(), before);
        assert_eq!(read(&private, &state, bound), success);
    }
    fs::write(&report, "Changed fixture material").unwrap();
    let changed_before = observe();
    let refused = read(&private, &state, bound);
    assert_eq!(refused["error"]["code"], "materials_content_changed");
    assert!(refused.get("data").is_none());
    assert!(!refused.to_string().contains("Changed fixture material"));
    assert_eq!(observe(), changed_before);
    fs::write(&report, content).unwrap();
    assert_eq!(observe(), before);
    let restored = read(&private, &state, bound);
    assert_eq!(restored["ok"], true, "{restored}");
    assert_eq!(restored["data"]["text"], content);
    assert_eq!(
        restored["data"]["target"]["state"]["content"],
        data["target"]["state"]["content"]
    );
    assert_eq!(&restored["data"]["next_requests"]["read"], bound);
}
