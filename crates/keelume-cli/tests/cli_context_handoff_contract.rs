mod support;

use std::fs;

use serde_json::{Value, json};

// Current context selectors decode before acquiring roots. Retired commands
// stop at dispatch and ordinary lease issuance checks its declared input.
// These checks need no approved lifecycle or installed account fixture.
#[test]
fn pre_root_request_order_contract() {
    let input_dir = tempfile::tempdir().unwrap();
    let input_path = input_dir.path().join("request.json");
    let run = |group: &str, action: &str, body: &str, rooted: bool| {
        fs::write(&input_path, body).unwrap();
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_keelume"));
        command.arg("--json");
        if rooted {
            command.arg("--project-root").arg(input_dir.path());
        }
        command.args([group, action, "--request"]).arg(&input_path);
        command.output().unwrap()
    };
    let error = |group: &str, action: &str, body: &str, expected: &str, rooted: bool| {
        let output = run(group, action, body, rooted);
        assert!(!output.status.success(), "{group} {action}: {body}");
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["error"]["code"], expected, "{body}: {value}");
    };
    let generation = format!("sha256:{}", "1".repeat(64));
    let active = json!({
        "protocol":"keelume/1", "schema_version":1, "generation_id":generation,
        "project_id":"P", "actor_reference":"reader", "attempt_id":"A-1",
        "mode":"active", "role":"implementer"
    });
    for action in ["capsule", "execution-handoff"] {
        error("context", action, "{", "invalid_json", false);
        error(
            "context",
            action,
            &active.to_string(),
            "missing_project_root",
            false,
        );
        for (field, value, expected) in [
            ("protocol", json!("legacy/1"), "invalid_request"),
            ("schema_version", json!(3), "invalid_request"),
            ("unknown", json!(true), "invalid_request"),
            ("model_preferences", json!({"model":"retired"}), "invalid_request"),
            ("actor_reference", json!(""), "invalid_id"),
            ("attempt_id", json!(""), "invalid_id"),
            ("expected_context_digest", Value::Null, "invalid_request"),
            (
                "expected_context_digest",
                json!("not-a-digest"),
                "invalid_digest",
            ),
        ] {
            let mut invalid = active.clone();
            invalid[field] = value;
            error("context", action, &invalid.to_string(), expected, false);
        }
        let mut bound = active.clone();
        bound["expected_context_digest"] = json!(generation);
        error(
            "context",
            action,
            &bound.to_string(),
            "missing_project_root",
            false,
        );
        let mut postreview = active.clone();
        postreview["schema_version"] = json!(2);
        postreview["mode"] = json!("postreview");
        postreview["role"] = json!("observer");
        error(
            "context",
            action,
            &postreview.to_string(),
            "missing_project_root",
            false,
        );
        // Postreview is freshly acquired; an old digest/prefix is not accepted
        // on Capsule/handoff. This is wire validation, not a freshness PASS.
        postreview["expected_read_prefix"] = Value::Null;
        error(
            "context",
            action,
            &postreview.to_string(),
            "invalid_request",
            false,
        );
        error(
            "context",
            action,
            r#"{"schema_version":1,"mode":"unknown","actor":{},"attempt_id":""}"#,
            "invalid_request",
            false,
        );
    }
    // Native source-reference is retired; it is not a substitute for the
    // current selectors above or proof of native identity authentication.
    error(
        "context",
        "source-reference",
        "{",
        "not_yet_migrated",
        false,
    );

    for action in ["pre-tool-use", "post-tool-use", "session-start", "subagent-start", "publish-context", "issue"] {
        error("hook", action, "{}", "not_yet_migrated", false);
        error("hook", action, "{", "not_yet_migrated", true);
    }
    // An unavailable route must stop before reading the request or opening either
    // root. An empty account also exposes any persistent installation effects.
    let account = tempfile::tempdir().unwrap();
    let missing_project = account.path().join("project");
    let missing_checkout = account.path().join("checkout");
    let missing_request = account.path().join("request.json");
    let host_actions = ["install", "doctor", "uninstall", "prepare", "observe"];
    for (group, actions) in [
        (
            "hook",
            &["decide", "issue", "publish-context", "session-start", "subagent-start", "pre-tool-use", "post-tool-use"][..],
        ),
        ("codex", &host_actions[..]),
        ("claude", &host_actions[..]),
    ] {
        for action in actions {
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_keelume"))
                .env_clear()
                .env("HOME", account.path())
                .current_dir(account.path())
                .args(["--json", "--project-root"])
                .arg(&missing_project)
                .arg("--implementation-root")
                .arg(&missing_checkout)
                .args([group, *action, "--request"])
                .arg(&missing_request)
                .output()
                .unwrap();
            let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(output.status.code(), Some(2), "{group} {action}: {reply}");
            assert_eq!(reply["command"], json!({"group":group,"action":action}));
            assert_eq!(reply["error"]["code"], "not_yet_migrated", "{group} {action}: {reply}");
            assert!(account.path().read_dir().unwrap().next().is_none(), "{group} {action}");
        }
    }
    {
        let action = "issue-lease";
        let request = json!({
            "protocol":"keelume/1", "schema_version":1, "generation_id":generation,
            "project_id":"P", "actor_reference":"writer", "attempt_id":"A-1"
        });
        error(
            "workspace",
            action,
            &request.to_string(),
            "missing_project_root",
            false,
        );
        // Explicit issuance validates its typed request after root arguments,
        // but before opening a source or publishing runtime.
        error("workspace", action, "{", "invalid_json", true);
        for (field, value, expected) in [
            ("protocol", json!("legacy/1"), "invalid_request"),
            ("schema_version", json!(2), "invalid_request"),
            ("unknown", json!(true), "invalid_request"),
            ("actor_reference", json!(""), "invalid_id"),
            ("attempt_id", json!(""), "invalid_id"),
        ] {
            let mut invalid = request.clone();
            invalid[field] = value;
            error("workspace", action, &invalid.to_string(), expected, true);
        }
    }
    error("context", "review-handoff", "{", "invalid_json", false);
    for kind in ["plan", "work_package"] {
        let packet = if kind == "plan" {
            json!({"protocol":"keelume/1", "schema_version":1,
                "generation_id":generation, "project_id":"P",
                "candidate_ref":{"plan_id":"PLAN", "revision":2}})
        } else {
            json!({"protocol":"keelume/1", "schema_version":1,
                "generation_id":generation, "project_id":"P",
                "work_package_spec_ref":{"work_package_id":"T", "revision":2}})
        };
        let request = json!({"protocol":"keelume/1", "schema_version":1,
            "kind":kind, "packet_request":packet});
        error(
            "context",
            "review-handoff",
            &request.to_string(),
            "missing_project_root",
            false,
        );
        for (field, value) in [
            ("protocol", json!("legacy/1")),
            ("schema_version", json!(2)),
            ("unknown", Value::Null),
            ("model_preferences", Value::Null),
        ] {
            let mut invalid = request.clone();
            invalid[field] = value;
            error(
                "context",
                "review-handoff",
                &invalid.to_string(),
                "invalid_request",
                false,
            );
        }
        let mut missing = request.clone();
        missing.as_object_mut().unwrap().remove("packet_request");
        error(
            "context",
            "review-handoff",
            &missing.to_string(),
            "invalid_request",
            false,
        );
        // WorkPackage validates its nested object/field set in the live owner
        // after root arguments, but before opening a source. Plan does so in
        // the handoff decoder. Exercise each actual boundary without a ledger.
        for packet in [Value::Null, json!({"schema_version":2,"frozen_ref":{}})] {
            let mut invalid = request.clone();
            invalid["packet_request"] = packet;
            error(
                "context",
                "review-handoff",
                &invalid.to_string(),
                "invalid_request",
                kind == "work_package",
            );
        }
    }
    error(
        "context",
        "review-handoff",
        &json!({"protocol":"keelume/1", "schema_version":1,
            "kind":"unknown", "packet_request":{}})
        .to_string(),
        "not_yet_migrated",
        false,
    );
    assert!(!input_dir.path().join(".keelume").exists());
    assert!(!input_dir.path().join(".cpb").exists());
}

// The host captures actual JSON stdout once and follows only producer-returned
// next_request values. This needs no governance initialization or native host.
#[test]
fn saved_public_observation_cli_reader_preserves_bytes_and_binding() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::symlink;
    let temp = tempfile::tempdir().unwrap();
    let roots = temp.path().join("roots");
    let canonical = roots.join("canonical");
    let implementation = roots.join("implementation");
    fs::create_dir_all(&canonical).unwrap();
    support::git(&canonical, &["init", "-q"]);
    fs::write(canonical.join("source.txt"), "canonical original\n").unwrap();
    support::git(&canonical, &["add", "source.txt"]);
    support::git(
        &canonical,
        &[
            "-c",
            "user.name=Reader test",
            "-c",
            "user.email=reader@example.invalid",
            "commit",
            "-qm",
            "reader fixture",
        ],
    );
    support::git(
        &canonical,
        &[
            "worktree",
            "add",
            "--detach",
            implementation.to_str().unwrap(),
            "HEAD",
        ],
    );
    let original = format!(
        "\u{feff}  quotes \" and slash \\ \r\n{}\r\n trailing  ",
        "◇◆😀e\u{301}".repeat(6000)
    );
    fs::write(implementation.join("source.txt"), original.as_bytes()).unwrap();
    fs::write(implementation.join("empty.txt"), b"").unwrap();
    let workspace_read = |path: &str, schema: u64| {
        let mut request = json!({"protocol":"keelume/1","schema_version":schema,"path":path});
        if schema == 2 {
            request["projection"] = json!("text");
        }
        support::keelume_request_output(
            &canonical,
            &[
                "--implementation-root",
                implementation.to_str().unwrap(),
                "workspace",
                "read",
            ],
            &request,
        )
    };
    let captured = workspace_read("source.txt", 2);
    assert!(
        captured.status.success(),
        "{}",
        String::from_utf8_lossy(&captured.stdout)
    );
    let source: Value = serde_json::from_slice(&captured.stdout).unwrap();
    assert_eq!(
        source["data"]["text"].as_str().unwrap().as_bytes(),
        original.as_bytes()
    );
    assert_eq!(
        source["data"]["target"]["state"]["content"]["sha256"],
        format!("sha256:{:x}", Sha256::digest(original.as_bytes()))
    );
    let legacy = workspace_read("source.txt", 1);
    assert!(legacy.status.success());
    let legacy: Value = serde_json::from_slice(&legacy.stdout).unwrap();
    assert_eq!(legacy["data"].as_object().unwrap().len(), 5);
    assert_eq!(legacy["data"]["target"], source["data"]["target"]);
    assert!(legacy["data"].get("text").is_none());
    let saved = temp.path().join("public.stdout");
    fs::write(&saved, &captured.stdout).unwrap();
    let empty_capture = workspace_read("empty.txt", 2);
    assert!(empty_capture.status.success());
    let empty_saved = temp.path().join("empty.stdout");
    fs::write(&empty_saved, &empty_capture.stdout).unwrap();
    for (name, bytes) in [("binary.txt", vec![0xff]), ("nul.txt", b"a\0b".to_vec())] {
        fs::write(implementation.join(name), bytes).unwrap();
        let rejected = workspace_read(name, 2);
        assert!(!rejected.status.success());
        let value: Value = serde_json::from_slice(&rejected.stdout).unwrap();
        assert_eq!(value["error"]["code"], "workspace_text_unavailable");
    }
    symlink("source.txt", implementation.join("link.txt")).unwrap();
    fs::create_dir(implementation.join("directory")).unwrap();
    for name in ["link.txt", "directory", "missing.txt"] {
        let rejected = workspace_read(name, 2);
        assert!(!rejected.status.success());
        let value: Value = serde_json::from_slice(&rejected.stdout).unwrap();
        assert_eq!(value["error"]["code"], "workspace_text_unavailable");
    }
    for (schema, projection) in [
        (1, Some(json!("text"))),
        (1, Some(Value::Null)),
        (2, None),
        (2, Some(Value::Null)),
        (2, Some(json!("metadata"))),
    ] {
        let mut request =
            json!({"protocol":"keelume/1","schema_version":schema,"path":"source.txt"});
        if let Some(value) = projection {
            request["projection"] = value;
        }
        let rejected = support::keelume_request_output(
            &canonical,
            &[
                "--implementation-root",
                implementation.to_str().unwrap(),
                "workspace",
                "read",
            ],
            &request,
        );
        assert!(!rejected.status.success());
        let value: Value = serde_json::from_slice(&rejected.stdout).unwrap();
        assert_eq!(value["error"]["code"], "invalid_request");
    }
    // A new observation sees the edit. The saved observation remains the original.
    fs::write(implementation.join("source.txt"), b"later workspace text\n").unwrap();
    let fresh = workspace_read("source.txt", 2);
    assert!(fresh.status.success());
    let fresh: Value = serde_json::from_slice(&fresh.stdout).unwrap();
    assert_eq!(fresh["data"]["text"], "later workspace text\n");
    fs::remove_dir_all(&roots).unwrap();
    assert!(!canonical.exists() && !implementation.exists());

    let request_path = temp.path().join("display-request.json");
    let invoke = |request: &Value, extra: &[&str]| {
        fs::write(&request_path, serde_json::to_vec(request).unwrap()).unwrap();
        std::process::Command::new(env!("CARGO_BIN_EXE_keelume"))
            .current_dir(temp.path())
            .arg("--json")
            .args(extra)
            .args(["context", "display", "--request"])
            .arg(&request_path)
            .output()
            .unwrap()
    };
    let display = |request: &Value| {
        let output = invoke(request, &[]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let reject = |request: &Value, code: &str| {
        let output = invoke(request, &[]);
        assert!(!output.status.success());
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["error"]["code"], code, "{value}");
    };
    let initial = json!({"protocol":"keelume/1","schema_version":1,"observation_file":saved,
        "pointer":"/data/text","max_utf8_bytes":8192,"continuation":null});
    let first = display(&initial);
    assert_eq!(
        first["data"]["observation_sha256"],
        format!("sha256:{:x}", Sha256::digest(&captured.stdout))
    );
    assert_eq!(
        first["data"]["observation_byte_length"],
        captured.stdout.len()
    );
    let mut smallest_page = initial.clone();
    smallest_page["max_utf8_bytes"] = json!(4);
    assert_eq!(display(&smallest_page)["data"]["text"], "\u{feff} ");
    let mut missing_continuation = initial.clone();
    missing_continuation
        .as_object_mut()
        .unwrap()
        .remove("continuation");
    reject(&missing_continuation, "invalid_request");
    let continuation = first["data"]["next_request"].clone();
    assert!(continuation.is_object());
    let mut next = initial.clone();
    let mut reconstructed = Vec::new();
    loop {
        let page = display(&next);
        let data = &page["data"];
        assert_eq!(data["authority"], false);
        assert_eq!(data["write_authorized"], false);
        assert_eq!(data["currentness"], "not_observed");
        assert_eq!(data["reading"], "saved_observation");
        let text = data["text"].as_str().unwrap();
        assert!(!text.is_empty() && text.len() <= 8192);
        reconstructed.extend_from_slice(text.as_bytes());
        if data["complete"] == true {
            assert!(data["next_request"].is_null());
            break;
        }
        // No byte-position arithmetic or whole-source copying by this consumer.
        let returned = data["next_request"].clone();
        assert_ne!(returned, next);
        next = returned;
    }
    assert_eq!(reconstructed, original.as_bytes());
    let mut empty = initial.clone();
    empty["observation_file"] = json!(empty_saved);
    let empty = display(&empty);
    assert_eq!(empty["data"]["text"], "");
    assert_eq!(empty["data"]["complete"], true);
    assert!(empty["data"]["next_request"].is_null());
    for pointer in [
        "/data/absent",
        "/data/target",
        "/data/target/state/content/utf8",
    ] {
        let mut wrong = initial.clone();
        wrong["pointer"] = json!(pointer);
        reject(&wrong, "invalid_display_reference");
    }
    for (field, value) in [
        ("max_utf8_bytes", json!(3)),
        ("pointer", json!("/data/~2")),
        ("unknown", json!(true)),
        ("observation_file", json!("relative.stdout")),
    ] {
        let mut wrong = initial.clone();
        wrong[field] = value;
        reject(&wrong, "invalid_request");
    }
    for (field, value) in [
        (
            "observation_sha256",
            json!(format!("sha256:{}", "0".repeat(64))),
        ),
        ("observation_byte_length", json!(1)),
        ("observation_file", json!(empty_saved)),
        ("pointer", json!("/other")),
    ] {
        let mut wrong = continuation.clone();
        wrong["continuation"][field] = value;
        reject(&wrong, "observation_source_changed");
    }
    for byte in [0, 1, original.len(), original.len() + 1] {
        let mut wrong = continuation.clone();
        wrong["continuation"]["next_utf8_byte"] = json!(byte);
        reject(&wrong, "invalid_display_continuation");
    }
    let mut wrong_pointer = continuation.clone();
    wrong_pointer["pointer"] = json!("/data/target");
    reject(&wrong_pointer, "observation_source_changed");
    let copied = temp.path().join("copied.stdout");
    fs::write(&copied, &captured.stdout).unwrap();
    let mut wrong_file = continuation.clone();
    wrong_file["observation_file"] = json!(copied);
    reject(&wrong_file, "observation_source_changed");
    let mut changed = captured.stdout.clone();
    assert_eq!(changed.last(), Some(&b'\n'));
    *changed.last_mut().unwrap() = b' ';
    fs::write(&saved, &changed).unwrap();
    reject(&continuation, "observation_source_changed");
    fs::write(&saved, &captured.stdout).unwrap();
    // Root flags are refused before attempting even a nonexistent observation.
    let mut absent = initial.clone();
    absent["observation_file"] = json!(temp.path().join("absent.stdout"));
    for flag in ["--project-root", "--implementation-root"] {
        let output = invoke(&absent, &[flag, canonical.to_str().unwrap()]);
        assert!(!output.status.success());
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["error"]["code"], "unexpected_root");
    }
    for (name, bytes, code) in [
        ("raw.stdout", b"arbitrary raw log".to_vec(), "invalid_json"),
        ("failed.stdout", serde_json::to_vec(&json!({"schema_version":1,"ok":false,"command":{"group":"workspace","action":"read"},"data":{"text":"no"}})).unwrap(), "unsupported_saved_observation"),
        ("unrelated.stdout", serde_json::to_vec(&json!({"schema_version":1,"ok":true,"command":{"group":"status","action":"project"},"data":{"text":"no"}})).unwrap(), "unsupported_saved_observation"),
        ("null.stdout", serde_json::to_vec(&json!({"schema_version":1,"ok":true,"command":{"group":"workspace","action":"read"},"data":{"text":null}})).unwrap(), "invalid_display_reference"),
    ] {
        let file = temp.path().join(name); fs::write(&file, bytes).unwrap();
        let mut wrong = initial.clone(); wrong["observation_file"] = json!(file);
        reject(&wrong, code);
    }
    let directory = temp.path().join("directory");
    fs::create_dir(&directory).unwrap();
    let mut wrong = initial.clone();
    wrong["observation_file"] = json!(directory);
    reject(&wrong, "invalid_observation_file");
    let link = temp.path().join("link.stdout");
    symlink(&saved, &link).unwrap();
    wrong["observation_file"] = json!(link);
    assert!(!invoke(&wrong, &[]).status.success());
}
