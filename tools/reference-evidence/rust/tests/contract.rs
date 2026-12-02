//! Direct behavioral replacements for the former JS nextest-format witnesses.
use keelume_reference_evidence::{
    Selected, Termination, VERSION, adapt_nextest, decode_packet, digest, encode_packet, inventory,
    parse_json, parse_request, reference_metadata, results, run_plan, selection_filter,
};
use serde_json::{Value, json};

fn selected() -> Vec<Selected> {
    vec![Selected {
        binary_id: "engine".into(),
        name: "policy::allow".into(),
    }]
}
fn list() -> Value {
    json!({"test-count":3,"rust-suites":{"engine":{
    "package-name":"engine","binary-name":"engine","kind":"lib","status":"listed",
    "binary-id":"engine","binary-path":"/external/engine","testcases":{
        "policy::allow":{"kind":"test","ignored":false,"filter-match":{"status":"matches"}},
        "policy::excluded":{"kind":"test","ignored":false,"filter-match":{"status":"matches"}},
        "cost::ignored":{"kind":"test","ignored":true,"filter-match":{"status":"matches"}}
    }}}})
}
fn events() -> Vec<Value> {
    vec![
        json!({"type":"suite","event":"started","test_count":2,"nextest":{"crate":"engine","test_binary":"engine","kind":"lib"}}),
        json!({"type":"test","event":"started","name":"engine::engine$policy::allow"}),
        json!({"type":"test","event":"ok","name":"engine::engine$policy::allow"}),
        json!({"type":"suite","event":"ok","passed":1,"failed":0,"ignored":1,"measured":0,"filtered_out":1,"nextest":{"crate":"engine","test_binary":"engine","kind":"lib"}}),
    ]
}
fn raw(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}
fn lines(events: &[Value]) -> Vec<u8> {
    events
        .iter()
        .flat_map(|event| {
            let mut v = raw(event);
            v.push(b'\n');
            v
        })
        .collect()
}
fn termination(code: i32) -> Termination {
    Termination {
        exit_code: Some(code),
        signal: None,
        error: None,
    }
}
fn decode(
    list: &Value,
    selected: &[Selected],
    events: &[Value],
    code: i32,
) -> keelume_reference_evidence::Result<Vec<keelume_reference_evidence::TestResult>> {
    results(
        &raw(list),
        selected,
        &run_plan(&[], selected)?,
        &termination(code),
        &lines(events),
        b"raw stderr\xff",
    )
}

#[test]
fn inventory_preserves_all_suites_and_rejects_incomplete_identity_count_filter() {
    let list = list();
    let rows = inventory(&raw(&list)).unwrap();
    assert_eq!(rows.tests.len(), 3);
    assert_eq!(rows.tests[0].output_name, "engine::engine$policy::allow");
    for changed in [
        {
            let mut x = list.clone();
            x["test-count"] = 4.into();
            x
        },
        {
            let mut x = list.clone();
            x["rust-suites"]["engine"]["status"] = "skipped".into();
            x
        },
        {
            let mut x = list.clone();
            x["rust-suites"]["engine"]["binary-id"] = "wrong".into();
            x
        },
        {
            let mut x = list.clone();
            x["rust-suites"]["engine"]["testcases"]["policy::allow"]["filter-match"]["status"] =
                "mismatch".into();
            x
        },
        {
            let mut x = list.clone();
            x["rust-suites"]["engine"]["testcases"]["policy::allow"]["ignored"] = Value::Null;
            x
        },
    ] {
        assert!(inventory(&raw(&changed)).is_err());
    }
    let empty = json!({"test-count":0,"rust-suites":{"empty":{"package-name":"p","binary-name":"empty","kind":"lib","status":"listed","binary-id":"empty","binary-path":"/external/empty","testcases":{}}}});
    assert_eq!(
        inventory(&raw(&empty)).unwrap().targets,
        vec!["p/lib/empty"]
    );
    assert!(inventory(br#"{"test-count":0,"test-count":1,"rust-suites":{}}"#).is_err());
    assert!(inventory(b"\xff").is_err());
}

#[test]
fn exact_selection_escapes_names_without_fixture_whitelist_or_metadata_reads() {
    let unusual = vec![Selected {
        binary_id: "suite,one)".into(),
        name: "mod::test(\"quoted\", ✻)\\line\n".into(),
    }];
    assert_eq!(
        selection_filter(&unusual).unwrap(),
        "(binary_id(=suite\\,one\\)) & test(=mod::test(\"quoted\"\\, ✻\\)\\\\line\\u{a}))"
    );
    let args = vec![
        "--binaries-metadata".into(),
        "/does/not/exist/binaries".into(),
        "--cargo-metadata".into(),
        "/does/not/exist/metadata".into(),
    ];
    let plan = run_plan(&args, &selected()).unwrap();
    assert_eq!(&plan[2..6], &args);
    assert!(plan.windows(2).any(|v| v == ["--success-output", "final"]));
    assert!(plan.contains(&"--no-output-indent".into()));
    assert!(run_plan(&[], &[]).is_err());
    assert!(run_plan(&[], &[selected()[0].clone(), selected()[0].clone()]).is_err());
    for bad in [
        vec!["--run-ignored", "all"],
        vec!["-E", "all()"],
        vec!["--filterset=all()"],
        vec!["--"],
        vec!["--offline", "--offline"],
        vec!["--binaries-metadata", "/one"],
    ] {
        assert!(
            run_plan(
                &bad.into_iter().map(str::to_owned).collect::<Vec<_>>(),
                &selected()
            )
            .is_err()
        );
    }
}

#[test]
fn complete_success_and_failure_keep_native_outcome_and_raw_stderr() {
    let passed = decode(&list(), &selected(), &events(), 0).unwrap();
    assert_eq!(passed[0].status, "passed");
    let mut failed = events();
    failed[2]["event"] = "failed".into();
    failed[3]["event"] = "failed".into();
    failed[3]["passed"] = 0.into();
    failed[3]["failed"] = 1.into();
    assert_eq!(
        decode(&list(), &selected(), &failed, 100).unwrap()[0].status,
        "failed"
    );
    assert!(decode(&list(), &selected(), &failed, 0).is_err());
    assert!(decode(&list(), &selected(), &events(), 100).is_err());
    let argv = run_plan(&[], &selected()).unwrap();
    for term in [
        Termination {
            exit_code: None,
            signal: Some("9".into()),
            error: None,
        },
        Termination {
            exit_code: None,
            signal: None,
            error: Some("capture failed".into()),
        },
    ] {
        assert!(
            results(
                &raw(&list()),
                &selected(),
                &argv,
                &term,
                &lines(&events()),
                b""
            )
            .is_err()
        );
    }
    let mut truncated = lines(&events());
    truncated.pop();
    assert!(
        results(
            &raw(&list()),
            &selected(),
            &argv,
            &termination(0),
            &truncated,
            b""
        )
        .is_err()
    );
}

#[test]
fn events_require_unique_starts_results_and_complete_suites() {
    let original = events();
    let mut cases = vec![
        original[..3].to_vec(),
        vec![
            original[0].clone(),
            original[2].clone(),
            original[3].clone(),
        ],
        vec![
            original[0].clone(),
            original[0].clone(),
            original[1].clone(),
            original[2].clone(),
            original[3].clone(),
        ],
        vec![
            original[0].clone(),
            original[1].clone(),
            original[1].clone(),
            original[2].clone(),
            original[3].clone(),
        ],
        vec![
            original[0].clone(),
            original[1].clone(),
            original[2].clone(),
            original[2].clone(),
            original[3].clone(),
        ],
        vec![
            original[0].clone(),
            original[1].clone(),
            original[2].clone(),
            original[3].clone(),
            original[3].clone(),
        ],
    ];
    for name in [
        "engine::engine$cost::ignored",
        "engine::engine$policy::excluded",
        "unknown::binary$policy::allow",
    ] {
        let mut x = original.clone();
        x[1]["name"] = name.into();
        x[2]["name"] = name.into();
        cases.push(x);
    }
    for event in ["ignored", "retry", "mystery"] {
        let mut x = original.clone();
        x[2]["event"] = event.into();
        cases.push(x);
    }
    {
        let mut x = original.clone();
        x[1]["type"] = "unknown".into();
        cases.push(x);
    }
    for case in cases {
        assert!(
            decode(&list(), &selected(), &case, 0).is_err(),
            "accepted invalid events: {case:?}"
        );
    }
    // A suite must not finish early and then restart, even with an eventual valid suffix.
    let seven = vec![
        original[0].clone(),
        json!({"type":"test","event":"started","name":"engine::engine$cost::ignored"}),
        {
            let mut x = original[3].clone();
            x["passed"] = 0.into();
            x
        },
        original[0].clone(),
        original[1].clone(),
        original[2].clone(),
        original[3].clone(),
    ];
    assert_eq!(seven.len(), 7);
    assert!(decode(&list(), &selected(), &seven, 0).is_err());
    let early = vec![
        original[0].clone(),
        original[3].clone(),
        original[0].clone(),
        original[1].clone(),
        original[2].clone(),
        original[3].clone(),
    ];
    assert!(decode(&list(), &selected(), &early, 0).is_err());
}

#[test]
fn suite_kind_totals_and_actual_argv_are_checked_against_full_inventory() {
    for (index, key, value) in [
        (0, "test_count", json!(1)),
        (3, "passed", json!(2)),
        (3, "failed", json!(1)),
        (3, "ignored", json!(0)),
        (3, "measured", json!(1)),
        (3, "filtered_out", json!(0)),
        (3, "passed", json!(-1)),
    ] {
        let mut e = events();
        e[index][key] = value;
        assert!(decode(&list(), &selected(), &e, 0).is_err());
    }
    for index in [0, 3] {
        let mut e = events();
        e[index]["nextest"]["kind"] = "bin".into();
        assert!(decode(&list(), &selected(), &e, 0).is_err());
    }
    let ignored = vec![Selected {
        binary_id: "engine".into(),
        name: "cost::ignored".into(),
    }];
    assert!(decode(&list(), &ignored, &events(), 0).is_err());
    let unknown = vec![Selected {
        binary_id: "other".into(),
        name: "policy::allow".into(),
    }];
    assert!(decode(&list(), &unknown, &events(), 0).is_err());
    let base = run_plan(&[], &selected()).unwrap();
    for argv in [
        {
            let mut a = base.clone();
            let i = a.iter().position(|v| v == "--run-ignored").unwrap();
            a.drain(i..i + 2);
            a
        },
        {
            let mut a = base.clone();
            a.extend(["--run-ignored".into(), "all".into()]);
            a
        },
        {
            let mut a = base.clone();
            let i = a.iter().position(|v| v == "-E").unwrap();
            a[i + 1] = "all()".into();
            a
        },
        {
            let mut a = base.clone();
            a.push("--no-fail-fast".into());
            a
        },
    ] {
        assert!(
            results(
                &raw(&list()),
                &selected(),
                &argv,
                &termination(0),
                &lines(&events()),
                b""
            )
            .is_err()
        );
    }
}

#[test]
fn multiple_selected_with_excluded_ignored_and_same_name_across_binaries() {
    let mut l = list();
    l["test-count"] = 4.into();
    l["rust-suites"]["engine"]["testcases"]["cost::also_ignored"] =
        json!({"kind":"test","ignored":true,"filter-match":{"status":"matches"}});
    let mut selected = selected();
    selected.push(Selected {
        binary_id: "engine".into(),
        name: "policy::excluded".into(),
    });
    let e = events();
    let mut multi = vec![
        e[0].clone(),
        e[1].clone(),
        json!({"type":"test","event":"started","name":"engine::engine$policy::excluded"}),
        e[2].clone(),
        json!({"type":"test","event":"ok","name":"engine::engine$policy::excluded"}),
        e[3].clone(),
    ];
    multi[0]["test_count"] = 4.into();
    multi[5]["passed"] = 2.into();
    multi[5]["ignored"] = 2.into();
    multi[5]["filtered_out"] = 0.into();
    assert_eq!(decode(&l, &selected, &multi, 0).unwrap().len(), 2);
    let mut missing = multi.clone();
    missing.remove(4);
    assert!(decode(&l, &selected, &missing, 0).is_err());
    let mut l = list();
    let mut other = l["rust-suites"]["engine"].clone();
    other["package-name"] = "other".into();
    other["binary-name"] = "other".into();
    other["binary-id"] = "other".into();
    other["binary-path"] = "/external/other".into();
    other["testcases"]
        .as_object_mut()
        .unwrap()
        .remove("cost::ignored");
    l["rust-suites"]["other"] = other;
    l["test-count"] = 5.into();
    let selected = vec![
        Selected {
            binary_id: "engine".into(),
            name: "policy::allow".into(),
        },
        Selected {
            binary_id: "other".into(),
            name: "policy::allow".into(),
        },
    ];
    let mut cross = events();
    let mut more = events();
    more[0]["test_count"] = 1.into();
    more[3]["ignored"] = 0.into();
    for row in &mut more {
        if row["type"] == "suite" {
            row["nextest"]["crate"] = "other".into();
            row["nextest"]["test_binary"] = "other".into();
        } else {
            row["name"] = "other::other$policy::allow".into();
        }
    }
    cross.extend(more);
    let result = decode(&l, &selected, &cross, 0).unwrap();
    assert_eq!(result.len(), 2);
    assert_ne!(result[0].binary_id, result[1].binary_id);
    assert_eq!(result[0].name, result[1].name);
}

#[test]
fn framed_parser_preserves_bytes_and_refuses_length_digest_role_schema_corruption() {
    let header = json!({"schema_version":1,"kind":"nextest_parser_request","operation":"results","selected":selected(),"argv":run_plan(&[],&selected()).unwrap(),"termination":termination(0)});
    let chunks = vec![
        ("list".into(), raw(&list())),
        ("stdout".into(), lines(&events())),
        ("stderr".into(), vec![0xff, 0, b'\n']),
    ];
    let packet = encode_packet(header.clone(), chunks.clone()).unwrap();
    let response = parse_request(&packet).unwrap();
    assert_eq!(response["results"][0]["status"], "passed");
    assert_eq!(
        decode_packet(&packet).unwrap().chunks["stderr"],
        vec![0xff, 0, b'\n']
    );
    assert!(parse_request(&packet[..packet.len() - 1]).is_err());
    let mut extra = packet.clone();
    extra.push(0);
    assert!(parse_request(&extra).is_err());
    let mut damaged = packet.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    assert!(parse_request(&damaged).is_err());
    let mut unknown = header.clone();
    unknown["unexpected"] = true.into();
    assert!(parse_request(&encode_packet(unknown, chunks.clone()).unwrap()).is_err());
    let mut unknown = header;
    unknown["schema_version"] = 2.into();
    assert!(parse_request(&encode_packet(unknown, chunks).unwrap()).is_err());
    assert!(
        encode_packet(
            json!({"schema_version":1}),
            vec![("x".into(), vec![]), ("x".into(), vec![])]
        )
        .is_err()
    );
    assert!(parse_json(br#"{"x":{"a":1,"a":2}}"#).is_err());
}

fn qualification() -> Value {
    json!({"schema_version":1,"kind":"reference_evidence_qualification","languages":{"rust":{
    "profile":"reference","pins":{"rustc":"1.97.1","nextest":"0.9.140","format":"libtest-json-plus","format_version":"0.1"},
    "sources":[{"path":"rust-fixture/src/lib.rs","digest":digest(b"fixed fixture")}],
    "tests":[{"verification_id":"V-RUST","binary_id":"engine","name":"policy::allow","assertions":2}]}}})
}
fn metadata() -> Value {
    json!({"version":1,"workspace_root":"/bundle/rust-fixture",
        "workspace_members":["fixture-id"],"workspace_default_members":["fixture-id"],
        "resolve":{"root":"fixture-id"},"packages":[{
            "id":"fixture-id","name":"keelume-reference-fixture","version":"0.1.0",
            "source":null,"manifest_path":"/bundle/rust-fixture/Cargo.toml","dependencies":[],
            "targets":[{"name":"keelume_reference_fixture","kind":["lib"],"crate_types":["lib"],
                "test":true,"src_path":"/bundle/rust-fixture/src/lib.rs"}]}]})
}
#[test]
fn reference_metadata_rejects_other_project_manifest_workspace_and_target_source() {
    let original = metadata();
    let check = |value: &Value, cwd: &str| reference_metadata(&raw(value), "/bundle", cwd);
    assert!(check(&original, "/bundle/rust-fixture").is_ok());
    assert!(check(&original, "/bundle/other-project").is_err());
    for (pointer, changed) in [
        (
            "/packages/0/manifest_path",
            json!("/bundle/other-project/Cargo.toml"),
        ),
        (
            "/packages/0/targets/0/src_path",
            json!("/bundle/other-project/src/lib.rs"),
        ),
        ("/workspace_root", json!("/bundle")),
        ("/workspace_members", json!(["other-id"])),
        ("/workspace_default_members", json!(["other-id"])),
        ("/resolve/root", json!("other-id")),
    ] {
        let mut value = original.clone();
        *value.pointer_mut(pointer).unwrap() = changed;
        assert!(
            check(&value, "/bundle/rust-fixture").is_err(),
            "accepted {pointer}"
        );
    }
    let mut multiple = original.clone();
    multiple["packages"]
        .as_array_mut()
        .unwrap()
        .push(original["packages"][0].clone());
    assert!(check(&multiple, "/bundle/rust-fixture").is_err());
}

#[test]
fn capture_rejects_another_same_name_project_before_tool_launch() {
    use std::{fs, process::Command};
    let root = std::env::temp_dir().join(format!(
        "keelume-reference-cwd-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let root = fs::canonicalize(root).unwrap();
    fs::create_dir(root.join("other-project")).unwrap();
    // Same package/test labels are deliberately irrelevant: this file has no
    // ordinary assert and must not borrow the reviewed fixture's assertion N.
    fs::write(
        root.join("other-project/Cargo.toml"),
        b"[package]\nname=\"keelume-reference-fixture\"\nversion=\"0.1.0\"\n[workspace]\n",
    )
    .unwrap();
    fs::create_dir(root.join("other-project/src")).unwrap();
    fs::write(
        root.join("other-project/src/lib.rs"),
        b"#[cfg(test)] mod reference { #[test] fn arithmetic() {} #[test] fn text() {} }\n",
    )
    .unwrap();
    fs::create_dir(root.join("rust-fixture")).unwrap();
    fs::create_dir(root.join("rust-fixture/src")).unwrap();
    fs::write(root.join("rust-fixture/src/lib.rs"), b"fixed fixture").unwrap();
    let qualification_path = root.join("qualification.json");
    fs::write(&qualification_path, raw(&qualification())).unwrap();
    let request = json!({"schema_version":1,"kind":"capture_nextest_request","qualification":qualification_path,
        "profile":"reference","cwd":root.join("other-project"),"output_root":root.join("must-not-be-created"),
        "cargo":"/missing/must-not-launch-cargo","rustc":"/missing/must-not-launch-rustc",
        "nextest":"/missing/must-not-launch-nextest","target":"aarch64-apple-darwin","environment":{},"selected":selected()});
    let request_path = root.join("request.json");
    fs::write(&request_path, raw(&request)).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_keelume-reference-evidence"))
        .args(["capture-nextest", "--request"])
        .arg(request_path)
        .env_clear()
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert!(
        String::from_utf8(result.stderr)
            .unwrap()
            .contains("reference cwd must be the reviewed rust-fixture directory")
    );
    assert!(result.stdout.is_empty());
    assert!(!root.join("must-not-be-created").exists());
    fs::remove_dir_all(root).unwrap();
}
#[test]
#[cfg(unix)]
fn capture_preserves_direct_exports_and_unresolved_qualification_work() {
    use std::{
        fs,
        process::Command,
        time::{SystemTime, UNIX_EPOCH},
    };
    let root = std::env::temp_dir().join(format!(
        "keelume-reference-transfer-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let root = fs::canonicalize(root).unwrap();
    let bundle = root.join("bundle");
    let fixture = bundle.join("rust-fixture");
    fs::create_dir_all(fixture.join("src")).unwrap();
    let mut q = qualification();
    let mut sources = Vec::new();
    for name in ["Cargo.toml", "Cargo.lock", "src/lib.rs"] {
        fs::write(fixture.join(name), name).unwrap();
        sources
            .push(json!({"path":format!("rust-fixture/{name}"), "digest":digest(name.as_bytes())}));
    }
    q["languages"]["rust"]["sources"] = json!(sources);
    let qualification = bundle.join("qualification.json");
    fs::write(&qualification, raw(&q)).unwrap();
    let wrapper = env!("CARGO_BIN_EXE_keelume-reference-evidence");
    // This real child reports its own version, not an accepted Cargo version.
    // No Cargo launch or successful reference test can be inferred from it.
    for (case, leaf, managed) in [
        ("direct", "export", false),
        ("managed", "native-work", true),
        ("wrong-owner", "unrelated", true),
    ] {
        let dir = root.join(case);
        fs::create_dir(&dir).unwrap();
        let output = dir.join(leaf);
        let request = raw(
            &json!({"schema_version":1,"kind":"capture_nextest_request","profile":"reference",
            "cwd":fixture,"qualification":qualification,"output_root":output,"cargo":wrapper,"rustc":wrapper,
            "nextest":wrapper,"target":"aarch64-apple-darwin","environment":{},"selected":selected()}),
        );
        let path = dir.join("request.json");
        fs::write(&path, &request).unwrap();
        let mut child = Command::new(wrapper);
        child
            .args(["capture-nextest", "--request"])
            .arg(path)
            .env_clear();
        if managed {
            child.arg("--qualification-work");
        }
        let run = child.output().unwrap();
        if case == "wrong-owner" {
            assert_eq!(run.status.code(), Some(2));
            assert!(run.stdout.is_empty() && !output.exists());
            continue;
        }
        assert_eq!(run.status.code(), Some(1));
        let packet = decode_packet(&run.stdout).unwrap();
        assert_eq!(
            packet.header["stages"][0]["termination"]["error"],
            "unsupported child tool version"
        );
        assert!(output.is_dir());
        assert_eq!(output.join(".release").is_dir(), managed);
        let control = dir.join("rust-work.json");
        if managed {
            let r = parse_json(&fs::read(control).unwrap()).unwrap();
            assert_eq!(r["request_digest"], digest(&request));
            assert_eq!(r["packet_digest"], digest(&run.stdout));
            assert!(r["work"].is_null());
        } else {
            assert!(!control.exists());
        }
    }
    fs::remove_dir_all(root).unwrap();
}
fn native_packet(q: &Value, mutate: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut stages = Vec::new();
    let mut chunks = Vec::new();
    for role in [
        "cargo_version",
        "rustc_version",
        "nextest_version",
        "metadata",
        "binaries",
        "list",
        "run",
    ] {
        let tool = match role {
            "metadata" => "cargo",
            "binaries" | "list" | "run" => "nextest",
            _ => role.trim_end_matches("_version"),
        };
        let argv = match role {
            "run" => run_plan(&[], &selected()).unwrap(),
            "metadata" | "binaries" => vec![
                "--manifest-path".into(),
                "/bundle/rust-fixture/Cargo.toml".into(),
            ],
            _ => vec!["observed".into()],
        };
        stages.push(json!({"role":role,"executable":format!("/tool/{tool}"),"argv":argv,"termination":termination(0)}));
        let stdout = match role {
            "cargo_version" => b"cargo 1.97.1\n".to_vec(),
            "rustc_version" => b"rustc 1.97.1\n".to_vec(),
            "nextest_version" => b"cargo-nextest 0.9.140\n".to_vec(),
            "metadata" => raw(&metadata()),
            "list" => raw(&list()),
            "run" => lines(&events()),
            _ => b"observed\n".to_vec(),
        };
        chunks.push((format!("{role}.stdout"), stdout));
        chunks.push((format!("{role}.stderr"), Vec::new()));
    }
    let mut h = json!({"schema_version":1,"kind":"nextest_capture","wrapper_version":VERSION,"profile":"reference",
        "qualification_digest":digest(&raw(q)),"qualification_root":"/bundle","cwd":"/bundle/rust-fixture","source_digests":q["languages"]["rust"]["sources"],"final_source_digests":q["languages"]["rust"]["sources"],
        "environment":{"KEELUME_REFERENCE_CASE":"success"},"selected":selected(),"stages":stages,
        "binaries":[{"binary_id":"engine","path":"/external/engine","digest":digest(b"binary"),"final_digest":digest(b"binary")}],
        "tool_observations":{"cargo":{"path":"/tool/cargo","version":"cargo 1.97.1","digest":digest(b"cargo"),"final_digest":digest(b"cargo")},"rustc":{"path":"/tool/rustc","version":"rustc 1.97.1","digest":digest(b"rustc"),"final_digest":digest(b"rustc")},"nextest":{"path":"/tool/nextest","version":"cargo-nextest 0.9.140","digest":digest(b"nextest"),"final_digest":digest(b"nextest")}}});
    mutate(&mut h);
    encode_packet(h, chunks).unwrap()
}
fn outer(stdout: &[u8], exit: i32) -> Vec<u8> {
    let stream = |bytes: &[u8]| json!({"bytes_observed":bytes.len(),"bytes_retained":bytes.len(),"eof":true,"capture_error":null,"limit_exceeded":false,"digest":digest(bytes),"digest_scope":"complete"});
    let mut h = raw(
        &json!({"schema_version":1,"kind":"evidence_adapter_input","run_binding_root":format!("sha256:{}","a".repeat(64)),"stdout_length":stdout.len(),"stderr_length":0,
        "native":{"schema_version":1,"kind":"evidence_process_observation","role":"native","started_unix_ms":1,"ended_unix_ms":2,"elapsed_ms":1,"termination":"exited","exit_code":exit,"signal":null,"child_reaped":true,"termination_error":null,"stdin_complete":true,"launch":{"executable":"/reference","argv":[],"cwd":"/fixture","environment":{},"executable_digest":digest(b"wrapper"),"pid":12,"spawn_error":null},"stdout":stream(stdout),"stderr":stream(b"")}}),
    );
    h.push(b'\n');
    h.extend(stdout);
    h
}
#[test]
fn adapter_transports_root_and_only_emits_justified_exact_assertion_rows() {
    let q = qualification();
    let success = native_packet(&q, |_| {});
    let result = adapt_nextest(&outer(&success, 0), &raw(&q)).unwrap();
    assert_eq!(result["tests"][0]["assertions"], 2);
    assert_eq!(result["tests"][0]["test_id"], "engine$policy::allow");
    assert_eq!(
        result["run_binding_root"],
        format!("sha256:{}", "a".repeat(64))
    );
    assert!(
        result["limitations"][0]
            .as_str()
            .unwrap()
            .contains("not a runtime counter")
    );
    for changed in [
        native_packet(&q, |h| h["profile"] = "unknown".into()),
        native_packet(&q, |h| h["cwd"] = "/bundle/other-project".into()),
        native_packet(&q, |h| {
            h["stages"][4]["argv"][1] = "/bundle/other-project/Cargo.toml".into()
        }),
        native_packet(&q, |h| {
            h["source_digests"][0]["digest"] = digest(b"changed").into()
        }),
        native_packet(&q, |h| {
            h["final_source_digests"][0]["digest"] = digest(b"changed").into()
        }),
        native_packet(&q, |h| {
            h["tool_observations"]["nextest"]["version"] = "cargo-nextest 0.9.139".into()
        }),
        native_packet(&q, |h| {
            h["binaries"][0]["final_digest"] = digest(b"changed").into()
        }),
        native_packet(&q, |h| {
            h["stages"][6]["termination"] = json!(termination(100))
        }),
        native_packet(&q, |h| {
            h["environment"]["KEELUME_REFERENCE_CASE"] = "failure".into()
        }),
    ] {
        let rejected = adapt_nextest(&outer(&changed, 0), &raw(&q)).unwrap();
        assert_eq!(rejected["tests"], json!([]));
        assert!(rejected["limitations"].as_array().unwrap().len() > 2);
    }
    assert_eq!(
        adapt_nextest(&outer(&success, 1), &raw(&q)).unwrap()["tests"],
        json!([])
    );
    let mut unknown = q.clone();
    unknown["languages"]["rust"]["tests"][0]["name"] = "different".into();
    let packet = native_packet(&unknown, |_| {});
    assert_eq!(
        adapt_nextest(&outer(&packet, 0), &raw(&unknown)).unwrap()["tests"],
        json!([])
    );
    let mut missing =
        parse_json(outer(&success, 0).split(|b| *b == b'\n').next().unwrap()).unwrap();
    missing["native"]
        .as_object_mut()
        .unwrap()
        .remove("elapsed_ms");
    let mut missing_bytes = raw(&missing);
    missing_bytes.push(b'\n');
    missing_bytes.extend(&success);
    assert!(adapt_nextest(&missing_bytes, &raw(&q)).is_err());
    let mut extra_header =
        parse_json(outer(&success, 0).split(|b| *b == b'\n').next().unwrap()).unwrap();
    extra_header["native"]["stdout"]["unknown"] = true.into();
    let mut extra_bytes = raw(&extra_header);
    extra_bytes.push(b'\n');
    extra_bytes.extend(&success);
    assert!(adapt_nextest(&extra_bytes, &raw(&q)).is_err());
    let mut corrupt = outer(&success, 0);
    let at = corrupt.len() - 1;
    corrupt[at] ^= 1;
    assert!(adapt_nextest(&corrupt, &raw(&q)).is_err());
    let mut trailing = outer(&success, 0);
    trailing.push(0);
    assert!(adapt_nextest(&trailing, &raw(&q)).is_err());
}
