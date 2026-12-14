//! Check comparison context, execution and evidence citations.

use super::fixture::{
    AS_OF, CHECK, Demo, INV, PROJECT, SECRET_CANARY, USER_CANARY, emit, init_text, junit, put,
    write,
};
use super::{
    FAIL_SHA256, PASS_SHA256, WITH_PASS, codes, gaps, head, owed, receipt, receipts, reported,
    taken, with_run,
};
use serde_json::{Value, json};

#[test]
fn p24_comparison_identifies_resolved_endpoints() {
    let demo = Demo::new("p24", false, |_| {});
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let head = git(&["rev-parse", "HEAD"]).trim().to_owned();
    let base = git(&["rev-parse", "B"]).trim().to_owned();
    let local = demo.keelume(&["check"]);
    assert_eq!(local.code, 2);
    let expected = format!("comparison: HEAD ({head}) -> WORKTREE\n");
    assert!(local.stdout.starts_with(&expected));

    let default = ["check", "--format", "json", "--as-of", "2027-01-15"];
    let mut implicit = demo.keelume(&default).report(2);
    assert_eq!(
        implicit["comparison"],
        json!({
            "base_sha": head, "head_sha": null, "receipt_reference_sha": head,
            "base_explicit": false, "head_explicit": false, "external_base_sha": null,
            "base_policy_present": true
        })
    );

    let explicit = ["--base", "HEAD", "--head", "WORKTREE"];
    implicit["comparison"]["base_explicit"] = json!(true);
    implicit["comparison"]["head_explicit"] = json!(true);
    assert_eq!(
        demo.keelume(&[&default[..], &explicit].concat()).report(2),
        implicit
    );

    git(&["tag", SECRET_CANARY, "B"]);
    git(&["tag", USER_CANARY, "HEAD"]);
    let refs = ["check", "--base", SECRET_CANARY, "--head", USER_CANARY];
    let save = ["--format", "markdown", "--report-dir", "out/r"];
    let pinned = demo.keelume(&[&refs[..], &AS_OF, &save].concat());
    let report = demo
        .keelume(&[&refs[..], &["--format", "json"]].concat())
        .report(2);
    assert_eq!(
        report["comparison"],
        json!({
            "base_sha": base, "head_sha": head, "receipt_reference_sha": head,
            "base_explicit": true, "head_explicit": true, "external_base_sha": null,
            "base_policy_present": true
        })
    );
    assert_eq!(pinned.code, 2);
    let expected = format!("- comparison: {base} -> {head}\n");
    assert!(pinned.stdout.starts_with(&expected));
    let dir = demo.dir.join("out/r");
    assert_eq!(reported(&dir, "keelume-report.md"), pinned.stdout);
    assert_eq!(
        reported(&dir, "keelume-report.json"),
        demo.check(&[&AS_OF[..], &["--head", "HEAD"]].concat())
            .stdout
    );
}

#[test]
fn p24_external_policy_has_its_own_baseline() {
    let demo = Demo::new("p24-external", false, |_| {});
    let root = demo.scratch.repo("governance");
    write(&root.join("keelume.toml"), &init_text());
    let args = ["check", "--base", "B", "--head", "HEAD"];
    let sha = || {
        demo.scratch
            .git(&root, &["rev-parse", "HEAD"])
            .trim()
            .to_owned()
    };
    let check = |external: Option<String>, present| {
        let json = [&args[..], &["--format", "json"]].concat();
        let report = demo
            .scratch
            .keelume(&demo.dir, &json, &[("KEELUME_DIR", &root)])
            .report(2);
        assert_eq!(report["comparison"]["external_base_sha"], json!(external));
        assert_eq!(report["comparison"]["base_policy_present"], present);
        assert_eq!(
            report["comparison"]["head_sha"],
            demo.scratch.git(&demo.dir, &["rev-parse", "HEAD"]).trim()
        );
        let run = demo
            .scratch
            .keelume(&demo.dir, &args, &[("KEELUME_DIR", &root)]);
        assert_eq!(run.code, 2);
        run.stdout
    };
    assert_eq!(
        check(None, false).lines().nth(1),
        Some("governance: no external base -> WORKTREE")
    );
    demo.scratch.git(
        &root,
        &["commit", "--allow-empty", "-qm", "Before adoption"],
    );
    assert_eq!(
        check(Some(sha()), false).lines().nth(1),
        Some("governance: no external base -> WORKTREE")
    );
    demo.scratch.commit(&root, &Default::default(), "Adopt");
    assert_eq!(
        check(Some(sha()), true).lines().nth(1),
        Some("governance: external HEAD -> WORKTREE")
    );
}

#[test]
fn p14_ambiguous_inputs_neither_create_nor_erase_conflicts() {
    let demo = Demo::new("p14-conflict", false, |files| {
        files
            .get_mut(PROJECT)
            .unwrap()
            .push_str("required_ids = [\"ok\"]\n");
        files.get_mut(INV).unwrap().push_str("bare = [\"unit\"]\n");
        let repeated = junit("<failure/>").replace(
            "</testsuite>",
            "<testcase name=\"ok\" classname=\"demo\"/></testsuite>",
        );
        files.insert("out/twice.xml", repeated);
    });
    let pass = WITH_PASS;
    let fail = ["--evidence", "unit=out/fail.xml"];
    let twice = ["--evidence", "unit=out/twice.xml"];
    let report = demo.check(&[pass, twice].concat()).report(2);
    for obligation in report["obligations"].as_array().unwrap() {
        assert_eq!(obligation["verdict"], "INCOMPLETE");
        assert_eq!(obligation["witnesses"], json!([]));
        assert!(obligation.get("witness_input_indices").is_none());
        assert_eq!(obligation["overlap"], json!([]));
    }
    let both = owed(
        "CONFLICT",
        &[
            "contradictory_evidence unit:demo::ok",
            "contradictory_evidence unit:ok",
            "ambiguous_locator unit:demo::ok",
            "ambiguous_locator unit:ok",
        ],
    );
    let required = owed(
        "CONFLICT",
        &[
            "contradictory_evidence unit:ok",
            "ambiguous_locator unit:ok",
        ],
    );
    for inputs in [
        [pass, fail, twice],
        [twice, fail, pass],
        [fail, twice, pass],
    ] {
        let report = demo.check(&inputs.concat()).report(2);
        assert_eq!(report["verdict"], "CONFLICT");
        assert_eq!(
            gaps(&report),
            [both.clone(), both.clone(), required.clone()]
        );
        assert_eq!(report["inputs"][1]["raw_sha256"], PASS_SHA256);
        assert_eq!(report["inputs"][2]["raw_sha256"], FAIL_SHA256);
        for obligation in report["obligations"].as_array().unwrap() {
            assert_eq!(obligation["witness_input_indices"], json!([1, 2]));
            assert_eq!(obligation["witnesses"], json!([]));
            assert_eq!(obligation["overlap"], json!(["unit:demo::ok"]));
            assert_eq!(obligation["input_indices"], json!([0, 1, 2]));
        }
    }
}

/// Keep the invariant header and replace the fixture obligations.
fn surfaces(text: &mut String, checks: &str) {
    let start = text.find("api =").unwrap();
    text.replace_range(start.., checks);
}

#[test]
fn equal_digests_keep_distinct_check_citations() {
    let demo = Demo::new("citation-check", false, |files| {
        for name in ["alpha", "beta"] {
            files.get_mut(PROJECT).unwrap().push_str(&format!(
                "\n[checks.{name}]\ncommand = [\"python3\", \"emit.py\"]\nformat = \"junit\"\n"
            ));
        }
        surfaces(
            files.get_mut(INV).unwrap(),
            r#"alpha = ["alpha:a"]
beta = ["beta:a"]
both = ["alpha:a", "beta:a"]
"#,
        );
        files.insert(
            "out/one.xml",
            r#"<testsuite><testcase name="a"/></testsuite>"#.into(),
        );
    });
    let alpha = ["--evidence", "alpha=out/one.xml"];
    let beta = ["--evidence", "beta=out/one.xml"];
    let args = |first, second| demo.check(&[AS_OF, first, second].concat());
    let run = args(alpha, beta);
    assert_eq!(args(beta, alpha).stdout, run.stdout);
    let report = run.report(0);
    let rows = ["alpha", "beta"].map(|check| json!({
        "check_id": check, "raw_sha256": "88f7296a4f2e90ab4a20d206f730e72bdc4765e21aaf86f926a5d970c1ef57cc",
        "source": "unbound_import", "receipt_relation": null,
        "counts": {"passed": 1, "failed": 0, "skipped": 0}
    }));
    assert_eq!(report["inputs"], json!(rows));
    assert_eq!(report["counts"]["passed"], 2);
    for (i, (id, indices)) in [
        ("alpha", json!([0])),
        ("beta", json!([1])),
        ("both", json!([0, 1])),
    ]
    .into_iter()
    .enumerate()
    {
        let item = &report["obligations"][i];
        assert_eq!(item["id"], format!("INV-001/{id}"));
        assert_eq!(item["input_indices"], indices);
        assert_eq!(item["witnesses"], json!([]));
        assert!(item.get("witness_input_indices").is_none());
    }
}

#[test]
fn only_unambiguous_inputs_witness_conflicts() {
    let demo = Demo::new("citation-witness", false, |files| {
        surfaces(files.get_mut(INV).unwrap(), "api = [\"unit:a\"]\n");
    });
    let (tree, commit) = head(&demo);
    let mut ev = receipt(&tree, &commit);
    ev["counts"] = json!({"passed": 1, "failed": 1, "skipped": 0});
    // Undeclared b normalizes to an opaque ID before a. Pass sorts before fail, giving
    // A, C, B. C is internally ambiguous and cannot witness the contradiction.
    for (name, pass, fail) in [("A", "a", "b"), ("B", "b", "a"), ("C", "a", "a")] {
        let a = json!({"id": pass, "outcome": "pass"});
        let b = json!({"id": fail, "outcome": "fail"});
        ev["results"] = if name == "B" {
            json!([b, a])
        } else {
            json!([a, b])
        };
        put(&demo, &format!("out/{name}.json"), &ev.to_string());
    }
    let [a, b, c] = [
        "receipt=out/A.json",
        "receipt=out/B.json",
        "receipt=out/C.json",
    ]
    .map(|path| ["--evidence", path]);
    let run = demo.check(&[AS_OF, a, b, c].concat());
    assert_eq!(run.stdout, demo.check(&[AS_OF, c, b, a].concat()).stdout);
    let report = run.report(2);
    let mut detail = demo
        .check(&[&["--coverage"][..], &AS_OF, &c, &a, &b].concat())
        .report(2);
    let cases = detail["obligations"][0]
        .as_object_mut()
        .unwrap()
        .remove("cases");
    assert_eq!(
        cases,
        Some(json!([{"id":"unit:a","verdict":"CONFLICT","matches":[
            {"input_index":0,"outcome":"pass"},{"input_index":1,"outcome":null},{"input_index":2,"outcome":"fail"}
        ]}]))
    );
    assert_eq!(detail, report);
    assert_eq!(report["verdict"], "CONFLICT");
    let row = json!({"check_id": "unit", "raw_sha256": PASS_SHA256,
        "source": "explicit_receipt", "receipt_relation": "same_commit", "counts": ev["counts"]});
    assert_eq!(report["inputs"], json!([row, row, row]));
    assert_eq!(
        report["counts"],
        json!({"passed": 3, "failed": 3, "skipped": 0})
    );
    assert_eq!(
        report["obligations"],
        json!([{
            "id": "INV-001/api", "verdict": "CONFLICT", "input_indices": [0, 1, 2],
            "witness_input_indices": [0, 2], "witnesses": [], "overlap": ["unit:a"],
            "missing": [{"code": "contradictory_evidence", "id": "unit:a"},
                       {"code": "ambiguous_locator", "id": "unit:a"}]
        }])
    );
}

#[test]
fn worktree_receipts_keep_their_reference_or_report_unknown() {
    let demo = Demo::new("reference", false, |_| {});
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let (tree, commit) = head(&demo);
    let spec = ["--evidence", "receipt=out/ev.json"];
    put(&demo, "out/ev.json", &receipt(&tree, &commit).to_string());
    let first = demo.check(&spec).report(0);
    assert_eq!(first["comparison"]["receipt_reference_sha"], commit);
    assert_eq!(first["inputs"][0]["receipt_relation"], "same_commit");
    git(&["commit", "-qm", "H2", "--allow-empty"]);
    let other = demo.check(&spec).report(0);
    assert_eq!(other["tree_sha"], tree);
    assert_eq!(
        other["comparison"]["base_sha"],
        first["comparison"]["base_sha"]
    );
    assert_eq!(
        other["comparison"]["receipt_reference_sha"],
        git(&["rev-parse", "HEAD"]).trim()
    );
    assert_eq!(other["inputs"][0]["receipt_relation"], "other_commit");
    git(&["checkout", "-q", "--orphan", "unborn"]);
    demo.keelume(&["check"]).config_error();
    let args = [&CHECK[..3], &spec, &["--report-dir", "out/r"]].concat();
    let run = demo.keelume(&args);
    assert_eq!(run.code, 0);
    let dir = demo.dir.join("out/r");
    let json = reported(&dir, "keelume-report.json");
    let report: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        report["comparison"].get("receipt_reference_sha"),
        Some(&Value::Null)
    );
    assert_eq!(report["inputs"][0]["receipt_relation"], "unknown");
    for text in [run.stdout, reported(&dir, "keelume-report.md")] {
        let (opening, details) = text.split_once("\n\n").unwrap();
        assert!(
            opening
                .contains("same_commit_receipt=0 other_commit_receipt=0 unknown_commit_receipt=1")
        );
        assert!(details.contains("receipt_reference_sha: null\n"));
    }
}

#[test]
fn a_changed_tree_voids_usable_runs_but_keeps_timeouts_and_imports() {
    let demo = Demo::new("mixed-schedule", false, |files| {
        let mut checks = String::new();
        for name in ["a_timeout", "b_mutate", "c_tail"] {
            let limit = if name == "a_timeout" { 5 } else { 10 };
            files.get_mut(PROJECT).unwrap().push_str(&format!(
                "\n[checks.{name}]\ncommand = [\"python3\", \"emit.py\", \"{name}\"]\n\
                 format = \"junit\"\ntimeout_seconds = {limit}\n"
            ));
            checks.push_str(&format!("{name} = [\"{name}:ok\"]\n"));
        }
        surfaces(files.get_mut(INV).unwrap(), &checks);
        files.insert(
            "out/raw.xml",
            r#"<testsuite><testcase name="ok"/></testsuite>"#.into(),
        );
        files.insert(
            "emit.py",
            emit(
                r#"import time
if sys.argv[1] == 'a_timeout':
    time.sleep(30)
if sys.argv[1] == 'b_mutate':
    open('src/n.rs', 'w').close()
print('<testsuite><testcase name="ok"/></testsuite>')
"#,
            ),
        );
    });
    let report = with_run(
        &demo,
        &["--no-auto-receipts", "--evidence", "b_mutate=out/raw.xml"],
    )
    .report(2);
    assert_eq!(taken(&demo), "emit.py a_timeout\nemit.py b_mutate\n");
    assert!(receipts(&demo.dir.join(".keelume")).is_empty());
    assert_eq!(
        codes(&report, "findings"),
        ["timeout a_timeout", "tree_changed b_mutate"]
    );
    assert_eq!(
        report["execution"],
        json!({"run": "attempted", "auto_receipts_enabled": false, "checks": [
            {"check_id": "a_timeout", "outcome": "timeout"},
            {"check_id": "b_mutate", "outcome": "voided"},
            {"check_id": "c_tail", "outcome": "not_attempted"}
        ]})
    );
    let counts = json!({"passed": 1, "failed": 0, "skipped": 0});
    assert_eq!(report["counts"], counts);
    assert_eq!(
        report["inputs"],
        json!([{
            "check_id": "b_mutate", "raw_sha256": "3ec21eba0f6f5059ad947a516a7395b5e5f974ebc6b3ecc8dfc0307c1626dbcd",
            "source": "unbound_import", "receipt_relation": null, "counts": counts
        }])
    );
    for (i, check) in ["a_timeout", "b_mutate", "c_tail"].into_iter().enumerate() {
        let item = &report["obligations"][i];
        assert_eq!(item["verdict"], "INCOMPLETE");
        assert_eq!(
            item["missing"],
            json!([{"code": "no_evidence", "id": format!("{check}:ok")}])
        );
        assert_eq!(
            item["input_indices"],
            if i == 1 { json!([0]) } else { json!([]) }
        );
    }
}

#[test]
fn rejected_receipts_keep_their_argument_positions_without_private_values() {
    let demo = Demo::new("rejections", false, |_| {});
    let (tree, commit) = head(&demo);
    let mut ev = receipt(&tree, &commit);
    put(&demo, "out/good.json", &ev.to_string());
    ev["check_digest"] = json!("0".repeat(64));
    ev["tree_sha"] = json!("0".repeat(40));
    ev["execution_env"]["os"] = json!(SECRET_CANARY);
    put(&demo, "out/changed.json", &ev.to_string());
    ev["check_id"] = json!(USER_CANARY);
    put(&demo, "out/unknown.json", &ev.to_string());
    let [good, unknown, changed] = [
        "receipt=out/good.json",
        "receipt=out/unknown.json",
        "receipt=out/changed.json",
    ]
    .map(|path| ["--evidence", path]);
    let report = demo
        .check(&[WITH_PASS, unknown, good, WITH_PASS, changed].concat())
        .report(0);
    assert_eq!(report["inputs"].as_array().unwrap().len(), 1);
    assert_eq!(report["inputs"][0]["source"], "unbound_import");
    assert_eq!(
        report["rejected_receipts"],
        json!([
            {"evidence_ordinal": 2, "reasons": ["unknown_check", "tree_mismatch", "environment_mismatch"]},
            {"evidence_ordinal": 5, "reasons": ["check_digest_mismatch", "tree_mismatch", "environment_mismatch"]}
        ])
    );
}
