//! Ordering checks, combining inputs and detecting changes during a run.

use super::fixture::{
    AS_OF, CHECK, COPY, Demo, GO_PASS, INV, INV2, PROJECT, demo_files, edit, emit, junit, lens,
    second, write,
};
use super::{
    FAIL_SHA256, PASS_SHA256, WITH_PASS, codes, gaps, owed, receipts, reemit, taken, with_run,
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, path::Path, path::PathBuf, process::Stdio};

/// The `emit.py` body of the run order fixture: each check, named by the last argument, copies
/// an output of its format to `out/<name>.out`.
const NAMED: &str = "name = sys.argv[-1]\n\
    shutil.copy(\"out/lens.json\" if name == \"lens\" else \"out/pass.xml\", f\"out/{name}.out\")\n";

#[test]
fn p13_a_check_name_starting_with_a_dash_accepts_explicit_evidence() {
    let demo = Demo::new("p13-dash", false, |files| {
        edit(PROJECT, "[checks.unit]", "[checks.-unit]")(files);
        files.insert(INV, files[INV].replace("unit:", "-unit:"));
    });
    let explicit = demo.check(&["--evidence", "-unit=out/pass.xml"]).report(0);
    assert_eq!(explicit["verdict"], "PASS");
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    let unknown = demo.check(&["--evidence", "-canary=x"]).config_error();
    assert_eq!(unknown, "an evidence input names an undeclared check");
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
        for obligation in report["obligations"].as_array().unwrap() {
            assert_eq!(obligation["witnesses"], json!([PASS_SHA256, FAIL_SHA256]));
            assert_eq!(obligation["overlap"], json!(["unit:demo::ok"]));
            assert_eq!(obligation["evidence"].as_array().unwrap().len(), 3);
        }
    }
}

#[test]
fn p15a_every_go_event_needs_an_action_even_after_a_complete_pass() {
    let demo = Demo::new("p15a-action", false, |files| {
        edit(PROJECT, "\"junit\"", "\"go-test\"")(files);
        edit(INV, "demo::ok", "TestOk")(files);
        edit(INV, "demo::deny", "TestOk")(files);
    });
    let input = demo.dir.join("out/pass.xml");
    write(&input, GO_PASS);
    assert_eq!(demo.check(&WITH_PASS).report(0)["verdict"], "PASS");
    for event in [
        r#"{"Package":"q","Test":"TestY"}"#,
        r#"{"Action":"","Package":"q","Test":"TestY"}"#,
    ] {
        write(&input, &format!("{GO_PASS}{event}\n"));
        let reason = demo.check(&WITH_PASS).config_error();
        assert_eq!(reason, "an evidence input is malformed");
        let report = with_run(&demo, &[]).report(2);
        assert_eq!(codes(&report, "findings"), ["not_run unit"]);
        assert!(receipts(&demo.dir.join(".keelume")).is_empty());
    }
}

#[test]
fn checks_run_one_at_a_time_in_byte_order_for_unwaived_obligations_only() {
    // INV-002 owes `alpha`, then `lens`, cited bare, then `Zeta`, which comes first in byte
    // order; `alpha` is declared first too. `lint` is named only by the withdrawn INV-003, and
    // `unit` only by the waived INV-001.
    let named = |files: &mut BTreeMap<&str, String>| {
        let project = files.get_mut(PROJECT).unwrap();
        for (name, format) in [
            ("alpha", "junit"),
            ("lens", "cratelens-v2"),
            ("Zeta", "junit"),
            ("lint", "junit"),
        ] {
            project.push_str(&format!(
                "\n[checks.{name}]\ncommand = [\"python3\", \"emit.py\", \"{name}\"]\n\
                 format = \"{format}\"\noutput = \"out/{name}.out\"\n"
            ));
        }
        let api = "api = [\"unit:demo::ok\"]";
        let owed = "api = [\"alpha:demo::ok\"]\nbuild = [\"lens\"]\nworker = [\"Zeta:demo::deny\"]";
        files.insert(INV2, second("active", 1).replace(api, owed));
        let withdrawn = second("withdrawn", 1).replace("INV-002", "INV-003");
        let withdrawn = withdrawn.replace(api, "api = [\"lint:demo::ok\"]");
        files.insert(".keelume/invariants/INV-003.toml", withdrawn);
        files.insert("emit.py", emit(NAMED));
        files.insert("out/lens.json", lens(true, "PASS"));
    };
    let demo = Demo::new("run-order", true, named);
    let order = "emit.py Zeta\nemit.py alpha\nemit.py lens\n";
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    assert_eq!(taken(&demo), order);
    // Each run left a receipt of its own check, which credits without a run.
    assert_eq!(demo.check(&AS_OF).report(0)["verdict"], "PASS");
    // A run that holds a code leaves the other runs their receipts.
    reemit(
        &demo,
        &format!("{NAMED}sys.exit(1 if name == \"Zeta\" else 0)\n"),
    );
    demo.scratch
        .git(&demo.dir, &["commit", "-q", "-a", "-m", "Zeta fails"]);
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["command_failed Zeta"]);
    assert_eq!(receipts(&demo.dir.join(".keelume")).len(), 5);
    assert_eq!(taken(&demo), order);

    // A changed work tree voids every run, beside a run's own code.
    let exit = "sys.exit(1 if name == \"Zeta\" else 0)\n";
    reemit(
        &demo,
        &format!("{NAMED}open(\"src/n.rs\", \"w\").close()\n{exit}"),
    );
    let report = with_run(&demo, &[]).report(2);
    let found = ["command_failed Zeta", "tree_changed Zeta"];
    assert_eq!(codes(&report, "findings"), found);
    let owed_all = [
        owed("PASS", &[]),
        owed("PASS", &[]),
        owed("INCOMPLETE", &["no_evidence alpha:demo::ok"]),
        owed("INCOMPLETE", &["no_evidence lens"]),
        owed("INCOMPLETE", &["no_evidence Zeta:demo::deny"]),
    ];
    assert_eq!(gaps(&report), owed_all);
    assert_eq!(taken(&demo), "emit.py Zeta\n");
}

#[test]
fn supplied_evidence_counts_before_and_after_the_runs() {
    let demo = Demo::new("run-supplied", false, |_| {});
    // Explicit disagreement is still visible, and never prevents a retry.
    let report = with_run(&demo, &["--evidence", "unit=out/fail.xml"]).report(2);
    assert_eq!(report["verdict"], "CONFLICT");
    assert_eq!(taken(&demo), "emit.py\n");
    // A supplied skip is judged beside the run's output, as if both were supplied before the
    // run left its receipt.
    let supplied = [
        "--evidence",
        "unit=out/skip.xml",
        "--evidence",
        "unit=out/pass.xml",
    ];
    let expected = demo.check(&[&AS_OF[..], &supplied].concat());
    let both = with_run(&demo, &["--evidence", "unit=out/skip.xml"]);
    assert_eq!((both.code, &both.stdout), (expected.code, &expected.stdout));
    assert_eq!(taken(&demo), "emit.py\n");

    // Supplied cases still count but cannot stand in for a voided or failed run.
    reemit(&demo, &format!("{COPY}open(\"src/n.rs\", \"w\").close()\n"));
    let report = with_run(&demo, &["--evidence", "unit=out/pass.xml"]).report(2);
    assert_eq!(codes(&report, "findings"), ["tree_changed unit"]);
    let incomplete = [
        owed("INCOMPLETE", &["no_evidence unit:demo::ok"]),
        owed("INCOMPLETE", &["no_evidence unit:demo::deny"]),
    ];
    assert_eq!(gaps(&report), incomplete);
    assert_eq!(report["counts"]["passed"], 2);
    assert_eq!(taken(&demo), "emit.py\n");
    reemit(&demo, "sys.exit(1)\n");
    let failed = with_run(&demo, &["--evidence", "unit=out/pass.xml"]).report(2);
    assert_eq!(codes(&failed, "findings"), ["command_failed unit"]);
    assert_eq!(gaps(&failed), incomplete);
    let conflict = with_run(
        &demo,
        &[
            "--evidence",
            "unit=out/pass.xml",
            "--evidence",
            "unit=out/fail.xml",
        ],
    )
    .report(2);
    assert_eq!(conflict["obligations"][0]["verdict"], "CONFLICT");
    assert_eq!(conflict["obligations"][1]["verdict"], "INCOMPLETE");

    // R1.14: an unconfigured checkout runs nothing.
    let bare = Demo::new("run-unconfigured", false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
    });
    let report = with_run(&bare, &["--allow-unconfigured"]).report(0);
    assert_eq!(report["verdict"], "OBSERVED");
    assert_eq!(taken(&bare), "");
}

/// An `emit.py` body that rewords INV-001 of the root on disk: `KEELUME_DIR`, else `.keelume`.
const REWORD: &str = "import os\n\
    path = os.environ.get(\"KEELUME_DIR\", \".keelume\") + \"/invariants/INV-001.toml\"\n\
    text = open(path).read()\n\
    open(path, \"w\").write(text.replace(\"authorized\", \"checked\"))\n";

#[test]
fn a_run_that_changes_a_root_read_from_disk_credits_nothing() {
    let body = format!("{COPY}{REWORD}");
    let demo = Demo::new("run-policy", false, |files| {
        files.insert("emit.py", emit(&body));
    });
    let root = demo.dir.join(".keelume");
    let inv = demo.dir.join(INV);
    let original = demo_files(false)[INV].clone();
    // The product tree stays clean, yet the run leaves no receipt.
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["policy_changed unit"]);
    assert_eq!(receipts(&root), Vec::<String>::new());
    write(&inv, &original);
    // A commit head reads the in-repo root from its commit, whatever a run writes on disk, and
    // its receipt goes to the root on disk.
    let report = with_run(&demo, &["--head", "HEAD"]).report(0);
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(receipts(&root).len(), 1);
    write(&inv, &original);
    // A root that no longer decodes has changed too.
    reemit(
        &demo,
        &format!("{COPY}open(\"{INV}\", \"w\").write(\"x\")\n"),
    );
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["policy_changed unit"]);
    write(&inv, &original);
    // A run that changes both reports both.
    reemit(
        &demo,
        &format!("{COPY}{REWORD}open(\"src/n.rs\", \"w\").close()\n"),
    );
    let report = with_run(&demo, &[]).report(2);
    let both = ["policy_changed unit", "tree_changed unit"];
    assert_eq!(codes(&report, "findings"), both);
    write(&inv, &original);

    // An external root is read from disk, for a commit head too.
    let external = Demo::new("run-policy-external", false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
        files.insert("emit.py", emit(&body));
    });
    let root = external_root(&external);
    let args = [&CHECK[..], &AS_OF, &["--run", "--head", "HEAD"]].concat();
    let environment = [("KEELUME_DIR", root.as_path())];
    let run = external.scratch.keelume(&external.dir, &args, &environment);
    assert_eq!(codes(&run.report(2), "findings"), ["policy_changed unit"]);
    assert_eq!(receipts(&root), Vec::<String>::new());
}

/// The root of the fixture committed in another Git work tree, as `root/` of the scratch
/// repository `governance`, for a demo without `.keelume/`.
fn external_root(demo: &Demo) -> PathBuf {
    let governance = demo.scratch.repo("governance");
    let mut root_files = BTreeMap::new();
    for (path, text) in demo_files(false) {
        if let Some(path) = path.strip_prefix(".keelume/") {
            root_files.insert(path, text);
        }
    }
    let root = governance.join("root");
    demo.scratch.commit(&root, &root_files, "root");
    root
}

fn changed_external_policy(name: &str) -> (Demo, PathBuf) {
    let demo = Demo::new(name, false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
    });
    let root = external_root(&demo);
    let inv = root.join("invariants/INV-001.toml");
    write(
        &inv,
        &demo_files(false)[INV].replace("revision = 1", "revision = 2"),
    );
    (demo, root)
}

fn assert_external_refusal(demo: &Demo, root: &Path, env: &[(&str, &Path)]) {
    let check = |args: &[&str]| demo.scratch.keelume(&demo.dir, args, env);
    check(&[&CHECK[..], &WITH_PASS].concat()).config_error();
    check(&["check", "--head", "HEAD", "--run", "--report-dir", "out/r"]).config_error();
    assert_eq!(taken(demo), "");
    assert!(receipts(root).is_empty());
    assert_eq!(
        fs::metadata(demo.dir.join("out/r")).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
}

#[test]
fn p24_product_git_directory_cannot_replace_the_external_baseline() {
    let (demo, root) = changed_external_policy("p24-routing");
    let product = demo.dir.join(".git");
    let normal = [("KEELUME_DIR", root.as_path())];
    let inherited = [normal[0], ("GIT_DIR", product.as_path())];
    let pass = [&CHECK[..], &WITH_PASS].concat();
    let report = demo.scratch.keelume(&demo.dir, &pass, &normal).report(1);
    assert_eq!(codes(&report, "findings"), ["unauthorized_change INV-001"]);
    assert_external_refusal(&demo, &root, &inherited);
}

#[test]
fn p24_a_missing_external_head_object_is_not_an_unborn_branch() {
    let (demo, root) = changed_external_policy("p24-unreadable");
    let env = [("KEELUME_DIR", root.as_path())];
    let check = |args: &[&str]| demo.scratch.keelume(&demo.dir, args, &env);
    let sha = demo.scratch.git(&root, &["rev-parse", "HEAD"]);
    let (prefix, name) = sha.trim().split_at(2);
    let objects = root.parent().unwrap().join(".git/objects");
    let object = objects.join(prefix).join(name);
    let held = demo.scratch.0.join("held");
    fs::rename(&object, &held).unwrap();
    let pass = [&CHECK[..], &WITH_PASS].concat();
    assert_external_refusal(&demo, &root, &env);
    fs::rename(held, object).unwrap();
    assert_eq!(
        codes(&check(&pass).report(1), "findings"),
        ["unauthorized_change INV-001"]
    );
}

#[test]
fn runs_at_once_in_two_work_trees_keep_every_receipt_of_their_external_root() {
    let demo = Demo::new("receipt-external", false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
    });
    let root = external_root(&demo);
    let environment = [("KEELUME_DIR", root.as_path())];
    let keelume = |dir: &Path, more: &[&str]| {
        let args = [&CHECK[..], &AS_OF, more].concat();
        demo.scratch.keelume(dir, &args, &environment)
    };
    // The receipt and the lock go to the external root, none to the product checkout, and the
    // receipt credits without a run.
    let report = keelume(&demo.dir, &["--run"]).report(0);
    assert_eq!(report["trust_tier"], "external-governance-dir");
    assert_eq!(receipts(&root).len(), 1);
    assert_eq!(fs::metadata(root.join(".keelume.lock")).unwrap().len(), 0);
    assert!(fs::metadata(demo.dir.join(".keelume")).is_err());
    let isolated = keelume(&demo.dir, &["--no-auto-receipts"]).report(2);
    assert_eq!(isolated["counts"], Value::Null);
    let report = keelume(&demo.dir, &[]).report(0);
    assert_eq!(report["obligations"][0]["evidence_method"], "direct");
    assert_eq!(taken(&demo), "emit.py\n");

    // A linked work tree at `B` shares the root. Each round, both run at once with an output
    // of new bytes, so that each writes a receipt of its own while the other reads the root.
    let second = demo.scratch.0.join("second");
    let path = second.to_str().unwrap();
    let add = ["worktree", "add", "-q", "--detach", path, "B"];
    demo.scratch.git(&demo.dir, &add);
    let rounds = 4;
    for round in 0..rounds {
        let mut runs = Vec::new();
        for dir in [&demo.dir, &second] {
            let output = format!("{}<!-- round {round} -->\n", junit(""));
            write(&dir.join("out/pass.xml"), &output);
            let keelume = env!("CARGO_BIN_EXE_keelume");
            let mut command = demo.scratch.command(keelume, dir);
            command.args([&CHECK[..], &AS_OF, &["--run"]].concat());
            command.env("KEELUME_DIR", &root);
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
            runs.push(command.spawn().expect("the binary starts"));
        }
        for run in runs {
            let output = run.wait_with_output().expect("the binary ends");
            assert_eq!(output.status.code(), Some(0), "{round}: {output:?}");
            assert!(output.stderr.is_empty(), "{round}: {output:?}");
        }
    }
    // Every receipt persists and decodes, and no temporary file remains.
    let names = receipts(&root);
    assert_eq!(names.len(), 1 + 2 * rounds, "{names:?}");
    let mut trees = std::collections::BTreeSet::new();
    for name in names {
        let text = fs::read_to_string(root.join("evidence").join(&name)).unwrap();
        let receipt: Value = serde_json::from_str(&text).expect("the receipt decodes");
        assert_eq!(format!("{}.json", receipt["id"].as_str().unwrap()), name);
        trees.insert(receipt["tree_sha"].as_str().unwrap().to_owned());
    }
    assert_eq!(trees.len(), 2);
    let report = keelume(&second, &[]).report(0);
    assert_eq!(report["obligations"][0]["evidence_method"], "direct");
}

#[test]
fn p11_a_mixed_explicit_failure_and_skip_do_not_block_the_run() {
    let two = "api = [\"unit:demo::ok\"]\nworker = [\"unit:demo::deny\"]\n";
    let one = "api = [\"unit:demo::ok\", \"unit:demo::deny\"]\n";
    let demo = Demo::new("p11-outranked", false, |files| {
        edit(INV, two, one)(files);
        let both = "<testcase name=\"deny\" classname=\"demo\"/>";
        let skipped = "<testcase name=\"deny\" classname=\"demo\"><skipped/></testcase>";
        let mixed = junit("<failure/>").replace(both, skipped);
        files.insert("out/mixed.xml", mixed);
    });
    let report = with_run(&demo, &["--evidence", "unit=out/mixed.xml"]).report(2);
    let conflicts = [
        "contradictory_evidence unit:demo::deny",
        "contradictory_evidence unit:demo::ok",
    ];
    assert_eq!(gaps(&report), [owed("CONFLICT", &conflicts)]);
    assert_eq!(taken(&demo), "emit.py\n");
    assert_eq!(receipts(&demo.dir.join(".keelume")).len(), 1);
}
