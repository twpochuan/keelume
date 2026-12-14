//! P11 and P13: writing receipts on clean runs, preserving them and reusing them.

use super::fixture::{AS_OF, COPY, Demo, INV, PROJECT, edit, emit, status, write};
use super::{
    FAIL_SHA256, PASS_SHA256, UNIT_DIGEST, codes, gaps, owed, receipts, reemit, taken, with_run,
};
use serde_json::{Value, json};
use std::{env, fs};

/// The field order and compact encoding include a single final line break.
const PASS_RECEIPT: &str = concat!(
    r#"{"schema_version":1,"id":"<id>","check_id":"unit","check_digest":"<check_digest>","#,
    r#""tree_sha":"<tree>","execution_env":{"os":"<os>","arch":"<arch>"},"#,
    r#""raw_sha256":"<raw>","commit_sha":"<commit>","counts":{"passed":2,"failed":0,"skipped":0},"#,
    r#""results":[{"id":"demo::ok","outcome":"pass"},{"id":"demo::deny","outcome":"pass"}]}"#,
    "\n"
);

/// The ID that STORE-04 gives a receipt of `unit` for the tree `tree` and the raw output `raw`
/// on this host, computed apart from Keelume: Python's `hashlib` over the compact JSON array of
/// its `check_id`, `check_digest`, `tree_sha`, `execution_env` and `raw_sha256`.
fn receipt_id(demo: &Demo, tree: &str, raw: &str) -> String {
    let script = "import hashlib, json, sys\n\
        check, digest, tree, os, arch, raw = sys.argv[1:]\n\
        named = [check, digest, tree, {\"os\": os, \"arch\": arch}, raw]\n\
        text = json.dumps(named, separators=(\",\", \":\"))\n\
        print(hashlib.sha256(text.encode()).hexdigest()[:12])\n";
    let (os, arch) = (env::consts::OS, env::consts::ARCH);
    let output = demo
        .scratch
        .command("python3", &demo.dir)
        .args(["-c", script, "unit", UNIT_DIGEST, tree, os, arch, raw])
        .output()
        .expect("python3 starts");
    assert!(output.status.success(), "{output:?}");
    let hex = String::from_utf8(output.stdout).expect("Python prints UTF-8");
    format!("EV-{}", hex.trim())
}

#[test]
fn p11_a_clean_run_writes_one_receipt_named_per_store_04_that_reruns_keep() {
    let demo = Demo::new("p11-receipt", false, |_| {});
    let root = demo.dir.join(".keelume");
    let report = with_run(&demo, &[]).report(0);
    assert_eq!(taken(&demo), "emit.py\n");
    let tree = report["tree_sha"].as_str().unwrap();
    let commit = demo.scratch.git(&demo.dir, &["rev-parse", "HEAD"]);
    let id = receipt_id(&demo, tree, PASS_SHA256);
    assert_eq!(receipts(&root), [format!("{id}.json")]);
    let path = root.join("evidence").join(format!("{id}.json"));
    let text = fs::read_to_string(&path).unwrap();
    let expected = PASS_RECEIPT
        .replace("<id>", &id)
        .replace("<check_digest>", UNIT_DIGEST)
        .replace("<tree>", tree)
        .replace("<os>", env::consts::OS)
        .replace("<arch>", env::consts::ARCH)
        .replace("<raw>", PASS_SHA256)
        .replace("<commit>", commit.trim());
    assert_eq!(text, expected);
    // The lock that guarded the write stays, empty.
    let lock = fs::metadata(root.join(".keelume.lock")).expect("the lock file stays");
    assert!(lock.is_file() && lock.len() == 0);

    // Keep an existing receipt byte for byte, even in a different JSON layout.
    let edited: Value = serde_json::from_str(&text).unwrap();
    let edited = serde_json::to_string_pretty(&edited).unwrap();
    for kept in [&text, &edited] {
        write(&path, kept);
        assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
        assert_eq!(taken(&demo), "emit.py\n");
        assert_eq!(receipts(&root), [format!("{id}.json")]);
        assert_eq!(&fs::read_to_string(&path).unwrap(), kept);
    }
    assert_eq!(fs::metadata(root.join(".keelume.lock")).unwrap().len(), 0);
}

/// An `emit.py` body that prints a JUnit report of `demo::ok`, `demo::deny` and `count` more
/// passed cases, the first under a name that
/// is `pad` bytes longer.
fn many(count: usize, pad: usize) -> String {
    // Each opaque ::p adds 67 bytes. Each empty component adds two separators.
    let mut parts = pad / 67;
    if !(pad - parts * 67).is_multiple_of(2) {
        parts -= 1;
    }
    let pairs = (pad - parts * 67) / 2;
    format!(
        "many = \"\".join(f'<testcase name=\"c{{i}}\" classname=\"demo\"/>' \
         for i in range({count}))\n\
         many = many.replace('c0\"', 'c0' + '::p' * {parts} + '::' * {pairs} + '\"', 1)\n\
         sys.stdout.write('<testsuites><testsuite name=\"demo\"><testcase name=\"ok\" \
         classname=\"demo\"/><testcase name=\"deny\" classname=\"demo\"/>' + many + \
         '</testsuite></testsuites>')\n"
    )
}

/// RUN-02: a receipt of exactly 4 MiB is written and read back. One a byte larger, which no
/// reader would take, is not due: the root stays readable, and that run takes no lock.
#[test]
fn a_receipt_over_4_mib_is_not_written() {
    const CASES: usize = 2_000;
    const LIMIT: u64 = 4 * 1024 * 1024;
    let demo = Demo::new("receipt-large", false, |files| {
        edit(PROJECT, "output = \"out/unit.xml\"\n", "")(files);
        files.insert("emit.py", emit(&many(CASES, 0)));
    });
    let root = demo.dir.join(".keelume");
    let sizes = || -> Vec<u64> {
        let size = |name: &String| {
            fs::metadata(root.join("evidence").join(name))
                .unwrap()
                .len()
        };
        receipts(&root).iter().map(size).collect()
    };
    let rerun = |pad: u64, note: &str| {
        write(&demo.dir.join("emit.py"), &emit(&many(CASES, pad as usize)));
        demo.scratch
            .git(&demo.dir, &["commit", "-q", "-a", "-m", note]);
        with_run(&demo, &[]).report(0)
    };
    with_run(&demo, &[]).report(0);
    // Every other field of a receipt keeps its length, so that one name sets the file's size.
    let room = LIMIT - sizes()[0];
    rerun(room, "a receipt of 4 MiB");
    assert!(
        sizes().len() == 2 && sizes().contains(&LIMIT),
        "{:?}",
        sizes()
    );
    assert_eq!(demo.check(&AS_OF).report(0)["counts"]["passed"], CASES + 2);
    // The lock file of the two receipts goes, to show that the next run does not make it.
    let lock = root.join(".keelume.lock");
    fs::remove_file(&lock).expect("the root's lock file is there");
    let large = rerun(room + 1, "a byte more");
    assert_eq!(large["verdict"], "PASS");
    assert_eq!(codes(&large, "notices"), ["receipt_too_large unit"]);
    assert_eq!(sizes().len(), 2);
    assert!(fs::metadata(&lock).is_err());
    assert_eq!(demo.check(&AS_OF).report(2)["verdict"], "INCOMPLETE");
    assert_eq!(taken(&demo), "emit.py\nemit.py\nemit.py\n");
}

#[cfg(unix)]
#[test]
fn a_run_killed_while_it_writes_a_receipt_leaves_no_receipt() {
    use super::fixture::CHECK;
    let demo = Demo::new("receipt-killed", false, |files| {
        edit(PROJECT, "output = \"out/unit.xml\"\n", "")(files);
        files.insert("emit.py", emit(&many(1000, 0)));
    });
    let root = demo.dir.join(".keelume");
    // The host stops Keelume once it writes past 16 blocks of 512 or 1,024 bytes, which only the
    // receipt does, as the command prints its report to a pipe: `SIGXFSZ` kills it, which leaves
    // a temporary file, or where a parent ignores that signal, the write fails and leaves none.
    let mut command = demo.scratch.command("sh", &demo.dir);
    // The file limit also applies to Python. A truncated bytecode cache would break the retry.
    command.env("PYTHONDONTWRITEBYTECODE", "1");
    let limited = "ulimit -c 0; ulimit -f 16; exec \"$0\" \"$@\"";
    command.args(["-c", limited, env!("CARGO_BIN_EXE_keelume")]);
    command.args([&CHECK[..], &AS_OF, &["--run"]].concat());
    let killed = command.output().expect("sh starts");
    assert_ne!(killed.status.code(), Some(0), "{killed:?}");
    let left = receipts(&root);
    assert!(left.iter().all(|name| name.ends_with(".tmp")), "{left:?}");
    // Readers never take what it left for a receipt, and the next run writes that receipt.
    assert_eq!(demo.check(&AS_OF).report(2)["verdict"], "INCOMPLETE");
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    let written = receipts(&root);
    let written = written.iter().filter(|name| name.ends_with(".json"));
    assert_eq!(written.count(), 1);
    assert_eq!(demo.check(&AS_OF).report(0)["counts"]["passed"], 1002);
    assert_eq!(taken(&demo), "emit.py\nemit.py\n");
}

#[test]
fn p13_a_receipt_that_a_run_wrote_credits_without_a_run_and_is_reused_at_h2() {
    let demo = Demo::new("p13-written", false, |_| {});
    let compact = || status(&demo, &["--compact", "--format", "json"]).report(0);
    assert_eq!(compact()["pending_count"], 2);
    with_run(&demo, &[]).report(0);
    let [name] = &receipts(&demo.dir.join(".keelume"))[..] else {
        panic!("one receipt");
    };
    let id = name.strip_suffix(".json").unwrap();
    // Without `--run`, the receipt of `HEAD`'s commit credits directly, and `status` counts it.
    let relation = |more: &[&str]| {
        let report = demo.check(&[&AS_OF[..], more].concat()).report(0);
        let added = json!([{"id": id, "change": "added"}]);
        assert_eq!(report["governance_changes"], added);
        for obligation in report["obligations"].as_array().unwrap() {
            assert_eq!(obligation["input_indices"], json!([0]));
        }
        assert_eq!(report["inputs"][0]["source"], "automatic_receipt");
        assert_eq!(report["inputs"][0]["raw_sha256"], PASS_SHA256);
        report["inputs"][0]["receipt_relation"].clone()
    };
    assert_eq!(relation(&[]), "same_commit");
    assert_eq!(compact()["pending_count"], 0);
    // `H2` is another commit of `H`'s tree, which reads it on disk, and `H3` holds it.
    demo.scratch
        .git(&demo.dir, &["commit", "-q", "--allow-empty", "-m", "H2"]);
    assert_eq!(relation(&[]), "other_commit");
    assert_eq!(with_run(&demo, &[]).report(0)["notices"], json!([]));
    assert_eq!(taken(&demo), "emit.py\nemit.py\n");
    assert_eq!(relation(&[]), "other_commit");
    demo.scratch.git(&demo.dir, &["add", ".keelume/evidence"]);
    demo.scratch.git(&demo.dir, &["commit", "-q", "-m", "H3"]);
    assert_eq!(relation(&["--head", "HEAD"]), "other_commit");
}

#[test]
fn no_auto_receipts_keeps_import_gaps_visible() {
    let demo = Demo::new("partial-import", false, |_| {});
    with_run(&demo, &[]).report(0);
    write(
        &demo.dir.join("out/partial.xml"),
        r#"<testsuite><testcase classname="demo" name="ok"/></testsuite>"#,
    );
    let partial = ["--evidence", "unit=out/partial.xml"];
    let only = ["--no-auto-receipts", "--evidence", "unit=out/partial.xml"];
    let mut mixed = demo.check(&partial).report(0);
    assert_eq!(mixed["counts"]["passed"], 3);
    let digest = "7150761435c24371e7f5805179e6050dfe907583f4571b8d1f1e8134531c7958";
    assert_eq!(
        mixed["inputs"],
        json!([
            {"check_id": "unit", "raw_sha256": digest, "source": "unbound_import", "receipt_relation": null,
                "counts": {"passed": 1, "failed": 0, "skipped": 0}},
            {"check_id": "unit", "raw_sha256": PASS_SHA256, "source": "automatic_receipt", "receipt_relation": "same_commit",
                "counts": {"passed": 2, "failed": 0, "skipped": 0}}
        ])
    );
    for item in mixed["obligations"].as_array().unwrap() {
        assert_eq!(item["input_indices"], json!([0, 1]));
    }
    let mut report = demo.check(&only).report(2);
    assert_eq!(report["execution"]["auto_receipts_enabled"], false);
    assert_eq!(report["inputs"], json!([mixed["inputs"][0]]));
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert_eq!(
        report["counts"],
        json!({"passed": 1, "failed": 0, "skipped": 0})
    );
    assert_eq!(
        gaps(&report),
        [
            owed("PASS", &[]),
            owed("INCOMPLETE", &["missing_required_id unit:demo::deny"]),
        ]
    );
    for item in report["obligations"].as_array().unwrap() {
        assert_eq!(item["input_indices"], json!([0]));
    }
    let text = demo.keelume(&[&["check"][..], &only].concat());
    assert_eq!(text.code, 2);
    assert!(text.stdout.contains(
        "evidence_inputs: current_run=0 imported_report=1 same_commit_receipt=0 other_commit_receipt=0"
    ));

    // The candidate now carries the same receipt in Git instead of only on disk.
    demo.scratch.git(&demo.dir, &["add", ".keelume/evidence"]);
    demo.scratch
        .git(&demo.dir, &["commit", "-qm", "Keep receipt"]);
    let head = ["--head", "HEAD"];
    let commit = demo.scratch.git(&demo.dir, &["rev-parse", "HEAD"]);
    for expected in [&mut mixed, &mut report] {
        expected["comparison"]["head_sha"] = json!(commit.trim());
        expected["comparison"]["head_explicit"] = json!(true);
        expected["comparison"]["receipt_reference_sha"] = json!(commit.trim());
    }
    mixed["inputs"][1]["receipt_relation"] = json!("other_commit");
    let supplied = demo.check(&[&head[..], &only].concat()).report(2);
    assert_eq!(supplied, report);
    let default = demo.check(&[&head[..], &partial].concat()).report(0);
    assert_eq!(default, mixed);
    let name = &receipts(&demo.dir.join(".keelume"))[0];
    let spec = format!("receipt=.keelume/evidence/{name}");
    let explicit = [
        &head[..],
        &only,
        &["--evidence", &spec, "--report-dir", "out/r"],
    ]
    .concat();
    mixed["execution"]["auto_receipts_enabled"] = json!(false);
    mixed["inputs"][1]["source"] = json!("explicit_receipt");
    assert_eq!(demo.check(&explicit).report(0), mixed);
    let md = super::reported(&demo.dir.join("out/r"), "keelume-report.md");
    assert!(md.contains(
        "evidence_inputs: current_run=0 imported_report=1 same_commit_receipt=0 other_commit_receipt=1"
    ));
    assert_eq!(taken(&demo), "emit.py\n");
}

#[test]
fn no_auto_receipts_accepts_explicit_evidence_and_waivers() {
    let demo = Demo::new("explicit-evidence", false, |_| {});
    let only = ["--no-auto-receipts"];
    let full = demo
        .check(&[&only[..], &super::WITH_PASS].concat())
        .report(0);
    assert_eq!(full["counts"]["passed"], 2);
    with_run(&demo, &[]).report(0);
    let empty = demo.check(&only).report(2);
    let waived = Demo::new("waived-no-input", true, |_| {});
    waived.check(&["--run", "--as-of", "2027-02-01"]).report(0);
    let args = [&only[..], &AS_OF, &["--report-dir", "out/r"]].concat();
    let waiver = waived.check(&args).report(0);
    let md = super::reported(&waived.dir.join("out/r"), "keelume-report.md");
    assert!(md.contains(
        "evidence_inputs: current_run=0 imported_report=0 same_commit_receipt=0 other_commit_receipt=0"
    ));
    assert!(md.contains("counts: null"));
    for report in [empty, waiver] {
        assert!(report["counts"].is_null());
        for item in report["obligations"].as_array().unwrap() {
            assert_eq!(item["input_indices"], json!([]));
        }
    }
}

#[test]
fn a_run_leaves_a_receipt_only_without_a_code_on_a_clean_checkout() {
    let demo = Demo::new("receipt-clean", false, |_| {});
    let root = demo.dir.join(".keelume");
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let none = Vec::<String>::new();
    // R2.11: an entry the index hides, an unstaged edit or an untracked file leave the run
    // direct evidence, but no receipt.
    git(&["update-index", "--assume-unchanged", "src/a.rs"]);
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["hidden_index_entry src/a.rs"]);
    assert_eq!(report["obligations"][0]["input_indices"], json!([0]));
    assert_eq!(report["inputs"][0]["source"], "current_run");
    git(&["update-index", "--no-assume-unchanged", "src/a.rs"]);
    assert_eq!(receipts(&root), none);
    write(&demo.dir.join("src/a.rs"), "pub fn a() {}\n");
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    git(&["checkout", "-q", "--", "src/a.rs"]);
    write(&demo.dir.join("src/n.rs"), "pub fn n() {}\n");
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    fs::remove_file(demo.dir.join("src/n.rs")).unwrap();
    assert_eq!(receipts(&root), none);
    assert_eq!(taken(&demo), "emit.py\n".repeat(3));
    // The clean checkout gets one.
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    assert_eq!(receipts(&root).len(), 1);

    // Each `emit.py` committed, so that the checkout is clean: a run that changes the work tree
    // or exits 1 leaves none.
    let commit = |body: &str| {
        reemit(&demo, body);
        git(&["commit", "-q", "-a", "-m", "emit"]);
    };
    commit(&format!("{COPY}open(\"src/n.rs\", \"w\").close()\n"));
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["tree_changed unit"]);
    fs::remove_file(demo.dir.join("src/n.rs")).unwrap();
    commit("sys.exit(1)\n");
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["command_failed unit"]);
    assert_eq!(receipts(&root).len(), 1);

    // R2.9: a failed case is a receipt too, which credits the failure without a run.
    commit("shutil.copy(\"out/fail.xml\", \"out/unit.xml\")\nsys.exit(100)\n");
    let failed = [
        owed("VIOLATION", &["failed_case unit:demo::ok"]),
        owed("PASS", &[]),
    ];
    assert_eq!(gaps(&with_run(&demo, &[]).report(1)), failed);
    let written = receipts(&root);
    assert_eq!(written.len(), 2);
    assert_eq!(gaps(&demo.check(&AS_OF).report(1)), failed);
    let tree = demo.check(&AS_OF).report(1)["tree_sha"].clone();
    let id = receipt_id(&demo, tree.as_str().unwrap(), FAIL_SHA256);
    let text = fs::read_to_string(root.join("evidence").join(format!("{id}.json"))).unwrap();
    let receipt: Value = serde_json::from_str(&text).unwrap();
    let counts = json!({"passed": 1, "failed": 1, "skipped": 0});
    assert_eq!(
        (&receipt["counts"], &receipt["results"][0]["outcome"]),
        (&counts, &json!("fail"))
    );
    assert_eq!(taken(&demo), "emit.py\n".repeat(4));
}

#[test]
fn p12b_a_same_id_receipt_must_agree_with_the_run_before_reuse() {
    let demo = Demo::new("receipt-mismatch", false, |files| {
        files.insert(
            "emit.py",
            emit("shutil.copy('out/fail.xml', 'out/unit.xml')\n"),
        );
    });
    let root = demo.dir.join(".keelume");
    with_run(&demo, &[]).report(1);
    let path = root.join("evidence").join(&receipts(&root)[0]);
    let original = fs::read_to_string(&path).unwrap();
    let mut changed: Value = serde_json::from_str(&original).unwrap();
    changed["results"][0]["outcome"] = json!("pass");
    changed["counts"] = json!({"passed": 2, "failed": 0, "skipped": 0});
    let mut rebound: Value = serde_json::from_str(&original).unwrap();
    rebound["raw_sha256"] = json!(PASS_SHA256);
    for receipt in [changed, rebound] {
        let text = receipt.to_string();
        write(&path, &text);
        let report = with_run(&demo, &[]).report(1);
        assert_eq!(codes(&report, "notices"), ["receipt_mismatch unit"]);
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
        assert_eq!(demo.check(&[]).report(2)["counts"], Value::Null);
    }
    write(&path, &original);
    with_run(&demo, &[]).report(1);
    assert_eq!(demo.check(&[]).report(1)["counts"]["failed"], 1);
}

#[test]
fn p12b_forty_thousand_bare_cases_fit_in_a_reusable_receipt() {
    let demo = Demo::new("receipt-40k", false, |files| {
        edit(INV, "unit:demo::ok", "unit")(files);
        edit(INV, "unit:demo::deny", "unit")(files);
    });
    let mut xml = String::from("<testsuite>");
    for i in 0..40_000 {
        xml.push_str(&format!(r#"<testcase name="c{i}"/>"#));
    }
    xml.push_str("</testsuite>");
    write(&demo.dir.join("out/pass.xml"), &xml);
    let report = with_run(&demo, &[]).report(0);
    assert_eq!(report["notices"], json!([]));
    assert_eq!(demo.check(&[]).report(0)["counts"]["passed"], 40_000);
}
