//! Exercise offline help and its examples in real Git checkouts.

use super::fixture::{AS_OF, Demo, INV, PROJECT, Run, SECRET_CANARY, emit, put, status};
use super::planned::{planned, second_wp, setup};
use super::{codes, files_under, gaps, owed, reported, taken};
use serde_json::{Value, json};
use std::fs;

fn page(run: Run) -> String {
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    run.stdout
}

#[test]
fn p01a_help_ignores_records_and_leaves_the_checkout_untouched() {
    let demo = Demo::new("p01a", false, |_| {});
    let scratch = &demo.scratch;
    // emit.py records check launches in out/runs. Git records its own launches here.
    let trace = scratch.0.join("git-trace");
    let root = scratch.0.join(SECRET_CANARY);
    let env = [
        ("GIT_TRACE", trace.as_path()),
        ("KEELUME_DIR", root.as_path()),
    ];
    let snapshot = || {
        files_under(&scratch.0)
            .into_iter()
            .map(|path| (fs::read(&path).unwrap(), path))
            .collect::<Vec<_>>()
    };
    let before = snapshot();
    let commands = [
        "", "init", "status", "check", "impact", "decide", "review", "doctor",
    ];
    let pages = commands.map(|command| {
        let args = command
            .split_whitespace()
            .chain(["--help"])
            .collect::<Vec<_>>();
        let expected = page(scratch.keelume(&demo.dir, &args, &env[..1]));
        (args, expected)
    });
    assert_eq!(snapshot(), before);

    put(&demo, INV, SECRET_CANARY);
    let before = snapshot();
    for (mut args, expected) in pages {
        assert_eq!(page(scratch.keelume(&demo.dir, &args, &env[..1])), expected);
        *args.last_mut().unwrap() = "-h";
        assert_eq!(page(scratch.keelume(&demo.dir, &args, &env)), expected);
    }
    assert_eq!(snapshot(), before);
}

fn example<'a>(help: &'a str, start: &str) -> Vec<&'a str> {
    help.lines()
        .filter_map(|line| line.trim().strip_prefix("keelume "))
        .find(|args| args.starts_with(start))
        .expect("check help includes the example")
        .split_whitespace()
        .collect()
}

#[test]
fn p01b_init_example_requires_the_named_case() {
    let demo = Demo::new("p01b-init", false, |files| files.clear());
    let init = page(demo.keelume(&["init", "--help"]));
    let (_, body) = init
        .split_once("Append to .keelume/keelume.toml\n")
        .unwrap();
    let (policy, body) = body
        .split_once("\nCreate .keelume/invariants/INV-search.toml\n")
        .unwrap();
    let (inv, body) = body.split_once("\nExample .gitignore entries\n").unwrap();
    let (ignores, _) = body.trim_start().split_once("\n\n").unwrap();

    assert_eq!(demo.keelume(&["init", "--in-repo"]).code, 0);
    let original = fs::read_to_string(demo.dir.join(PROJECT)).unwrap();
    put(&demo, PROJECT, &(original + policy));
    put(&demo, ".keelume/invariants/INV-search.toml", inv);
    put(&demo, ".gitignore", ignores);
    let config: Value = toml::from_str(policy).unwrap();
    assert_eq!(
        config["checks"]["unit"],
        json!({
            "command": ["python3", "-m", "pytest", "--junitxml=reports/tests.xml"],
            "format": "junit", "output": "reports/tests.xml"
        })
    );
    let generated = [
        "reports/tests.xml",
        "__pycache__/code.pyc",
        ".pytest_cache/log",
        ".keelume-local.toml",
        ".keelume/evidence/EV-0123456789ab.json",
        ".keelume/.keelume.lock",
    ];
    let mut paths = vec![
        "check-ignore",
        "src/reports/search.py",
        "src/reports/tests.xml",
        "src/.keelume-local.toml",
        "src/.keelume/evidence/EV-0123456789ab.json",
        "reports/summary.py",
    ];
    paths.extend(generated);
    let ignored = demo.scratch.git(&demo.dir, &paths);
    assert!(ignored.lines().eq(generated), "{ignored}");
    assert!(init.contains("Keep .keelume-local.toml untracked"));

    let check = page(demo.keelume(&["check", "--help"]));
    let import = example(&check, "check --no-auto-receipts ");
    for (case, code) in [
        ("test_case_insensitive", 0),
        ("test_absent", 2),
        ("test_case_insensitive", 0),
    ] {
        let xml =
            format!(r#"<testsuite><testcase classname="test_search" name="{case}"/></testsuite>"#);
        put(&demo, "reports/tests.xml", &xml);
        let run = demo.keelume(&import);
        assert_eq!((run.code, run.stderr.as_str()), (code, ""), "{run:?}");
        assert!(run.stdout.contains("current_run=0 imported_report=1"));
        if code == 0 {
            assert!(run.stdout.contains("verdict: PASS\n"));
        } else {
            assert!(run.stdout.contains("verdict: INCOMPLETE\n"));
            assert!(run.stdout.contains("missing_required_id"));
            assert!(run.stdout.contains("unit:test_case_insensitive"));
        }
    }
}

#[test]
fn p01b_check_defaults_and_committed_example_match_the_report() {
    let demo = Demo::new("p01b-check", false, |_| {});
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    git(&["checkout", "-q", "-b", "topic"]);
    git(&["branch", "-f", "main", "B"]);
    let main = git(&["rev-parse", "main"]);
    let head = git(&["rev-parse", "HEAD"]);
    assert_ne!(main, head);

    let help = page(demo.keelume(&["check", "--help"]));
    let text = help.split_whitespace().collect::<Vec<_>>().join(" ");
    for fact in [
        "--base REF Baseline commit. Default HEAD.",
        "--head REF|WORKTREE Candidate. Default WORKTREE.",
        "The default selection includes active Plans and WPs.",
        "Requires a policy and at least one --wp. Excludes --plan.",
        "Keelume does not search other branches.",
        "unselected_overlap (exit 2). This alone allows checks to run.",
        "A change outside all named WPs gives out_of_scope and blocks --run.",
        "in-repo policy and automatic receipts come from that commit",
        "External governance reads both from disk, even with --head HEAD.",
        "--no-auto-receipts flag leaves governance changes visible.",
        "Compare one receipt without adding evidence.",
        "needs a policy and excludes --run and --report-dir",
        "A suffix says nothing about impact.",
        "Keep the agreed base and head for acceptance.",
        "Use any alternate comparison for diagnosis only.",
        "Without --run, eligible receipts can fill gaps in imports.",
        "A check run now cannot borrow missing cases",
        "A blocked run starts no checks.",
        "selection.targets",
        "out_of_scope",
        "allowed_paths",
        "stale_review",
        "Tests can read ignored inputs",
        "Linked worktrees share Git's info/exclude",
        "tree_changed",
        "a fresh directory outside the worktree",
        "On exit 3, an earlier PASS may still be on disk",
        "2 INCOMPLETE or CONFLICT. Known violations may also be present.",
    ] {
        assert!(text.contains(fact), "missing from check help: {fact}");
    }

    let branch = demo.keelume(&example(&help, "check --base main "));
    assert_eq!((branch.code, branch.stderr.as_str()), (0, ""), "{branch:?}");
    let expected = format!(
        "comparison: {} -> {}\nverdict: PASS\n",
        main.trim(),
        head.trim()
    );
    assert!(branch.stdout.starts_with(&expected));
    assert_eq!(taken(&demo), "emit.py\n");

    let name = &super::receipts(&demo.dir.join(".keelume"))[0];
    let receipt = demo.dir.join(".keelume/evidence").join(name);
    fs::copy(receipt, demo.dir.join("../receipt.json")).unwrap();
    let explain = example(&help, "check --explain-receipt ");
    let run = demo.keelume(&explain);
    assert_eq!(run.code, 2);
    assert!(run.stdout.contains("verdict: INCOMPLETE"));
    assert!(run.stdout.contains(r#""identity_mismatches":[]"#));
    let before = files_under(&demo.dir.join("out"));
    for extra in [&["--run"][..], &["--report-dir", "out/report"]] {
        demo.keelume(&[&explain[..], extra].concat()).config_error();
    }
    assert_eq!(taken(&demo), "");
    assert_eq!(files_under(&demo.dir.join("out")), before);

    // A partial import can pass on the strength of the committed run's receipt.
    put(
        &demo,
        "out/partial.xml",
        r#"<testsuite><testcase name="demo::ok"/></testsuite>"#,
    );
    let args = [
        "check",
        "--format",
        "json",
        "--evidence",
        "unit=out/partial.xml",
    ];
    let reused = demo.keelume(&args).report(0);
    assert_eq!(reused["schema_version"], 2);
    assert_eq!(reused["comparison"]["base_sha"], head.trim());
    assert_eq!(reused["comparison"]["head_sha"], Value::Null);
    assert_eq!(reused["execution"]["run"], "not_requested");
    assert_eq!(reused["execution"]["auto_receipts_enabled"], true);
    let alone = demo
        .keelume(&[&args[..], &["--no-auto-receipts"]].concat())
        .report(2);
    assert_eq!(
        gaps(&alone)[1],
        owed("INCOMPLETE", &["missing_required_id unit:demo::deny"])
    );

    let parallel = setup("p01b-parallel", second_wp);
    let git = |args: &[&str]| parallel.scratch.git(&parallel.dir, args);
    git(&["checkout", "-q", "-b", "topic"]);
    git(&["branch", "-f", "main", "B"]);
    let args = example(&help, "check --base main --head HEAD --all-plans ");
    let result = page(parallel.keelume(&args));
    assert!(result.contains("verdict: PASS"));
    assert!(result.contains(r#"omitted_active_wp: ["WP-002"]"#));
    assert!(result.contains("REQ-02/api"));
    assert_eq!(taken(&parallel), "emit.py\n");
    let conflict = [&args[..], &["--plan", "PLAN-001"]].concat();
    assert_eq!(
        parallel.keelume(&conflict).config_error(),
        "invalid arguments; see 'keelume --help'"
    );
    assert_eq!(taken(&parallel), "");
}

#[test]
fn p01c_status_distinguishes_zero_pending_from_test_coverage() {
    let demo = Demo::new("p01c-status", true, |_| {});
    let help = page(demo.keelume(&["status", "-h"]));
    assert!(help.contains("Requires --compact."));
    assert!(help.contains("no obligations or only waived ones"));
    assert!(help.contains("check --format json"));
    let compact = status(&demo, &["--compact", "--format", "json"]).report(0);
    assert_eq!(compact["pending_count"], 0);
    let report = demo.check(&[&AS_OF[..], &["--run"]].concat()).report(0);
    assert_eq!(report["execution"]["run"], "no_checks");
    assert_eq!(report["obligations"][0]["input_indices"], json!([]));
    assert_eq!(taken(&demo), "");
}

#[test]
fn p01c_ignored_cache_leaves_the_neighboring_input_visible() {
    let demo = setup("p01c-tool", |files| {
        files
            .get_mut(".gitignore")
            .unwrap()
            .push_str("/.example-tool/cache/\n");
        files.insert(
            "emit.py",
            emit(
                r#"from pathlib import Path
config = Path(".example-tool/config.toml")
enabled = not config.exists() or config.read_text().strip() != "enabled = false"
shutil.copy("out/pass.xml" if enabled else "out/fail.xml", "out/unit.xml")
"#,
            ),
        );
    });
    let clean = demo.check(&["--run"]).report(0);
    put(&demo, ".example-tool/cache/state", "generated");
    let cached = demo.check(&[]).report(0);
    assert_eq!(cached["tree_sha"], clean["tree_sha"]);
    assert_eq!(cached["inputs"][0]["source"], "automatic_receipt");
    assert_eq!(taken(&demo), "emit.py\n");

    put(&demo, ".example-tool/config.toml", "enabled = false");
    let blocked = demo.check(&["--run"]).report(2);
    assert_eq!(blocked["execution"]["run"], "blocked");
    assert_eq!(
        codes(&blocked, "findings"),
        ["out_of_scope .example-tool/config.toml"]
    );
    assert_eq!(taken(&demo), "");

    // Hiding an input from the snapshot does not hide it from the test process.
    put(
        &demo,
        ".keelume-local.toml",
        "ignore = [\".example-tool/config.toml\"]\n",
    );
    let hidden = demo.check(&[]).report(0);
    assert_eq!(hidden["tree_sha"], clean["tree_sha"]);
    assert_eq!(hidden["inputs"], cached["inputs"]);
    assert_eq!(taken(&demo), "");

    let fresh = demo
        .check(&["--head", "HEAD", "--run", "--no-auto-receipts"])
        .report(1);
    assert_eq!(fresh["tree_sha"], clean["tree_sha"]);
    assert_eq!(fresh["inputs"][0]["source"], "current_run");
    assert_eq!(fresh["counts"]["failed"], 1);
}

#[test]
fn p01c_visible_reports_can_block_the_next_run() {
    let demo = planned("p01c-reports");
    for dir in ["../first", "../second", "delivery"] {
        let run = demo.check(&["--run", "--report-dir", dir]);
        assert_eq!(run.report(0)["execution"]["run"], "attempted");
        assert_eq!(
            reported(&demo.dir.join(dir), "keelume-report.json"),
            run.stdout
        );
        assert_eq!(taken(&demo), "emit.py\n");
    }
    let next = demo.check(&["--run"]).report(2);
    assert_eq!(next["execution"]["run"], "blocked");
    assert_eq!(
        codes(&next, "findings"),
        [
            "out_of_scope delivery/keelume-report.json",
            "out_of_scope delivery/keelume-report.md",
        ]
    );
    assert_eq!(taken(&demo), "");
}

#[test]
fn p13d_a_product_commit_pins_only_in_repo_policy_and_automatic_receipts() {
    use super::checks::external_root;
    use super::fixture::write;
    use super::receipts;

    let demo = Demo::new("p13d-roots", false, |_| {});
    let local = demo.dir.join(".keelume");
    let outside = external_root(&demo);
    let flags = ["--governance-dir", outside.to_str().unwrap()];
    let pinned = ["--head", "HEAD"];
    for (root, options) in [(&local, &[][..]), (&outside, &flags)] {
        let external = !options.is_empty();
        let check = |more: &[&str]| demo.check(&[&AS_OF[..], &pinned, options, more].concat());
        let fresh = check(&["--run"]).report(0);
        assert_eq!(fresh["inputs"][0]["source"], "current_run");
        let [name] = &receipts(root)[..] else {
            panic!("one receipt");
        };
        let id = name.strip_suffix(".json").unwrap();
        let receipt = root.join("evidence").join(name);
        let lookup = check(&[]).report(if external { 0 } else { 2 });
        let strict = check(&["--no-auto-receipts"]).report(2);
        assert_eq!(strict["inputs"], json!([]));
        assert_eq!(strict["governance_changes"], lookup["governance_changes"]);
        if external {
            assert_eq!(lookup["inputs"][0]["source"], "automatic_receipt");
            assert_eq!(
                lookup["governance_changes"],
                json!([{"id": id, "change": "added"}])
            );
        } else {
            assert_eq!(lookup["inputs"], json!([]));
            assert_eq!(lookup["governance_changes"], json!([]));
        }
        let file = format!("receipt={}", receipt.display());
        let explicit = check(&["--no-auto-receipts", "--evidence", &file]).report(0);
        assert_eq!(explicit["inputs"][0]["source"], "explicit_receipt");
        assert_eq!(explicit["inputs"][0]["receipt_relation"], "same_commit");

        let inv = root.join("invariants/INV-001.toml");
        let text = fs::read_to_string(&inv).unwrap();
        write(&inv, &text.replace("revision = 1", "revision = 2"));
        let edited = check(&[]).report(if external { 1 } else { 2 });
        if external {
            assert_ne!(edited["policy_digest"], lookup["policy_digest"]);
            assert_eq!(codes(&edited, "findings"), ["unauthorized_change INV-001"]);
        } else {
            assert_eq!(edited, lookup);
        }
    }
    demo.scratch.git(&demo.dir, &["add", ".keelume/evidence"]);
    demo.scratch
        .git(&demo.dir, &["commit", "-qm", "Keep only the receipt"]);
    let committed = demo.check(&pinned).report(0);
    assert_eq!(committed["inputs"][0]["source"], "automatic_receipt");
    assert_eq!(committed["inputs"][0]["receipt_relation"], "other_commit");
    let strict = demo
        .check(&["--head", "HEAD", "--no-auto-receipts"])
        .report(2);
    assert_eq!(strict["inputs"], json!([]));
    assert_eq!(
        strict["governance_changes"],
        committed["governance_changes"]
    );
    assert_eq!(taken(&demo), "emit.py\nemit.py\n");
}
