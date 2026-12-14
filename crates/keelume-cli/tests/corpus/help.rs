//! P01a and P01b exercise the examples printed by the binary in real Git checkouts.

use super::fixture::{Demo, INV, PROJECT, Run, SECRET_CANARY, put};
use super::{files_under, gaps, owed, taken};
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
        ".keelume/evidence/EV-0123456789ab.json",
        ".keelume/.keelume.lock",
    ];
    let mut paths = vec![
        "check-ignore",
        "src/reports/search.py",
        "reports/summary.py",
    ];
    paths.extend(generated);
    let ignored = demo.scratch.git(&demo.dir, &paths);
    assert!(ignored.lines().eq(generated), "{ignored}");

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
        "Without --run, eligible receipts can fill gaps in imports.",
        "A check run now cannot borrow missing cases",
        "A blocked run starts no checks.",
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
}
