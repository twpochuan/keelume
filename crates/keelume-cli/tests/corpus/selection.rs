//! Plan and work package selection, including Git paths under local ignores.

use super::fixture::{AS_OF, CHECK, COPY, Demo, INV, edit, emit, put, status};
use super::planned::*;
use super::{WITH_PASS, codes, receipts, reported, taken, with_run};
use serde_json::{Value, json};
use std::fs;

#[path = "parallel.rs"]
mod parallel;

fn query(demo: &Demo, args: &[&str], exit: i32) -> Value {
    let index = demo.dir.join(".git/index");
    let before = fs::read(&index).unwrap();
    let result = demo.keelume(&[args, &["--format", "json"]].concat());
    assert_eq!(fs::read(index).unwrap(), before);
    result.report(exit)
}

#[test]
fn selection_distinguishes_a_done_wp_from_its_plan() {
    let demo = setup("selection-done", edit(WP, "active", "done"));
    let plan = ["--plan", "PLAN-001"];
    let wp = ["--wp", "WP-001"];
    let both = [plan, wp].concat();
    // All four judgments have identical obligations but different selection metadata.
    let mut expected = demo.check(&[&AS_OF[..], &WITH_PASS].concat()).report(0);
    for (selectors, mode, ids) in [
        (&[][..], "default", r#"["PLAN-001"]"#),
        (&plan, "explicit", r#"["PLAN-001"]"#),
        (&both, "explicit", r#"["PLAN-001","WP-001"]"#),
        (&wp, "explicit", r#"["WP-001"]"#),
    ] {
        let args = [&CHECK[..3], &AS_OF, &WITH_PASS, selectors].concat();
        let text = demo.keelume(&[&args[..], &["--report-dir", "out/r"]].concat());
        let md = demo.keelume(&[&args[..], &["--format", "markdown"]].concat());
        assert_eq!((text.code, md.code), (0, 0));
        let dir = demo.dir.join("out/r");
        assert_eq!(reported(&dir, "keelume-report.md"), md.stdout);
        let targets: Value = serde_json::from_str(ids).unwrap();
        expected["selection"] = json!({"mode": mode, "targets": targets});
        let run = demo.check(&[&AS_OF[..], &WITH_PASS, selectors].concat());
        assert_eq!(run.report(0), expected);
        assert_eq!(reported(&dir, "keelume-report.json"), run.stdout);
        for (report, line) in [
            (&text.stdout, format!("selection: {mode} {ids}")),
            (&md.stdout, format!("- selection: {mode} `{ids}`")),
        ] {
            assert_eq!(report.matches("selection: ").count(), 1, "{report}");
            assert!(report.contains(&format!(
                "other_commit_receipt=0\n{line}\n\nschema_version: 2\n"
            )));
        }
    }
}

#[test]
fn selection_lists_implicit_and_repeated_packages_once_in_id_order() {
    let demo = setup("selection-order", second_wp);
    pass_review(&demo, "WP-002");
    let plan = ["--plan", "PLAN-001"];
    let repeated = ["--wp", "WP-002", "--wp", "WP-001", "--wp", "WP-002"];
    let combined = [&repeated[..], &plan].concat();
    for selectors in [&plan[..], &combined] {
        let run = demo.keelume(&[&CHECK[..3], &WITH_PASS, selectors].concat());
        assert_eq!(run.code, 0, "{run:?}");
        let report = demo.check(&[&WITH_PASS[..], selectors].concat()).report(0);
        assert_eq!(
            report["selection"],
            json!({"mode": "explicit", "targets": ["PLAN-001", "WP-001", "WP-002"]})
        );
        let expected = r#"selection: explicit ["PLAN-001","WP-001","WP-002"]"#;
        assert!(run.stdout.lines().any(|line| line == expected), "{run:?}");
    }
}

#[test]
fn selection_shows_an_empty_set_only_when_work_exists() {
    let done = setup("selection-empty", |files| {
        edit(PLAN, "active", "done")(files);
        edit(WP, "active", "done")(files);
    });
    let inv = Demo::new("selection-inv", false, |_| {});
    let observed = Demo::new("selection-observed", false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
    });
    for demo in [&done, &inv] {
        let report = demo.check(&WITH_PASS).report(0);
        assert_eq!(
            report["selection"],
            json!({"mode": "default", "targets": []})
        );
    }
    let unconfigured = with_run(&observed, &["--allow-unconfigured"]).report(0);
    assert_eq!(unconfigured.get("selection"), Some(&Value::Null));
    assert_eq!(unconfigured["comparison"]["base_policy_present"], false);
    assert_eq!(
        unconfigured["execution"],
        json!({"run": "unconfigured", "auto_receipts_enabled": true, "checks": []})
    );
    for (format, empty) in [
        ("text", "selection: default []"),
        ("markdown", "- selection: default `[]`"),
    ] {
        let args = ["check", "--format", format];
        let configured = [&args[..], &WITH_PASS].concat();
        let run = done.keelume(&configured);
        assert_eq!(run.code, 0, "{run:?}");
        assert!(run.stdout.lines().any(|line| line == empty), "{run:?}");
        for run in [
            inv.keelume(&configured),
            observed.keelume(&[&args[..], &["--allow-unconfigured"]].concat()),
        ] {
            assert_eq!(run.code, 0, "{run:?}");
            assert!(!run.stdout.contains("selection:"));
        }
    }
}

fn prerequisite(id: &str, state: &str, dependencies: &[&str]) -> String {
    WP_TEXT
        .replace("WP-001", id)
        .replace("active", state)
        .replace("depends_on = []", &format!("depends_on = {dependencies:?}"))
        .replace("[\"REQ-01\"]", "[]")
        .replace("\"src\"", "\"docs\"")
}

#[test]
fn p17_unfinished_prerequisite_after_reopening_preserves_selection() {
    let c = ".keelume/work/WP-C.toml";
    let a = ["--wp", "WP-A"];
    let supplied = [&WITH_PASS[..], &a].concat();
    let plan = ["--plan", "PLAN-001"];
    let demo = unreviewed("p17-reopen", |files| {
        files.remove(WP);
        let owner = WP_TEXT
            .replace("WP-001", "WP-A")
            .replace("depends_on = []", "depends_on = [\"WP-B\"]");
        files.insert(".keelume/work/WP-A.toml", owner);
        files.insert(
            ".keelume/work/WP-B.toml",
            prerequisite("WP-B", "done", &["WP-C"]),
        );
        files.insert(c, prerequisite("WP-C", "done", &[]));
    });
    pass_review(&demo, "PLAN-001");
    pass_review(&demo, "WP-A");
    rebase_demo(&demo);
    assert!(codes(&demo.check(&supplied).report(0), "notices").is_empty());

    let reopened = prerequisite("WP-C", "active", &[]).replace("revision = 1", "revision = 2");
    put(&demo, c, &reopened);
    decide(&demo, "amend", "WP-C", &[]);
    pass_review(&demo, "WP-C");
    commit(&demo);
    let run = with_run(&demo, &a).report(0);
    assert_eq!(taken(&demo), "emit.py\n");
    let edge = ["unfinished_prerequisite WP-B -> WP-C"];
    assert_eq!(codes(&run, "notices"), edge);
    for selection in [&[][..], &plan] {
        let report = demo.check(selection).report(0);
        assert_eq!(codes(&report, "notices"), edge);
        assert_eq!(report["obligations"], run["obligations"]);
    }
    let compact = status(&demo, &["--compact", "--format", "json"]).report(0);
    assert_eq!(compact["pending_count"], 0);

    pass_review(&demo, "WP-B");
    let explicit = demo
        .check(&[&plan[..], &["--wp", "WP-B"]].concat())
        .report(1);
    assert_eq!(codes(&explicit, "findings"), ["unmet_dependency WP-B"]);
    assert!(codes(&explicit, "notices").is_empty());
    put(&demo, "docs/b", "Only B and C cover this path.");
    let narrow = demo.check(&supplied).report(1);
    assert_eq!(codes(&narrow, "findings"), ["out_of_scope docs/b"]);
    assert_eq!(codes(&narrow, "notices"), edge);
}

#[test]
fn p17_unfinished_prerequisite_follows_done_owners_and_stops_at_the_first_break() {
    let demo = unreviewed("p17-diamond", |files| {
        edit(WP, "active", "done")(files);
        edit(WP, "depends_on = []", "depends_on = [\"WP-L\", \"WP-R\"]")(files);
    });
    let add = |id: &str, state, deps| {
        put(
            &demo,
            &format!(".keelume/work/{id}.toml"),
            &prerequisite(id, state, deps),
        );
    };
    add("WP-L", "done", &["WP-B"]);
    add("WP-R", "done", &["WP-B"]);
    add("WP-B", "done", &["WP-E", "WP-C"]);
    add("WP-C", "withdrawn", &["WP-D"]);
    add("WP-D", "done", &["WP-E"]);
    add("WP-E", "withdrawn", &[]);

    let other = PLAN_TEXT
        .replace("PLAN-001", "PLAN-other")
        .replace("REQ-01", "REQ-other");
    put(&demo, ".keelume/plans/PLAN-other.toml", &other);
    let owner = prerequisite("WP-X", "done", &["WP-Y"])
        .replace("PLAN-001", "PLAN-other")
        .replace("owns = []", "owns = [\"REQ-other\"]");
    put(&demo, ".keelume/work/WP-X.toml", &owner);
    add("WP-Y", "withdrawn", &[]);
    rebase_demo(&demo);
    pass_review(&demo, "PLAN-001");
    assert_eq!(
        codes(
            &demo
                .check(&[&WITH_PASS[..], &["--plan", "PLAN-001"]].concat())
                .report(0),
            "notices"
        ),
        [
            "unfinished_prerequisite WP-B -> WP-C",
            "unfinished_prerequisite WP-B -> WP-E"
        ]
    );
    pass_review(&demo, "PLAN-other");
    assert_eq!(
        codes(
            &demo
                .check(&[&WITH_PASS[..], &["--plan", "PLAN-other"]].concat())
                .report(0),
            "notices"
        ),
        ["unfinished_prerequisite WP-X -> WP-Y"]
    );
}

#[test]
fn an_empty_plan_reports_empty_selection_without_changing_review_outcomes() {
    let demo = Demo::new("empty-plan", false, |files| {
        files.remove(INV);
        let header = PLAN_TEXT.split_once("[[requirements]]").unwrap().0;
        files.insert(PLAN, format!("{header}requirements = []\n"));
    });
    let pending = demo.check(&[]).report(2);
    assert_eq!(
        codes(&pending, "findings"),
        ["missing_seat PLAN-001/review"]
    );
    pass_review(&demo, "PLAN-001");
    let reviewed = with_run(&demo, &["--plan", "PLAN-001"]).report(0);
    assert_eq!(reviewed["verdict"], "PASS");
    assert_eq!(reviewed["obligations"], json!([]));
    assert_eq!(reviewed["execution"]["run"], "no_checks");
    assert_eq!(taken(&demo), "");
    assert_eq!(
        query(&demo, &["status", "--compact"], 0)["pending_count"],
        0
    );
    let counts = query(&demo, &["status", "--compact", "--coverage"], 0);
    assert_eq!(counts["pending_count"], 0);
    assert_eq!(
        counts["coverage"],
        json!({"total":0,"verified":0,"waived":0,"unresolved":0})
    );
    assert_eq!(codes(&reviewed, "notices"), ["empty_selection demo"]);
    assert_eq!(pending["notices"], reviewed["notices"]);
}

#[test]
fn a_wp_owning_nothing_reports_empty_selection_only_when_checked_alone() {
    let demo = setup("empty-wp", |files| {
        files.remove(INV);
        files.insert(SECOND_WP, WP_TEXT.replace("WP-001", "WP-002"));
        edit(SECOND_WP, r#"["REQ-01"]"#, "[]")(files);
    });
    pass_review(&demo, "WP-002");
    let whole = demo
        .check(&["--plan", "PLAN-001", "--wp", "WP-002"])
        .report(2);
    assert_eq!(whole["obligations"][0]["id"], "REQ-01/api");
    assert_eq!(whole["obligations"][0]["missing"][0]["code"], "no_evidence");
    assert_eq!(whole["notices"], json!([]));
    let alone = with_run(&demo, &["--wp", "WP-002"]).report(0);
    assert_eq!(alone["verdict"], "PASS");
    assert_eq!(alone["obligations"], json!([]));
    assert_eq!(taken(&demo), "");
    assert_eq!(codes(&alone, "notices"), ["empty_selection demo"]);
}

#[test]
fn no_active_commitments_does_not_also_report_empty_selection() {
    let demo = Demo::new("no-active", false, |files| {
        files.remove(INV);
    });
    let report = demo.check(&[]).report(2);
    assert_eq!(codes(&report, "findings"), ["no_active_commitments demo"]);
    assert_eq!(report["notices"], json!([]));
}

#[test]
fn p34f_historical_requirements_do_not_replace_active_commitments() {
    let wp = ["--wp", "WP-001"];
    let both = ["--plan", "PLAN-001", "--wp", "WP-001"];
    let all = ["--all-plans", "--wp", "WP-001"];
    for (plan, owner) in [("active", "done"), ("done", "done"), ("done", "active")] {
        let demo = setup(&format!("p34f-{plan}-{owner}"), |files| {
            files.remove(INV);
            edit(PLAN, "active", plan)(files);
            edit(WP, "active", owner)(files);
        });
        let exit = if plan == "active" { 0 } else { 2 };
        let run = with_run(&demo, &all).report(exit);
        assert_eq!(taken(&demo), "emit.py\n");
        assert_eq!(run["obligations"][0]["id"], "REQ-01/api");
        assert_eq!(run["obligations"][0]["verdict"], "PASS");
        assert_eq!(codes(&run, "notices"), ["all_plans demo"]);
        let findings = codes(&run, "findings");
        if plan == "active" {
            assert!(findings.is_empty());
        } else {
            assert_eq!(findings, ["no_active_commitments demo"]);
        }
        for selector in [&wp[..], &both] {
            let read = demo.check(selector).report(exit);
            assert_eq!(read["inputs"][0]["source"], "automatic_receipt");
            assert_eq!(codes(&read, "findings"), findings);
            assert_eq!(read["obligations"], run["obligations"]);
        }
        if owner == "active" {
            let pending = query(&demo, &["status", "--compact", "--coverage"], 0);
            assert_eq!(pending["pending_count"], 1);
            assert_eq!(pending["blockers"], json!(["demo"]));
            assert_eq!(
                pending["coverage"],
                json!({"total":1,"verified":1,"waived":0,"unresolved":0})
            );
        }
    }
}

#[test]
fn p18_a_new_module_cannot_give_the_original_tree_a_passing_receipt() {
    let demo = setup("p18-module", |files| {
        files.remove(INV);
        files.insert("src/lib/existing", "tracked\n".into());
        edit(WP, "[\"src\"]", "[\"src/lib\"]")(files);
        let test = "from pathlib import Path\nif not Path('src/lib/new.py').is_file():\n    sys.argv.append('fail')\n";
        files.insert("emit.py", emit(&format!("{test}{COPY}")));
    });
    let run = ["check", "--run"];
    let root = demo.dir.join(".keelume");
    let broken = query(&demo, &run, 1);
    let failed = receipts(&root);
    assert_eq!(failed.len(), 1);
    assert_eq!(broken["counts"]["failed"], 1);

    // Git remembers src/lib on a case-insensitive volume, even after a directory rename.
    let src = demo.dir.join("src");
    let rename = |from: &str, to: &str| {
        fs::rename(src.join(from), src.join("temporary")).unwrap();
        fs::rename(src.join("temporary"), src.join(to)).unwrap();
    };
    let alias = fs::metadata(src.join("Lib/existing")).is_ok();
    if alias {
        rename("lib", "Lib");
    }
    put(&demo, "src/lib/new.py", "value = 42\n");
    let visible = query(&demo, &run, 2);
    assert_ne!(visible["tree_sha"], broken["tree_sha"]);
    put(&demo, ".keelume-local.toml", "ignore = [\"src\"]\n");
    let ignored = query(&demo, &run, 2);
    assert_eq!(ignored["tree_sha"], visible["tree_sha"]);
    assert_eq!(ignored["counts"]["passed"], 2);
    assert_eq!(codes(&ignored, "findings"), ["stale_review WP-001/review"]);
    assert_eq!(receipts(&root), failed);
    assert!(query(&demo, &["check"], 2)["counts"].is_null());

    demo.scratch.git(&demo.dir, &["add", "src"]);
    let staged = query(&demo, &run, 2);
    assert_eq!(staged["tree_sha"], visible["tree_sha"]);
    assert_eq!(codes(&staged, "findings"), ["stale_review WP-001/review"]);
    assert_eq!(receipts(&root), failed);
    demo.scratch.git(&demo.dir, &["restore", "--staged", "src"]);
    fs::remove_file(src.join("lib/new.py")).unwrap();
    fs::remove_file(demo.dir.join(".keelume-local.toml")).unwrap();
    if alias {
        rename("Lib", "lib");
    }
    let reused = query(&demo, &["check"], 1);
    assert_eq!(reused["tree_sha"], broken["tree_sha"]);
    assert_eq!(reused["counts"]["failed"], 1);
    let compact = query(&demo, &["status", "--compact"], 0);
    assert_eq!(compact["pending_count"], 1);
    assert_eq!(query(&demo, &run, 1)["counts"], reused["counts"]);
}

#[test]
fn p18_only_exact_indexed_components_can_override_an_ignore() {
    let demo = setup("p18-siblings", |files| {
        second_wp(files);
        files.insert("src/lib/existing", "tracked\n".into());
        edit(WP, "[\"src\"]", "[\"src/lib\"]")(files);
        files
            .get_mut(".gitignore")
            .unwrap()
            .push_str("src/lib/cache\n");
    });
    super::planned::pass_review(&demo, "WP-002");
    let run = ["check", "--run"];
    let before = query(&demo, &run, 0);
    put(
        &demo,
        ".keelume-local.toml",
        "ignore = [\"src\", \"docs\"]\n",
    );
    put(&demo, "src/lib/cache", "ignored by Git");
    put(&demo, "src/lib-old/new", "different component");
    if fs::metadata(demo.dir.join("src/Lib/existing")).is_err() {
        put(&demo, "src/Lib/new", "different case");
    }
    let kept = query(&demo, &["check"], 0);
    assert_eq!(kept["tree_sha"], before["tree_sha"]);
    demo.scratch.git(&demo.dir, &["add", "src/lib-old/new"]);
    let staged = query(&demo, &["check"], 2);
    assert_ne!(staged["tree_sha"], before["tree_sha"]);
    assert_eq!(codes(&staged, "findings"), ["out_of_scope src/lib-old/new"]);
}
