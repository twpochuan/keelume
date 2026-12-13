//! P09 and P17-18 use the same selection for judgments, evidence and work tree snapshots.

use super::fixture::{COPY, Demo, INV, edit, emit, junit, put, status};
use super::planned::*;
use super::{WITH_PASS, codes, gaps, owed, receipts, taken, with_run};
use serde_json::Value;
use std::fs;

const SELECTED: [&str; 2] = ["--wp", "WP-001"];
const WHOLE: [&str; 2] = ["--plan", "PLAN-001"];

fn check(demo: &Demo, selection: &[&str], code: i32) -> Value {
    demo.check(&[&WITH_PASS[..], selection].concat())
        .report(code)
}

fn contains(report: &Value, code: &str) {
    let items = &report["findings"];
    assert!(
        items.as_array().unwrap().iter().any(|f| f["code"] == code),
        "missing {code} among {items}"
    );
}

#[test]
fn p09_only_seats_outstanding_points_to_review_regardless_of_role() {
    let demo = setup(
        "p09-seats",
        edit(WP, "risk_tags = []", "risk_tags = [\"authority\"]"),
    );
    let next = |role| status(&demo, &["--compact", "--format", "json", "--role", role]).report(0);
    assert_eq!(next("verifier")["next"], "check");
    let report = with_run(&demo, &[]).report(2);
    contains(&report, "missing_seat");
    assert_eq!(report["counts"]["passed"], 2);
    for role in ["maker", "verifier", "owner"] {
        let compact = next(role);
        assert_eq!(compact["next"], "review");
        assert_eq!(compact["pending_count"], 1);
    }
    // A stale seat is also actionable, but a pending authorization wins.
    put(&demo, WP, &WP_TEXT.replace("revision = 1", "revision = 2"));
    assert_eq!(next("maker")["next"], "decide");
    decide(&demo, "amend", "WP-001", &[]);
    assert_eq!(next("maker")["next"], "review");
}

#[test]
fn p17_selected_plans_and_work_packages_form_a_union_and_execute_one_check() {
    let demo = planned("p17-union");
    for selection in [&[][..], &WHOLE, &SELECTED] {
        let report = check(&demo, selection, 0);
        let items = report["obligations"].as_array().unwrap();
        let ids: Vec<_> = items.iter().map(|o| o["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["INV-001/api", "INV-001/worker", "REQ-01/api"]);
        assert!(items.iter().all(|o| o["verdict"] == "PASS"));
    }
    let selection = [&WHOLE[..], &SELECTED, &SELECTED].concat();
    let run = with_run(&demo, &selection).report(0);
    assert_eq!(run["obligations"].as_array().unwrap().len(), 3);
    assert_eq!(run["counts"]["passed"], 2);
    assert_eq!(taken(&demo), "emit.py\n");
    assert_eq!(
        demo.check(&SELECTED).report(0)["obligations"],
        run["obligations"]
    );
    for unknown in [["--plan", "PLAN-999"], ["--wp", "WP-404"]] {
        with_run(&demo, &unknown).config_error();
        assert_eq!(taken(&demo), "");
    }
}

#[test]
fn p17_a_plan_is_sufficient_and_both_sides_must_pass() {
    let demo = setup("p17-plan-only", |files| {
        files.remove(INV);
    });
    let report = with_run(&demo, &[]).report(0);
    assert_eq!(taken(&demo), "emit.py\n");
    assert_eq!(report["obligations"].as_array().unwrap().len(), 1);
    let xml = junit("").replace(
        r#"<testcase name="deny" classname="demo"/>"#,
        r#"<testcase name="deny" classname="demo"><failure/></testcase>"#,
    );
    put(&demo, "out/pass.xml", &xml);
    let no = with_run(&demo, &SELECTED).report(1);
    assert_eq!(
        gaps(&no),
        [owed("VIOLATION", &["failed_case unit:demo::deny"])]
    );
    put(&demo, "out/pass.xml", &junit("<failure/>"));
    let yes = with_run(&demo, &WHOLE).report(1);
    assert_eq!(
        gaps(&yes),
        [owed("VIOLATION", &["failed_case unit:demo::ok"])]
    );
    assert_eq!(demo.check(&[]).report(1)["obligations"], yes["obligations"]);
}

#[test]
fn p17_unpaired_and_unowned_requirements_are_incomplete() {
    let missing = "negative_checks = { api = [\"unit:demo::deny\"] }";
    let demo = setup("p17-unpaired", edit(PLAN, missing, "negative_checks = {}"));
    assert_eq!(
        gaps(&check(&demo, &SELECTED, 2)).last().unwrap(),
        &owed("INCOMPLETE", &["unpaired_requirement REQ-01/api"])
    );
    let demo = setup("p17-second-surface", |files| {
        edit(PLAN, "[\"api\"]", "[\"api\", \"other\"]")(files);
        edit(
            PLAN,
            "positive_checks = {",
            "positive_checks = { other = [\"unit\"],",
        )(files);
    });
    assert_eq!(
        gaps(&check(&demo, &WHOLE, 2)).last().unwrap(),
        &owed("INCOMPLETE", &["unpaired_requirement REQ-01/other"])
    );
    let demo = setup("p17-withdrawn", edit(WP, "\"active\"", "\"withdrawn\""));
    contains(&check(&demo, &WHOLE, 2), "unowned_requirement");
    let demo = setup("p17-done", edit(WP, "\"active\"", "\"done\""));
    check(&demo, &WHOLE, 0);
}

#[test]
fn p17_invalid_records_fail_before_running_anything() {
    let demo = planned("p17-invalid");
    let negative = "negative_checks = { api = [\"unit:demo::deny\"] }";
    for plan in [
        PLAN_TEXT.replace(negative, ""),
        PLAN_TEXT.replace("surfaces = [\"api\"]", "surfaces = []"),
        PLAN_TEXT.replace("[\"unit:demo::deny\"]", "[]"),
        PLAN_TEXT.replace(negative, "negative_checks = { extra = [\"unit\"] }"),
        PLAN_TEXT.replace("unit:demo::ok", "undeclared"),
        PLAN_TEXT
            .replace("{ api = [\"unit:demo::ok\"] }", "{}")
            .replace(negative, "negative_checks = {}"),
    ] {
        put(&demo, PLAN, &plan);
        assert!(
            with_run(&demo, &[])
                .config_error()
                .contains("PLAN-001.toml")
        );
    }
    put(&demo, PLAN, PLAN_TEXT);
    for wp in [
        WP_TEXT.replace("retries", "requests"),
        WP_TEXT.replace("REQ-01", "REQ-404"),
        WP_TEXT.replace("src", "../private"),
        WP_TEXT.replace("PLAN-001", "PLAN-404"),
    ] {
        put(&demo, WP, &wp);
        with_run(&demo, &[]).config_error();
    }
    put(&demo, WP, WP_TEXT);
    put(&demo, SECOND_WP, &WP_TEXT.replace("WP-001", "WP-002"));
    with_run(&demo, &SELECTED).config_error();
    assert_eq!(taken(&demo), "");
}

#[test]
fn p17_a_single_wp_does_not_select_its_sibling_but_checks_its_dependency() {
    let demo = setup("p17-sibling", second_wp);
    check(&demo, &SELECTED, 0);
    contains(&check(&demo, &WHOLE, 2), "missing_seat");
    let depends = |id: &str| format!("depends_on = [\"{id}\"]");
    let demo = setup("p17-dependency", |files| {
        second_wp(files);
        edit(WP, "depends_on = []", &depends("WP-002"))(files);
    });
    contains(&check(&demo, &SELECTED, 1), "unmet_dependency");
    let other = fs::read_to_string(demo.dir.join(SECOND_WP)).unwrap();
    put(
        &demo,
        SECOND_WP,
        &other.replace("depends_on = []", &depends("WP-001")),
    );
    with_run(&demo, &SELECTED).config_error();
    assert_eq!(taken(&demo), "");
    put(
        &demo,
        SECOND_WP,
        &other
            .replace("active", "done")
            .replace("revision = 1", "revision = 2"),
    );
    decide(&demo, "amend", "WP-002", &[]);
    check(&demo, &SELECTED, 0);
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
    assert!(codes(&check(&demo, &a, 0), "notices").is_empty());

    let reopened = prerequisite("WP-C", "active", &[]).replace("revision = 1", "revision = 2");
    put(&demo, c, &reopened);
    decide(&demo, "amend", "WP-C", &[]);
    pass_review(&demo, "WP-C");
    commit(&demo);
    let run = with_run(&demo, &a).report(0);
    assert_eq!(taken(&demo), "emit.py\n");
    let edge = ["unfinished_prerequisite WP-B -> WP-C"];
    assert_eq!(codes(&run, "notices"), edge);
    for selection in [&[][..], &WHOLE] {
        let report = demo.check(selection).report(0);
        assert_eq!(codes(&report, "notices"), edge);
        assert_eq!(report["obligations"], run["obligations"]);
    }
    let compact = status(&demo, &["--compact", "--format", "json"]).report(0);
    assert_eq!(compact["pending_count"], 0);

    pass_review(&demo, "WP-B");
    let explicit = demo
        .check(&[&WHOLE[..], &["--wp", "WP-B"]].concat())
        .report(1);
    assert_eq!(codes(&explicit, "findings"), ["unmet_dependency WP-B"]);
    assert!(codes(&explicit, "notices").is_empty());
    put(&demo, "docs/b", "Only B and C cover this path.");
    let narrow = check(&demo, &a, 1);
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
        codes(&check(&demo, &WHOLE, 0), "notices"),
        [
            "unfinished_prerequisite WP-B -> WP-C",
            "unfinished_prerequisite WP-B -> WP-E"
        ]
    );
    pass_review(&demo, "PLAN-other");
    assert_eq!(
        codes(&check(&demo, &["--plan", "PLAN-other"], 0), "notices"),
        ["unfinished_prerequisite WP-X -> WP-Y"]
    );
}

#[test]
fn p18_path_components_rename_ends_and_distinct_owners() {
    let demo = setup("p18-scopes", |files| {
        second_wp(files);
        edit(SECOND_WP, "\"docs\"", "\"src\"")(files);
        edit(WP, "[\"src\"]", "[\"src\", \"src/a.rs\"]")(files);
    });
    put(&demo, "src/a.rs", "// A new candidate\n");
    commit(&demo);
    pass_review(&demo, "WP-001");
    pass_review(&demo, "WP-002");
    let report = check(&demo, &SELECTED, 0);
    assert!(codes(&report, "notices").is_empty());
    let report = check(&demo, &WHOLE, 0);
    assert_eq!(codes(&report, "notices"), ["collision src/a.rs"]);
    put(&demo, "src-old/a.rs", "// Outside\n");
    assert_eq!(
        codes(&check(&demo, &SELECTED, 1), "findings"),
        ["out_of_scope src-old/a.rs"]
    );
    // The added and deleted paths must both be checked, in either direction.
    rebase_demo(&demo);
    for (from, to) in [("src-old/a.rs", "src/b.rs"), ("src/b.rs", "src-old/a.rs")] {
        fs::rename(demo.dir.join(from), demo.dir.join(to)).unwrap();
        commit(&demo);
        pass_review(&demo, "WP-001");
        let report = check(&demo, &SELECTED, 1);
        assert_eq!(codes(&report, "findings"), ["out_of_scope src-old/a.rs"]);
        rebase_demo(&demo);
    }
}

#[test]
fn p18_local_ignore_keeps_siblings_hidden_but_cannot_hide_a_selected_path() {
    let demo = setup("p18-ignore", |files| {
        edit(WP, "[\"src\"]", "[\"src/api\"]")(files);
        files
            .get_mut(".gitignore")
            .unwrap()
            .push_str("src/api/tmp\n");
    });
    let baseline = with_run(&demo, &[]).report(0);
    let index = demo.dir.join(".git/index");
    let original = fs::read(&index).unwrap();
    put(&demo, ".keelume-local.toml", "ignore = [\"src\"]\n");
    put(&demo, "src/other/x", "hidden");
    put(&demo, "src/api/tmp", "ignored by Git");
    assert_eq!(
        demo.check(&SELECTED).report(0)["tree_sha"],
        baseline["tree_sha"]
    );
    put(&demo, "src/api/new", "change");
    let changed = demo.check(&SELECTED).report(2);
    assert_ne!(changed["tree_sha"], baseline["tree_sha"]);
    assert!(changed["counts"].is_null());
    contains(&changed, "stale_review");
    let compact = status(&demo, &["--compact", "--format", "json"]).report(0);
    assert_eq!(compact["pending_count"], 4);
    assert_eq!(fs::read(&index).unwrap(), original);
    fs::remove_file(demo.dir.join("src/api/new")).unwrap();
    demo.scratch.git(&demo.dir, &["add", "-f", "src/api/tmp"]);
    let staged = fs::read(&index).unwrap();
    assert_ne!(demo.check(&[]).report(2)["tree_sha"], baseline["tree_sha"]);
    assert_eq!(fs::read(&index).unwrap(), staged);
}

#[test]
fn p18_a_child_creating_a_file_under_a_selected_wp_voids_the_run() {
    let demo = setup("p18-run", |files| {
        let change = "with open('src/gen.rs', 'w') as f:\n    f.write('generated')\n";
        files.insert("emit.py", emit(&format!("{change}{COPY}")));
    });
    put(&demo, ".keelume-local.toml", "ignore = [\"src\"]\n");
    let report = with_run(&demo, &SELECTED).report(2);
    contains(&report, "tree_changed");
    assert!(report["counts"].is_null());
    assert!(receipts(&demo.dir.join(".keelume")).is_empty());
}

#[test]
fn p18_running_against_a_replaced_review_cannot_publish_a_pass() {
    let demo = setup("p18-run-review", |files| {
        let change = "p = '.keelume/reviews/WP-001/review.toml'\n\
            with open(p) as f:\n    text = f.read()\n\
            with open(p, 'w') as f:\n    f.write(text.replace('bob', 'eve'))\n";
        files.insert("emit.py", emit(&format!("{change}{COPY}")));
    });
    let report = with_run(&demo, &SELECTED).report(2);
    contains(&report, "policy_changed");
    assert!(report["counts"].is_null());
    assert!(receipts(&demo.dir.join(".keelume")).is_empty());
}

#[cfg(unix)]
#[test]
fn p18_a_symlink_cannot_redirect_the_scope_of_a_work_package() {
    let demo = unreviewed("p18-link", edit(WP, "\"src\"", "\"alias\""));
    std::os::unix::fs::symlink("src", demo.dir.join("alias")).unwrap();
    commit(&demo);
    for args in [&[][..], &["--head", "HEAD"]] {
        let why = demo.check(args).config_error();
        assert!(why.contains("WP-001.toml") && why.contains("allowed_paths"));
    }
}

#[test]
fn p18_approval_covers_the_new_version_and_remains_required_outside_selection() {
    let demo = planned("p18-approval");
    let other = WP_TEXT
        .replace("WP-001", "WP-002")
        .replace("[\"REQ-01\"]", "[]");
    put(&demo, SECOND_WP, &other);
    let unauthorized = || {
        let report = check(&demo, &SELECTED, 1);
        assert_eq!(codes(&report, "findings"), ["unauthorized_change WP-002"]);
    };
    unauthorized();
    decide(&demo, "approve", "WP-002", &["--scope", "F-1"]);
    unauthorized();
    let id = decide(&demo, "approve", "WP-002", &[]);
    check(&demo, &SELECTED, 0);
    put(
        &demo,
        SECOND_WP,
        &other.replace("revision = 1", "revision = 2"),
    );
    unauthorized();
    put(&demo, SECOND_WP, &other);
    decide(&demo, "withdraw", &id, &[]);
    unauthorized();
}

#[test]
fn p18_both_new_records_need_approval_before_a_run() {
    let demo = Demo::new("p18-new", false, |_| {});
    put(&demo, PLAN, PLAN_TEXT);
    put(&demo, WP, WP_TEXT);
    pass_review(&demo, "PLAN-001");
    pass_review(&demo, "WP-001");
    assert_eq!(
        codes(&check(&demo, &[], 1), "findings"),
        ["unauthorized_change PLAN-001", "unauthorized_change WP-001"]
    );
    decide(&demo, "approve", "WP-001", &[]);
    let blocked = with_run(&demo, &[]).report(2);
    assert_eq!(
        codes(&blocked, "findings"),
        ["unauthorized_change PLAN-001"]
    );
    assert_eq!(taken(&demo), "");
    assert!(receipts(&demo.dir.join(".keelume")).is_empty());
    decide(&demo, "approve", "PLAN-001", &[]);
    with_run(&demo, &[]).report(0);
    assert_eq!(taken(&demo), "emit.py\n");
    assert_eq!(receipts(&demo.dir.join(".keelume")).len(), 1);
}

#[test]
fn p18_plan_changes_bind_the_new_content_and_wp_withdrawal_binds_the_old() {
    let demo = planned("p18-revise");
    let lists = PLAN_TEXT.replace("unit:demo::ok", "unit:ok");
    put(&demo, PLAN, &lists);
    pass_review(&demo, "PLAN-001");
    pass_review(&demo, "WP-001");
    contains(&check(&demo, &[], 1), "unauthorized_change");
    decide(&demo, "amend", "PLAN-001", &[]);
    check(&demo, &[], 0);
    put(
        &demo,
        PLAN,
        &lists.replace("Authorize every request", "Authorize new requests"),
    );
    decide(&demo, "amend", "PLAN-001", &[]);
    pass_review(&demo, "PLAN-001");
    pass_review(&demo, "WP-001");
    contains(&check(&demo, &[], 1), "revision_not_raised");

    let demo = planned("p18-withdraw");
    let withdrawn = WP_TEXT
        .replace("active", "withdrawn")
        .replace("revision = 1", "revision = 2");
    put(&demo, WP, &withdrawn);
    contains(&check(&demo, &WHOLE, 2), "unauthorized_change");
    put(&demo, WP, WP_TEXT);
    decide(&demo, "withdraw", "WP-001", &[]);
    put(&demo, WP, &withdrawn);
    let report = check(&demo, &WHOLE, 2);
    contains(&report, "unowned_requirement");
    assert!(
        !codes(&report, "findings")
            .iter()
            .any(|f| f.starts_with("unauthorized"))
    );
}

#[test]
fn p18_removing_a_plan_and_its_work_needs_both_base_versions_withdrawn() {
    let demo = planned("p18-remove");
    decide(&demo, "withdraw", "PLAN-001", &[]);
    for record in [
        PLAN,
        WP,
        ".keelume/reviews/PLAN-001/review.toml",
        ".keelume/reviews/WP-001/review.toml",
    ] {
        fs::remove_file(demo.dir.join(record)).unwrap();
    }
    assert_eq!(
        codes(&check(&demo, &[], 1), "findings"),
        ["unauthorized_change WP-001"]
    );
    put(&demo, PLAN, PLAN_TEXT);
    put(&demo, WP, WP_TEXT);
    decide(&demo, "withdraw", "WP-001", &[]);
    for record in [PLAN, WP] {
        fs::remove_file(demo.dir.join(record)).unwrap();
    }
    check(&demo, &[], 0);
}
