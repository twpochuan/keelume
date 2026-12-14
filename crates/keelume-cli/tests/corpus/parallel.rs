//! P34: keep shared requirements while granting paths only to named WPs.
use super::super::fixture::{PROJECT, junit};
use super::*;
use std::collections::BTreeMap;

const A: [&str; 3] = ["--all-plans", "--wp", "WP-001"];
const B: [&str; 2] = ["--wp", "WP-002"];
const OTHER: &str = ".keelume/plans/PLAN-002.toml";
const THIRD: &str = ".keelume/work/WP-003.toml";

fn two_plans(files: &mut BTreeMap<&str, String>) {
    let other = |text: &str| {
        text.replace("PLAN-001", "PLAN-002")
            .replace("WP-001", "WP-002")
            .replace("REQ-01", "REQ-02")
    };
    files.insert(OTHER, other(PLAN_TEXT));
    files.insert(SECOND_WP, other(WP_TEXT).replace("\"src\"", "\"docs\""));
}

#[test]
fn p34_all_plans_keeps_the_other_plans_checks_and_coverage() {
    let demo = setup("p34-coverage", |files| {
        two_plans(files);
        files.get_mut(PROJECT).unwrap().push_str(
            r#"
[checks.peer]
command = ["python3", "-c", "print(open('out/pass.xml').read())"]
format = "junit"
"#,
        );
        edit(OTHER, "unit:demo::ok", "peer:demo::ok")(files);
        edit(OTHER, "unit:demo::deny", "peer:demo::last")(files);
    });
    let both = ["--coverage", "--evidence", "peer=out/pass.xml"];
    let inputs = [&WITH_PASS[..], &both].concat();
    let args = [&A[..], &inputs].concat();
    let pending = demo.check(&args).report(2);
    assert_eq!(
        codes(&pending, "findings"),
        ["missing_seat PLAN-002/review"]
    );
    pass_review(&demo, "PLAN-002");
    pass_review(&demo, "WP-002");
    for selector in [["--wp", "WP-001"], ["--plan", "PLAN-001"]] {
        demo.check(&[&inputs[..], &selector].concat()).report(0);
    }
    let default = demo.check(&inputs).report(2);
    let selected = demo.check(&args).report(2);
    assert_eq!(selected["schema_version"], 2);
    assert_eq!(selected["obligations"], default["obligations"]);
    assert_eq!(selected["obligations"].as_array().unwrap().len(), 4);
    let last = &selected["obligations"][3];
    assert_eq!(last["id"], "REQ-02/api");
    assert_eq!(
        last["cases"][0],
        json!({
            "id": "peer:demo::last", "verdict": "INCOMPLETE", "matches": []
        })
    );
    assert_eq!(
        selected["selection"],
        json!({
            "mode": "explicit", "targets": ["PLAN-001", "PLAN-002", "WP-001"]
        })
    );
    assert_eq!(
        codes(&selected, "notices"),
        ["omitted_active_wp WP-002", "all_plans demo"]
    );
    let repeated = demo.check(&[&args[..], &A[1..]].concat()).report(2);
    assert_eq!(repeated, selected);

    let run = with_run(&demo, &A).report(2);
    assert_eq!(
        run["execution"]["checks"],
        json!([
            {"check_id": "peer", "outcome": "retained"},
            {"check_id": "unit", "outcome": "retained"}
        ])
    );
    assert_eq!(
        run["obligations"][3]["missing"],
        json!([
            {"code": "missing_required_id", "id": "peer:demo::last"}
        ])
    );
    let complete = junit("").replace(
        "</testsuite>",
        r#"<testcase name="demo::last"/></testsuite>"#,
    );
    put(&demo, "out/pass.xml", &complete);
    with_run(&demo, &A).report(0);

    // An active Plan must retain its requirements even without an active WP.
    for owned in [true, false] {
        let other = setup(&format!("p34-owned-{owned}"), |files| {
            two_plans(files);
            edit(OTHER, "unit:demo::deny", "unit:demo::last")(files);
            if owned {
                edit(SECOND_WP, "active", "done")(files);
            } else {
                files.remove(SECOND_WP);
            }
        });
        pass_review(&other, "PLAN-002");
        let flags = [&WITH_PASS[..], &["--coverage"]].concat();
        let all = [&A[..], &flags].concat();
        let narrow = other.check(&[&A[1..], &flags].concat()).report(0);
        assert_eq!(narrow["obligations"].as_array().unwrap().len(), 3);
        let selected = other.check(&all).report(2);
        let default = other.check(&flags).report(2);
        assert_eq!(selected["obligations"], default["obligations"]);
        let req = &selected["obligations"][3];
        assert_eq!(req["id"], "REQ-02/api");
        assert_eq!(
            req["missing"],
            json!([{"code":"missing_required_id","id":"unit:demo::last"}])
        );
        assert_eq!(req["cases"][0]["id"], "unit:demo::last");
        assert_eq!(req["cases"][0]["matches"], json!([]));
        put(&other, "out/pass.xml", &complete);
        let full = other.check(&all).report(if owned { 0 } else { 2 });
        assert_eq!(full["obligations"][3]["verdict"], "PASS");
        assert_eq!(selected["findings"], full["findings"]);
        if owned {
            assert_eq!(full["findings"], json!([]));
        } else {
            assert_eq!(codes(&full, "findings"), ["unowned_requirement REQ-02"]);
        }
    }
}

#[test]
fn p34a_an_active_owner_keeps_only_its_work_under_an_inactive_plan() {
    for status in ["done", "withdrawn"] {
        let demo = setup(&format!("p34a-{status}"), |files| {
            two_plans(files);
            edit(OTHER, "active", status)(files);
            edit(SECOND_WP, "\"docs\"", "\"src\"")(files);
            let req = PLAN_TEXT.split_once("\n\n").unwrap().1;
            files
                .get_mut(OTHER)
                .unwrap()
                .push_str(&req.replace("REQ-01", "REQ-03"));
            let sibling = WP_TEXT
                .replace("PLAN-001", "PLAN-002")
                .replace("WP-001", "WP-003")
                .replace("REQ-01", "REQ-03")
                .replace("active", "done");
            files.insert(THIRD, sibling);
        });
        let one = [&A[..], &WITH_PASS].concat();
        let selected = demo.check(&one).report(0);
        assert_eq!(
            selected["selection"]["targets"],
            json!(["PLAN-001", "WP-001"])
        );
        let obligations = &selected["obligations"];
        assert_eq!(obligations.as_array().unwrap().len(), 4);
        assert_eq!(obligations[3]["id"], "REQ-02/api");
        pass_review(&demo, "WP-002");
        demo.check(&[WITH_PASS, B].concat()).report(0);
        put(&demo, "src/a.rs", "shared\n");
        commit(&demo);
        pass_review(&demo, "WP-001");
        let overlap = demo.check(&one).report(2);
        assert_eq!(codes(&overlap, "findings"), ["unselected_overlap WP-002"]);
        let both = [&one[..], &B].concat();
        if status == "withdrawn" {
            with_run(&demo, &both).config_error();
            assert_eq!(taken(&demo), "");
        } else {
            let pending = demo.check(&both).report(2);
            assert_eq!(
                codes(&pending, "findings"),
                ["missing_seat PLAN-002/review", "stale_review WP-002/review"]
            );
            pass_review(&demo, "PLAN-002");
            pass_review(&demo, "WP-002");
            let expanded = demo.check(&both).report(0);
            assert_eq!(expanded["obligations"][4]["id"], "REQ-03/api");
            assert_eq!(
                codes(&expanded, "notices"),
                ["all_plans demo", "collision src/a.rs"]
            );
            pass_review(&demo, "WP-003");
            demo.check(&[&both[..], &["--wp", "WP-003"]].concat())
                .report(0);
        }
    }
}

#[test]
fn p34b_shared_changes_require_the_omitted_wp_but_allow_execution() {
    let demo = setup("p34b-shared", |files| {
        second_wp(files);
        edit(SECOND_WP, "\"docs\"", "\"src/shared\"")(files);
        let third =
            prerequisite("WP-003", "active", &[]).replace("\"docs\"", "\"docs\", \"src/shared\"");
        files.insert(THIRD, third);
    });
    put(&demo, "src/independent", "local");
    commit(&demo);
    pass_review(&demo, "WP-001");
    let one = [&A[..], &WITH_PASS].concat();
    demo.check(&one).report(0);
    put(&demo, "docs/only", "outside");
    let outside = with_run(&demo, &one).report(1);
    assert_eq!(codes(&outside, "findings"), ["out_of_scope docs/only"]);
    assert_eq!(outside["execution"]["run"], "blocked");
    assert_eq!(taken(&demo), "");
    fs::remove_file(demo.dir.join("docs/only")).unwrap();
    put(&demo, "src/shared/x", "first");
    put(&demo, "src/shared/y", "second");
    commit(&demo);
    pass_review(&demo, "WP-001");
    commit(&demo);
    let pinned = [&A[..], &["--head", "HEAD"]].concat();
    let shared = with_run(&demo, &pinned).report(2);
    assert_eq!(
        codes(&shared, "findings"),
        ["unselected_overlap WP-002", "unselected_overlap WP-003"]
    );
    assert_eq!(shared["execution"]["run"], "attempted");
    assert_eq!(taken(&demo), "emit.py\n");
    assert_eq!(receipts(&demo.dir.join(".keelume")).len(), 1);

    // The default comparison sees no change once the shared files are committed.
    query(&demo, &[&["check"][..], &A].concat(), 0);
    demo.check(&A[1..]).report(0);
    let two = [&A[..], &B].concat();
    pass_review(&demo, "WP-002");
    let overlap = demo.check(&two).report(2);
    assert_eq!(codes(&overlap, "findings"), ["unselected_overlap WP-003"]);
    let notices = [
        "omitted_active_wp WP-003",
        "all_plans demo",
        "collision src/shared/x",
        "collision src/shared/y",
    ];
    assert_eq!(codes(&overlap, "notices"), notices);

    put(&demo, ".keelume-local.toml", "ignore = [\"docs\"]\n");
    put(&demo, "docs/only", "visible");
    let blocked = with_run(&demo, &two).report(2);
    assert_eq!(codes(&blocked, "notices"), notices);
    assert_eq!(
        codes(&blocked, "findings"),
        ["unselected_overlap WP-003", "out_of_scope docs/only"]
    );
    assert_eq!(blocked["execution"]["run"], "blocked");
    assert_eq!(taken(&demo), "");
    fs::remove_file(demo.dir.join("docs/only")).unwrap();
    let all = [&two[..], &["--wp", "WP-003"]].concat();
    let pending = demo.check(&all).report(2);
    assert_eq!(codes(&pending, "findings"), ["missing_seat WP-003/review"]);
    pass_review(&demo, "WP-003");
    demo.check(&all).report(0);
}

#[test]
fn p34c_omission_limits_wp_issues_and_dependencies_but_keeps_guards_and_blockers() {
    let demo = setup("p34c-issues", |files| {
        second_wp(files);
        files.insert(THIRD, prerequisite("WP-003", "done", &["WP-002"]));
        files.insert(
            ".keelume/work/WP-004.toml",
            prerequisite("WP-004", "active", &[]),
        );
        edit(WP, "depends_on = []", "depends_on = [\"WP-003\"]")(files);
        edit(SECOND_WP, "depends_on = []", "depends_on = [\"WP-004\"]")(files);
    });
    pass_review(&demo, "WP-002");
    let issue = |target: &str| {
        put(
            &demo,
            &format!(".keelume/issues/ISS-{target}.toml"),
            &format!(
                r#"schema_version = 1
id = "ISS-{target}"
revision = 1
title = "Pending work"
status = "open"
origin_ref = "{target}"
user_origin = "Requested"
current_binding = "{target}"
"#
            ),
        )
    };
    issue("WP-002");
    let one = [&A[..], &WITH_PASS].concat();
    let clean = demo.check(&one).report(0);
    assert_eq!(
        codes(&clean, "notices"),
        [
            "omitted_active_wp WP-002",
            "unfinished_prerequisite WP-003 -> WP-002",
            "omitted_active_wp WP-004",
            "all_plans demo"
        ]
    );
    let both = demo.check(&[&one[..], &B].concat()).report(1);
    assert_eq!(
        codes(&both, "findings"),
        ["open_issue ISS-WP-002", "unmet_dependency WP-002"]
    );
    for target in ["INV-001", "PLAN-001", "REQ-02"] {
        issue(target);
    }
    let finding = json!({
        "id": "F-1", "severity": "blocking", "obligation": "REQ-02/api", "status": "open"
    });
    let review = demo.keelume(&[
        "review",
        "--wp",
        "WP-002",
        "--seat",
        "review",
        "--by",
        "bob",
        "--requirement-coverage",
        "pass",
        "--verification-sufficiency",
        "pass",
        "--finding",
        &finding.to_string(),
    ]);
    assert_eq!(review.code, 0, "{review:?}");
    rebase_demo(&demo);
    let global = with_run(&demo, &A).report(1);
    assert_eq!(
        codes(&global, "findings"),
        [
            "open_issue ISS-INV-001",
            "open_issue ISS-PLAN-001",
            "open_issue ISS-REQ-02",
            "open_finding WP-002/F-1"
        ]
    );
    assert_eq!(taken(&demo), "emit.py\n");
    let wp = fs::read_to_string(demo.dir.join(SECOND_WP)).unwrap();
    put(
        &demo,
        SECOND_WP,
        &wp.replace("revision = 1", "revision = 2"),
    );
    let blocked = with_run(&demo, &A).report(1);
    assert!(codes(&blocked, "findings").contains(&"unauthorized_change WP-002".to_owned()));
    assert_eq!(blocked["execution"]["run"], "blocked");
    assert_eq!(taken(&demo), "");
}

#[test]
fn p34d_all_plans_rejects_missing_roots_and_unknown_or_withdrawn_wps_before_run() {
    let none = Demo::new("p34d-none", false, |files| files.clear());
    let withdrawn = setup("p34d-withdrawn", edit(WP, "active", "withdrawn"));
    let unknown = planned("p34d-unknown");
    for (demo, id) in [
        (&none, "WP-001"),
        (&withdrawn, "WP-001"),
        (&unknown, "WP-absent"),
    ] {
        let args = [
            "--allow-unconfigured",
            "--wp",
            id,
            "--report-dir",
            "out/reports",
        ];
        let index = demo.dir.join(".git/index");
        let before = fs::read(&index).unwrap();
        with_run(demo, &[&args[..], &["--all-plans"]].concat()).config_error();
        assert_eq!(fs::read(&index).unwrap(), before);
        assert!(receipts(&demo.dir.join(".keelume")).is_empty());
        for path in ["out/reports", ".git/keelume"] {
            let error = fs::metadata(demo.dir.join(path)).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        }
        assert_eq!(taken(demo), "");
    }
    let observed = with_run(&none, &["--allow-unconfigured", "--wp", "WP-absent"]).report(0);
    assert_eq!(observed["verdict"], "OBSERVED");
    withdrawn.check(&[&A[1..], &WITH_PASS].concat()).report(2);
}

#[test]
fn p34e_a_move_shows_each_omitted_owner_in_the_opening_and_saved_reports() {
    let demo = setup("p34e-move", |files| {
        second_wp(files);
        edit(SECOND_WP, "\"docs\"", "\"src/a.rs\"")(files);
        let third = prerequisite("WP-003", "active", &[]).replace("\"docs\"", "\"src/b.rs\"");
        files.insert(THIRD, third);
    });
    demo.scratch.git(&demo.dir, &["mv", "src/a.rs", "src/b.rs"]);
    commit(&demo);
    pass_review(&demo, "WP-001");
    let args = [&CHECK[..3], &A, &WITH_PASS, &["--report-dir", "out/r"]].concat();
    let text = demo.keelume(&args);
    let md = demo.keelume(&[&args[..], &["--format", "markdown"]].concat());
    assert_eq!((text.code, md.code), (2, 2));
    assert_eq!(
        reported(&demo.dir.join("out/r"), "keelume-report.md"),
        md.stdout
    );
    let targets = r#"["PLAN-001","WP-001"]"#;
    let ids = r#"["WP-002","WP-003"]"#;
    for (output, bullet, tick) in [(text.stdout, "", ""), (md.stdout, "- ", "`")] {
        let expected = format!(
            "{bullet}selection: explicit {tick}{targets}{tick}\n\
             {bullet}omitted_active_wp: {tick}{ids}{tick}\n\
             {bullet}unselected_overlap: {tick}{ids}{tick}\n\nschema_version: 2"
        );
        assert!(output.contains(&expected), "{output}");
    }
    pass_review(&demo, "WP-002");
    pass_review(&demo, "WP-003");
    let all = demo.keelume(&[&args[..], &B, &["--wp", "WP-003"]].concat());
    assert_eq!(all.code, 0);
    assert!(
        all.stdout
            .contains("\nomitted_active_wp: []\nunselected_overlap: []\n\n")
    );
}
