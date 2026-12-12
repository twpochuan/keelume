//! P22: keep blocking findings open until a receipt or approval supports closure.
use super::super::fixture::{PROJECT, status};
use super::super::{STORED, head, receipt, receipts, taken};
use super::*;
use serde_json::json;

#[path = "closure_history.rs"]
mod closure_history;

fn blocking() -> Value {
    json!({"id":"F-1", "severity":"blocking", "obligation":"REQ-01/api",
           "check":"unit:demo::deny", "status":"open"})
}

fn file_finding(demo: &Demo, finding: &Value) -> Run {
    bob(demo, &["--finding", &finding.to_string()])
}

fn opened(name: &str, finding: &Value) -> Demo {
    let demo = planned(name);
    let run = file_finding(&demo, finding);
    assert_eq!(run.code, 0, "{run:?}");
    rebase_demo(&demo);
    judged(&demo, 1, "open_finding");
    demo
}

fn close(mut finding: Value, state: &str, reference: &str) -> Value {
    finding["status"] = json!(state);
    finding["resolution_ref"] = json!(reference);
    finding
}

#[test]
fn p22_a_passing_sibling_check_cannot_close_the_named_entry() {
    let demo = setup("p22-two-checks", |files| {
        let other = r#"
[checks.integration]
command = ["python3", "emit.py"]
format = "junit"
output = "out/unit.xml"
"#;
        files.get_mut(PROJECT).unwrap().push_str(other);
        edit(PLAN, "unit:demo::ok", "integration:demo::ok")(files);
    });
    let mut unnamed = blocking();
    unnamed.as_object_mut().unwrap().remove("check");
    let path = demo.dir.join(WP_REVIEW);
    let before = fs::read(&path).unwrap();
    file_finding(&demo, &unnamed).config_error();
    assert_eq!(before, fs::read(&path).unwrap());
    assert_eq!(file_finding(&demo, &blocking()).code, 0);
    let named = fs::read_to_string(&path).unwrap();
    let mut invalid = read(&demo, WP_REVIEW);
    invalid["findings"][0]
        .as_table_mut()
        .unwrap()
        .remove("check");
    put(&demo, WP_REVIEW, &toml::to_string(&invalid).unwrap());
    assert!(
        demo.check(&["--run"])
            .config_error()
            .contains("review.toml")
    );
    assert_eq!(taken(&demo), "");
    assert!(receipts(&demo.dir.join(".keelume")).is_empty());
    put(&demo, WP_REVIEW, &named);
    rebase_demo(&demo);
    expect(&demo.check(&["--run"]).report(1), "open_finding");
    let root = demo.dir.join(".keelume");
    let mut ids = std::collections::BTreeMap::new();
    for name in receipts(&root) {
        let bytes = fs::read(root.join("evidence").join(name)).unwrap();
        let ev: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(ev["counts"]["passed"], 2);
        ids.insert(
            ev["check_id"].as_str().unwrap().to_owned(),
            ev["id"].clone(),
        );
    }
    // Both inputs even contain the exact same passing case names.
    let resolve = |check: &str| close(blocking(), "resolved", ids[check].as_str().unwrap());
    let original = fs::read(demo.dir.join(WP_REVIEW)).unwrap();
    file_finding(&demo, &resolve("integration")).config_error();
    assert_eq!(fs::read(demo.dir.join(WP_REVIEW)).unwrap(), original);
    assert_eq!(file_finding(&demo, &resolve("unit")).code, 0);
    demo.check(&[]).report(0);
    let text = fs::read_to_string(demo.dir.join(WP_REVIEW)).unwrap();
    let wrong = text.replace(
        ids["unit"].as_str().unwrap(),
        ids["integration"].as_str().unwrap(),
    );
    put(&demo, WP_REVIEW, &wrong);
    expect(&demo.check(&[]).report(1), "open_finding");
}

#[test]
fn p22_open_findings_allow_collecting_a_receipt_but_still_require_closure() {
    let demo = opened("p22-run", &blocking());
    expect(&demo.check(&["--run"]).report(1), "open_finding");
    assert_eq!(taken(&demo), "emit.py\n");
    let names = receipts(&demo.dir.join(".keelume"));
    assert_eq!(names.len(), 1);
    let id = names[0].strip_suffix(".json").unwrap();
    let closed = close(blocking(), "resolved", id);
    assert_eq!(file_finding(&demo, &closed).code, 0);
    demo.check(&[]).report(0);
    rebase_demo(&demo);
    put(&demo, "src/a.rs", "pub fn changed() {}\n");
    commit(&demo);
    pass_review(&demo, "WP-001");
    // A later version needs fresh tests. The previous finding stays closed.
    demo.check(&[]).report(2);
    demo.check(&WITH_PASS).report(0);
}

#[test]
fn p22_deletion_renaming_and_downgrading_cannot_erase_a_base_finding() {
    let demo = opened("p22-deletion", &blocking());
    let old = fs::read_to_string(demo.dir.join(WP_REVIEW)).unwrap();
    fs::remove_file(demo.dir.join(WP_REVIEW)).unwrap();
    let missing = demo.check(&WITH_PASS).report(2);
    expect(&missing, "missing_seat");
    expect(&missing, "open_finding");
    for replacement in [old.replace("F-1", "F-2"), old.replace("blocking", "major")] {
        put(&demo, WP_REVIEW, &replacement);
        judged(&demo, 1, "open_finding");
    }
    pass_review(&demo, "WP-001");
    judged(&demo, 1, "open_finding");
    put(
        &demo,
        WP,
        &WP_TEXT
            .replace("active", "done")
            .replace("revision = 1", "revision = 2"),
    );
    let report = demo
        .check(&["--run", "--evidence", "unit=out/pass.xml"])
        .report(1);
    expect(&report, "unauthorized_change");
    assert!(taken(&demo).is_empty());
    decide(&demo, "amend", "WP-001", &[]);
    judged(&demo, 1, "open_finding");
}

#[test]
fn p22a_a_rejected_finding_preserves_the_whole_review() {
    let demo = opened("p22-writer", &blocking());
    let read_old = || fs::read(demo.dir.join(WP_REVIEW)).unwrap();
    let original = read_old();
    bob(&demo, &["--finding", "{"]).config_error();
    for (key, invalid) in [
        ("obligation", "REQ-01/other"),
        ("check", "unit:other"),
        ("status", "resolved"),
        ("status", "invalidated"),
    ] {
        let mut bad = blocking();
        bad[key] = json!(invalid);
        file_finding(&demo, &bad).config_error();
    }
    let closed = close(blocking(), "resolved", "EV-0123456789ab");
    file_finding(&demo, &closed).config_error();
    let (tree, commit) = head(&demo);
    let valid = receipt(&tree, &commit);
    put(&demo, STORED, &valid.to_string());
    assert_eq!(file_finding(&demo, &closed).code, 0);
    let accepted = read_old();
    put(&demo, WP_REVIEW, std::str::from_utf8(&original).unwrap());
    let reject = |ev: &Value, exit| {
        put(&demo, STORED, &ev.to_string());
        file_finding(&demo, &closed).config_error();
        assert_eq!(read_old(), original);
        // Also exercise a manually edited record, bypassing the writer.
        fs::write(demo.dir.join(WP_REVIEW), &accepted).unwrap();
        judged(&demo, exit, "open_finding");
        fs::write(demo.dir.join(WP_REVIEW), &original).unwrap();
    };
    for (key, invalid) in [
        ("check_id", json!("other")),
        ("check_digest", json!("a".repeat(64))),
        ("tree_sha", json!("a".repeat(40))),
        ("execution_env", json!({"os":"elsewhere","arch":"other"})),
    ] {
        let mut ev = valid.clone();
        ev[key] = invalid;
        reject(&ev, 1);
    }
    for outcome in ["fail", "skip", "error"] {
        let mut ev = valid.clone();
        ev["results"][1]["outcome"] = json!(outcome);
        ev["counts"]["passed"] = json!(1);
        ev["counts"][if outcome == "fail" {
            "failed"
        } else {
            "skipped"
        }] = json!(1);
        reject(&ev, 2); // The passing explicit input also conflicts.
    }
    put(&demo, STORED, &valid.to_string());
    for replacement in ["unit:demo::ok", "unit"] {
        let mut changed = closed.clone();
        changed["check"] = json!(replacement);
        file_finding(&demo, &changed).config_error();
    }
    assert_eq!(read_old(), original);
    assert_eq!(file_finding(&demo, &closed).code, 0);
    demo.check(&WITH_PASS).report(0);
}

#[test]
fn p22a_a_closure_binds_the_whole_candidate_even_outside_wp_scope() {
    let demo = setup("p22-candidate", second_wp);
    pass_review(&demo, "WP-002");
    assert_eq!(file_finding(&demo, &blocking()).code, 0);
    rebase_demo(&demo);
    let (tree, base) = head(&demo);
    put(&demo, STORED, &receipt(&tree, &base).to_string());
    let closed = close(blocking(), "resolved", "EV-0123456789ab");
    let finding = closed.to_string();
    let spec = ["--spec-only", "--finding", &finding];
    assert_eq!(bob(&demo, &spec).code, 0);
    assert_eq!(file_finding(&demo, &closed).code, 0);
    demo.check(&WITH_PASS).report(0);
    put(&demo, "docs/note", "A different tree\n");
    commit(&demo);
    pass_review(&demo, "WP-002");
    judged(&demo, 1, "open_finding");
    file_finding(&demo, &closed).config_error();
    bob(&demo, &spec).config_error();
    let at_base = ["--candidate", "B", "--finding", &finding];
    assert_eq!(bob(&demo, &at_base).code, 0);
    judged(&demo, 1, "open_finding");
}

#[test]
fn p22a_the_referenced_receipt_itself_must_cover_the_named_case_or_whole_obligation() {
    for named in [false, true] {
        let mut finding = blocking();
        if !named {
            finding.as_object_mut().unwrap().remove("check");
        }
        let demo = opened("p22-coverage", &finding);
        let (tree, commit) = head(&demo);
        let valid = receipt(&tree, &commit);
        let closed = close(finding, "resolved", "EV-0123456789ab");
        put(&demo, STORED, &valid.to_string());
        assert_eq!(file_finding(&demo, &closed).code, 0);
        demo.check(&WITH_PASS).report(0);
        let mut partial = valid.clone();
        partial["results"].as_array_mut().unwrap().remove(1);
        partial["counts"]["passed"] = json!(1);
        put(&demo, STORED, &partial.to_string());
        // The other input proves the ordinary obligation, never the cited receipt.
        judged(&demo, 1, "open_finding");
        file_finding(&demo, &closed).config_error();
        partial["results"][0]["id"] = json!("demo::deny");
        put(&demo, STORED, &partial.to_string());
        if named {
            assert_eq!(file_finding(&demo, &closed).code, 0);
            demo.check(&WITH_PASS).report(0);
        } else {
            file_finding(&demo, &closed).config_error();
            judged(&demo, 1, "open_finding");
        }
    }
}

#[test]
fn p22a_an_approval_is_specific_to_the_finding_and_survives_a_seat_change() {
    let demo = two_seats("p22-approval");
    assert_eq!(file_finding(&demo, &blocking()).code, 0);
    review(
        &demo,
        "eve",
        "security",
        PASS,
        &["--finding", &blocking().to_string()],
    )
    .config_error();
    assert!(fs::metadata(demo.dir.join(SECURITY)).is_err());
    assert_eq!(review(&demo, "eve", "security", PASS, &[]).code, 0);
    rebase_demo(&demo);
    pass_review(&demo, "WP-001");
    judged(&demo, 1, "open_finding");
    let invalidate = |id: &str| {
        let finding = close(blocking(), "invalidated", id);
        review(
            &demo,
            "eve",
            "security",
            PASS,
            &["--finding", &finding.to_string()],
        )
    };
    for (target, scope) in [("WP-001", "F-2"), ("PLAN-001", "F-1")] {
        let dec = decide(&demo, "approve", target, &["--scope", scope]);
        invalidate(&dec).config_error();
    }
    let dec = decide(&demo, "approve", "WP-001", &["--scope", "F-1"]);
    assert_eq!(invalidate(&dec).code, 0);
    demo.check(&WITH_PASS).report(0);
    decide(&demo, "withdraw", &dec, &[]);
    judged(&demo, 1, "open_finding");
}

#[test]
fn p22a_removing_an_obligation_still_needs_a_backed_invalidation() {
    let demo = opened("p22-removed", &blocking());
    let changed = PLAN_TEXT
        .replace("api", "new")
        .replace("revision = 1", "revision = 2");
    put(&demo, PLAN, &changed);
    decide(&demo, "amend", "PLAN-001", &[]);
    pass_review(&demo, "PLAN-001");
    pass_review(&demo, "WP-001");
    judged(&demo, 1, "open_finding");
    let dec = decide(&demo, "approve", "WP-001", &["--scope", "F-1"]);
    let closed = close(blocking(), "invalidated", &dec);
    let run = file_finding(&demo, &closed);
    assert_eq!(run.code, 0, "{run:?}");
    demo.check(&WITH_PASS).report(0);
}

#[test]
fn p22_check_and_closure_resolve_the_same_previously_private_case() {
    let demo = planned("p22-reveal");
    let xml = junit("").replace(
        "</testsuite>",
        r#"<testcase name="new" classname="demo"/></testsuite>"#,
    );
    put(&demo, "out/pass.xml", &xml);
    demo.check(&["--run"]).report(0);
    let names = receipts(&demo.dir.join(".keelume"));
    let id = names[0].strip_suffix(".json").unwrap();
    put(&demo, PLAN, &PLAN_TEXT.replace("::deny", "::new"));
    decide(&demo, "amend", "PLAN-001", &[]);
    pass_review(&demo, "PLAN-001");
    pass_review(&demo, "WP-001");
    demo.check(&[]).report(0);
    let mut found = close(blocking(), "resolved", id);
    found["check"] = json!("unit:demo::new");
    assert_eq!(file_finding(&demo, &found).code, 0);
    demo.check(&[]).report(0);
}

#[test]
fn p22_an_uncommitted_finding_cannot_establish_a_removed_obligation_on_reread() {
    let demo = planned("p22-local-removed");
    let path = demo.dir.join(WP_REVIEW);
    assert_eq!(file_finding(&demo, &blocking()).code, 0);
    let original = fs::read(&path).unwrap();
    let changed = PLAN_TEXT
        .replace("api", "new")
        .replace("revision = 1", "revision = 2");
    put(&demo, PLAN, &changed);
    decide(&demo, "amend", "PLAN-001", &[]);
    pass_review(&demo, "PLAN-001");
    let dec = decide(&demo, "approve", "WP-001", &["--scope", "F-1"]);
    let closed = close(blocking(), "invalidated", &dec);
    file_finding(&demo, &closed).config_error();
    assert_eq!(fs::read(path).unwrap(), original);
    judged(&demo, 2, "open_finding");
}

fn resolved_without_proof(name: &str, severity: &str) -> (Demo, String) {
    let demo = planned(name);
    let (tree, base) = head(&demo);
    let proof = receipt(&tree, &base).to_string();
    put(&demo, STORED, &proof);
    let mut resolved = close(blocking(), "resolved", "EV-0123456789ab");
    resolved["severity"] = json!(severity);
    assert_eq!(file_finding(&demo, &resolved).code, 0);
    // The base carries a non-blocking resolution without its cited receipt.
    fs::remove_file(demo.dir.join(STORED)).unwrap();
    rebase_demo(&demo);
    (demo, proof)
}

#[test]
fn p22_promoting_a_finding_to_blocking_requires_current_proof() {
    for severity in ["minor", "major"] {
        let (demo, proof) = resolved_without_proof("p22-promotion", severity);
        demo.check(&WITH_PASS).report(0);

        let seat = fs::read_to_string(demo.dir.join(WP_REVIEW)).unwrap();
        put(&demo, WP_REVIEW, &seat.replace(severity, "blocking"));
        judged(&demo, 1, "open_finding");
        put(&demo, STORED, &proof);
        demo.check(&[]).report(0);
    }
}

#[test]
fn p22_compact_status_tracks_proof_after_promotion() {
    let (demo, proof) = resolved_without_proof("p22-compact-promotion", "minor");
    // A separate run satisfies the ordinary obligations without supplying the cited receipt.
    demo.check(&["--run"]).report(0);
    let assert_compact = |expected: &[&str]| {
        let view = status(&demo, &["--compact", "--format", "json"]).report(0);
        assert_eq!(view["blockers"], json!(expected));
        assert_eq!(view["pending_count"], expected.len());
    };
    assert_compact(&[]);

    let seat = fs::read_to_string(demo.dir.join(WP_REVIEW)).unwrap();
    put(&demo, WP_REVIEW, &seat.replace("minor", "blocking"));
    assert_compact(&["WP-001/F-1"]);

    put(&demo, STORED, &proof);
    assert_compact(&[]);
}
