//! P19, P20 and P23. Inspect committed digests, persisted decisions and the effect of each
//! decision on a separate invocation of the compiled binary.

use super::fixture::{
    DEC, DEC2, DEC3, DEMO_BOUND, Demo, INV, PROJECT, SHARPER, STATEMENT, demo_files, put, status,
};
use super::planned::*;
use super::{WITH_PASS, codes, printed, receipts, taken};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs, thread,
    time::{Duration, Instant},
};

fn impact(demo: &Demo, before: &str, after: &str, code: i32) -> Value {
    demo.keelume(&["impact", before, after, "--format", "json"])
        .report(code)
}

fn entry<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .unwrap_or_else(|| panic!("missing {id} in {report}"))
}

#[test]
fn p19_impact_separates_the_requirement_and_the_checks_that_verify_it() {
    let demo = unreviewed("p19-impact", |_| {});
    let files = demo_files(false);
    let compare = || {
        commit(&demo);
        impact(&demo, "B", "HEAD", 0)
    };
    let unused = "\n[checks.unused]\ncommand = [\"other\"]\nformat = \"junit\"\n";
    put(&demo, PROJECT, &format!("{}{unused}", files[PROJECT]));
    put(&demo, INV, &files[INV].replace("unit:demo::ok", "unit:ok"));
    let report = compare();
    let inv = entry(&report, "INV-001");
    assert_eq!(inv["class"], "verification_only_changed");
    for side in ["base", "head"] {
        for digest in ["requirement_digest", "verification_digest"] {
            assert_eq!(inv[side][digest].as_str().unwrap().len(), 64);
        }
    }
    assert_eq!(
        inv["base"]["requirement_digest"],
        inv["head"]["requirement_digest"]
    );
    assert_ne!(
        inv["base"]["verification_digest"],
        inv["head"]["verification_digest"]
    );
    assert_eq!(entry(&report, "REQ-01")["class"], "unchanged");

    // A second requirement and a new Plan revision cannot change the first one's digests.
    let mut revised = BTreeMap::from([(PLAN, PLAN_TEXT.to_owned())]);
    second_wp(&mut revised);
    let title = revised[PLAN]
        .replace("Demo requests", "Updated requests")
        .replacen("revision = 1", "revision = 2", 1);
    put(&demo, PLAN, &title);
    put(&demo, INV, &files[INV].replace(STATEMENT, SHARPER));
    let report = compare();
    assert_eq!(entry(&report, "INV-001")["class"], "requirement_changed");
    assert_eq!(entry(&report, "REQ-01")["class"], "unchanged");
    assert_eq!(entry(&report, "REQ-02")["class"], "requirement_changed");
    assert!(entry(&report, "REQ-02")["base"].is_null());
    let reverse = impact(&demo, "HEAD", "B", 0);
    assert_eq!(entry(&reverse, "REQ-02")["class"], "removed");

    put(&demo, INV, &files[INV].replace("active", "withdrawn"));
    put(
        &demo,
        PROJECT,
        &files[PROJECT].replace("emit.py", "test.py"),
    );
    let report = compare();
    assert_eq!(entry(&report, "INV-001")["class"], "removed");
    assert_eq!(
        entry(&report, "REQ-01")["class"],
        "verification_only_changed"
    );

    // Keep all the same names but exchange the positive and negative cases.
    put(&demo, PROJECT, &files[PROJECT]);
    let swapped = PLAN_TEXT
        .replace("::ok", "::tmp")
        .replace("::deny", "::ok")
        .replace("::tmp", "::deny");
    put(&demo, PLAN, &swapped);
    let report = compare();
    assert_eq!(
        entry(&report, "REQ-01")["class"],
        "verification_only_changed"
    );
    for format in ["text", "markdown"] {
        let run = demo.keelume(&["impact", "B", "HEAD", "--format", format]);
        assert_eq!(run.code, 0);
        assert!(run.stdout.contains("REQ-01") && run.stdout.contains("verification_only_changed"));
        assert!(
            run.stdout.contains("requirement_digest") && run.stdout.contains("verification_digest")
        );
    }
}

#[test]
fn p19_impact_requires_a_governance_root() {
    let demo = Demo::new("p19-no-root", false, |files| {
        files.retain(|name, _| !name.starts_with(".keelume/"));
    });
    let error = demo.keelume(&["impact", "B", "HEAD"]).config_error();
    assert!(error.contains("no governance root"));
}

#[test]
fn p19_a_bad_ref_beats_a_bad_record_on_either_side() {
    let demo = unreviewed("p19-unknown", |_| {});
    put(&demo, PLAN, "not a table");
    commit(&demo);
    for (before, after, side) in [("B", "HEAD", "head"), ("HEAD", "B", "base")] {
        let report = impact(&demo, before, after, 2);
        assert_eq!(report["unknown_sides"], json!([side]));
        assert_eq!(entry(&report, "REQ-01")["class"], "unknown");
    }
    let both = impact(&demo, "HEAD", "HEAD", 2);
    assert_eq!(both["unknown_sides"], json!(["base", "head"]));
    for refs in [["HEAD", "bad-ref"], ["bad-ref", "HEAD"]] {
        demo.keelume(&["impact", refs[0], refs[1]]).config_error();
    }
}

#[test]
fn p19_external_root_uses_both_refs_from_its_own_repository() {
    let demo = Demo::new("p19-external", false, |_| {});
    let dir = demo.scratch.repo("policy");
    let root = dir.join("root");
    let mut records = BTreeMap::new();
    for (path, text) in demo_files(false) {
        if let Some(name) = path.strip_prefix(".keelume/") {
            records.insert(name, text);
        }
    }
    demo.scratch.commit(&root, &records, "Add policy");
    demo.scratch.git(&dir, &["tag", "B"]);
    let inv = "invariants/INV-001.toml";
    records.insert(inv, records[inv].replace(STATEMENT, SHARPER));
    demo.scratch.commit(&root, &records, "Change a requirement");
    // A broken working file must be irrelevant when reading two committed revisions.
    fs::write(root.join(inv), "broken").unwrap();
    let args = [
        "impact",
        "B",
        "HEAD",
        "--format",
        "json",
        "--governance-dir",
        root.to_str().unwrap(),
    ];
    let report = demo.keelume(&args).report(0);
    assert_eq!(entry(&report, "INV-001")["class"], "requirement_changed");
}

#[test]
fn p20_decisions_bind_real_targets_and_preserve_quoted_text() {
    let demo = Demo::new("p20-exception", false, |_| {});
    let args = [
        "--scope",
        "window",
        "--valid-from",
        "2027-01-02",
        "--expires",
        "2027-01-31",
    ];
    assert_eq!(decide(&demo, "exception", "INV-001", &args), "DEC-0001");
    let record = read(&demo, DEC);
    assert_eq!(record["schema_version"].as_integer(), Some(1));
    assert_eq!(record["target_revision"].as_integer(), Some(1));
    assert_eq!(record["target_digest"].as_str(), Some(DEMO_BOUND));
    assert_eq!(record["expires_on"].as_str(), Some("2027-01-31"));
    put(&demo, INV, &demo_files(true)[INV]);
    assert_eq!(
        demo.check(&["--as-of", "2027-01-02"]).report(0)["counts"],
        Value::Null
    );

    let reason = "Check \"this\" version\nin full";
    let args = [
        "decide",
        "release",
        "--target",
        "demo",
        "--by",
        "alice",
        "--reason",
        reason,
        "--scope",
        "candidate",
    ];
    let output = demo.keelume(&args);
    assert_eq!(output.stdout, "DEC-0002\n", "{output:?}");
    let record = read(&demo, DEC2);
    assert_eq!(record["reason"].as_str(), Some(reason));
    assert!(!record.contains_key("target_revision"));
    assert_eq!(
        record["target_digest"].as_str().unwrap(),
        printed(&demo, "demo")
    );
}

#[test]
fn p20_bad_decision_fields_cannot_authorize_a_plan_or_start_a_run() {
    let demo = Demo::new("p20-invalid-fields", false, |_| {});
    put(&demo, PLAN, PLAN_TEXT);
    put(&demo, WP, WP_TEXT);
    pass_review(&demo, "PLAN-001");
    pass_review(&demo, "WP-001");
    decide(&demo, "approve", "WP-001", &[]);
    let args = ["--run", "--report-dir", "out/report"];
    let path = demo.dir.join(DEC2);
    for (by, reason) in [("   ", "ok"), ("a b", "ok"), ("alice", "   ")] {
        demo.keelume(&[
            "decide", "approve", "--target", "PLAN-001", "--by", by, "--reason", reason,
        ])
        .config_error();
        assert!(fs::metadata(&path).is_err());
    }
    assert_eq!(decide(&demo, "approve", "PLAN-001", &[]), "DEC-0002");
    let valid = fs::read_to_string(&path).unwrap();
    let rebind = valid
        .replace("approve", "rebind")
        .replace("PLAN-001", "ISS-001");
    for invalid in [
        valid.replace("alice", ""),
        valid.replace("alice", "   "),
        valid.replace("alice", "a b"),
        valid.replace("PLAN-001", "bad target"),
        valid.replace("Accepted", "   "),
        format!("{valid}valid_from = '2027-02-29'\n"),
        format!("{valid}scope = \"   \"\n"),
        format!("{valid}rebinds = [{{from = 'old', to = 'new'}}]\n"),
        format!("{rebind}rebinds = []\n"),
        format!("{rebind}rebinds = [{{from = 'old', to = 'bad name'}}]\n"),
        rebind,
    ] {
        put(&demo, DEC2, &invalid);
        let error = demo.check(&args).config_error();
        assert!(error.starts_with("decisions/DEC-0002.toml:"));
        assert_eq!(fs::read_to_string(&path).unwrap(), invalid);
        assert_eq!(taken(&demo), "");
        assert!(receipts(&demo.dir.join(".keelume")).is_empty());
        assert!(fs::metadata(demo.dir.join("out/report")).is_err());
    }
    put(&demo, DEC2, &valid);
    demo.check(&args).report(0);
    assert_eq!(taken(&demo), "emit.py\n");
    assert_eq!(receipts(&demo.dir.join(".keelume")).len(), 1);
}

#[test]
fn p20_rejected_decisions_do_not_allocate_numbers() {
    let demo = Demo::new("p20-errors", false, |_| {});
    let invalid = |action, target, more: &[&str]| {
        let args = [
            "decide", action, "--target", target, "--by", "alice", "--reason", "r",
        ];
        demo.keelume(&[&args[..], more].concat()).config_error();
        assert!(fs::metadata(demo.dir.join(DEC)).is_err());
    };
    invalid("approve", "INV-009", &[]);
    invalid("approve", "INV-001", &["--scope", "  "]);
    invalid("approve", "INV-001", &["--rebind", "old=new"]);
    invalid("release", "demo", &[]);
    invalid("rebind", "INV-001", &["--rebind", "INV-001=INV-002"]);
    invalid("exception", "INV-001", &[]);
    for until in ["2027-01-01", "2027-01-02", "2027-02-29"] {
        invalid(
            "exception",
            "INV-001",
            &[
                "--scope",
                "window",
                "--valid-from",
                "2027-01-02",
                "--expires",
                until,
            ],
        );
    }
    assert_eq!(decide(&demo, "approve", "demo", &[]), "DEC-0001");
}

#[test]
fn p20_writers_fill_the_first_gap_without_overwriting_concurrent_decisions() {
    let demo = Demo::new("p20-concurrent", false, |_| {});
    let mut ids = thread::scope(|scope| {
        let first = scope.spawn(|| decide(&demo, "approve", "INV-001", &[]));
        let other = decide(&demo, "approve", "demo", &[]);
        [first.join().unwrap(), other]
    });
    ids.sort();
    assert_eq!(ids, ["DEC-0001", "DEC-0002"]);
    let mut targets =
        [DEC, DEC2].map(|path| read(&demo, path)["target"].as_str().unwrap().to_owned());
    targets.sort();
    assert_eq!(targets, ["INV-001", "demo"]);
    let second = fs::read(demo.dir.join(DEC2)).unwrap();
    fs::remove_file(demo.dir.join(DEC)).unwrap();
    assert_eq!(decide(&demo, "approve", "INV-001", &[]), "DEC-0001");
    assert_eq!(fs::read(demo.dir.join(DEC2)).unwrap(), second);
    assert!(fs::metadata(demo.dir.join(DEC3)).is_err());
}

#[test]
fn p20_a_writer_waits_for_the_root_lock_and_preserves_existing_decisions() {
    let demo = Demo::new("p20-locked", true, |_| {});
    let lock = fs::File::create(demo.dir.join(".keelume/.keelume.lock")).unwrap();
    lock.lock().unwrap();
    let original = fs::read(demo.dir.join(DEC)).unwrap();
    let start = Instant::now();
    let run = demo.keelume(&[
        "decide", "approve", "--target", "INV-001", "--by", "alice", "--reason", "r",
    ]);
    assert!(start.elapsed() >= Duration::from_secs(10));
    assert_eq!(run.config_error(), "the governance root is locked");
    assert_eq!(fs::read(demo.dir.join(DEC)).unwrap(), original);
    assert!(fs::metadata(demo.dir.join(DEC2)).is_err());
}

const ISSUE: &str = ".keelume/issues/ISS-001.toml";
const DEFERRED: &str = r#"schema_version = 1
id = "ISS-001"
revision = 1
title = "Review the request checks"
status = "deferred"
origin_ref = "REQ-01"
user_origin = "Original request"
current_binding = "REQ-01"
reason = "Wait for the next version"
revisit_conditions = "Before release"
"#;

fn issue(demo: &Demo, code: i32) -> Vec<String> {
    let args = [&WITH_PASS[..], &["--wp", "WP-001"]].concat();
    codes(&demo.check(&args).report(code), "findings")
}

#[test]
fn p23_deferred_issues_remain_visible_and_open_issues_follow_the_selection() {
    let demo = planned("p23-status");
    put(&demo, ISSUE, DEFERRED);
    assert!(issue(&demo, 0).is_empty());
    let view = status(&demo, &["--format", "json"]).report(0);
    assert_eq!(view["deferred"], json!(["ISS-001"]));
    assert!(status(&demo, &[]).stdout.contains("deferred"));
    for key in ["reason", "revisit_conditions"] {
        let text = DEFERRED
            .lines()
            .filter(|line| !line.starts_with(key))
            .collect::<Vec<_>>();
        put(&demo, ISSUE, &text.join("\n"));
        demo.check(&WITH_PASS).config_error();
    }
    let open = DEFERRED.replace("deferred", "open");
    for binding in ["REQ-01", "WP-001", "INV-001", "PLAN-001"] {
        let bound = open.replace(
            "current_binding = \"REQ-01\"",
            &format!("current_binding = \"{binding}\""),
        );
        put(&demo, ISSUE, &bound);
        let report = demo.check(&WITH_PASS).report(1);
        assert_eq!(codes(&report, "findings"), ["open_issue ISS-001"]);
        if binding == "PLAN-001" {
            assert!(issue(&demo, 0).is_empty());
        }
    }
    put(&demo, ISSUE, &open.replace("open", "resolved"));
    assert!(issue(&demo, 0).is_empty());
}

#[test]
fn p23_a_rebind_requires_the_exact_pair_and_new_revision_and_digest() {
    let demo = setup("p23-rebind", |files| {
        files.insert(ISSUE, DEFERRED.to_owned());
    });
    let moved = DEFERRED.replace("revision = 1", "revision = 2").replace(
        "current_binding = \"REQ-01\"",
        "current_binding = \"WP-001\"",
    );
    put(&demo, ISSUE, &moved);
    assert_eq!(issue(&demo, 1), ["issue_changed ISS-001"]);
    let args = [
        "decide", "rebind", "--target", "ISS-001", "--by", "alice", "--reason", "r",
    ];
    demo.keelume(&args).config_error();
    decide(&demo, "rebind", "ISS-001", &["--rebind", "PLAN-001=WP-001"]);
    assert_eq!(issue(&demo, 1), ["issue_changed ISS-001"]);
    let bound = ["--rebind", "REQ-01=WP-001"];
    assert_eq!(decide(&demo, "rebind", "ISS-001", &bound), "DEC-0002");
    let record = read(&demo, DEC2);
    assert_eq!(record["target_revision"].as_integer(), Some(2));
    assert_eq!(
        record["target_digest"].as_str().unwrap(),
        printed(&demo, "ISS-001")
    );
    assert!(issue(&demo, 0).is_empty());
    put(
        &demo,
        ISSUE,
        &moved.replace("Before release", "After release"),
    );
    assert_eq!(issue(&demo, 1), ["issue_changed ISS-001"]);
    put(&demo, ISSUE, &moved);
    decide(&demo, "withdraw", "DEC-0002", &[]);
    assert_eq!(issue(&demo, 1), ["issue_changed ISS-001"]);
}

#[test]
fn p23_provenance_deletion_withdrawal_and_revision_guards() {
    let demo = setup("p23-origin", |files| {
        files.insert(ISSUE, DEFERRED.to_owned());
    });
    let revised = DEFERRED.replace("revision = 1", "revision = 2");
    for change in [
        revised.replace("Original request", "Different request"),
        revised.replacen("REQ-01", "INV-001", 1),
        revised.replace("deferred", "withdrawn"),
    ] {
        put(&demo, ISSUE, &change);
        assert_eq!(issue(&demo, 1), ["issue_changed ISS-001"]);
    }
    fs::remove_file(demo.dir.join(ISSUE)).unwrap();
    assert_eq!(issue(&demo, 1), ["issue_changed ISS-001"]);
    put(&demo, ISSUE, &DEFERRED.replace("deferred", "resolved"));
    assert_eq!(issue(&demo, 1), ["revision_not_raised ISS-001"]);
    put(&demo, ISSUE, DEFERRED);
    decide(&demo, "withdraw", "ISS-001", &[]);
    put(&demo, ISSUE, &revised.replace("deferred", "withdrawn"));
    assert!(issue(&demo, 0).is_empty());
}
