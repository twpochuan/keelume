//! P04 to P06: waivers, revision changes and stable record digests.

use super::fixture::{
    AS_OF, DEC, DEC2, DEC3, Demo, INV, SHARPER, STATEMENT, Variant, amend, decision, demo_files,
    edit, fault, overlapping, put, raised, rewrite, withdrawn, write,
};
use super::{WITH_PASS, codes, renew};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, time::SystemTime};

/// Today in UTC, by the civil-from-days algorithm.
fn today() -> String {
    let seconds = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("after 1970");
    let shifted = seconds.as_secs() / 86_400 + 719_468;
    let (era, day_of_era) = (shifted / 146_097, shifted % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month + 2) / 5 + 1;
    let month = (month + 2) % 12 + 1;
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

#[test]
fn p04_a_waived_invariant_passes_alike_in_every_format() {
    let demo = Demo::new("p04", true, |_| {});
    let run = demo.check(&AS_OF);
    assert_eq!((run.code, run.stderr.as_str()), (0, ""));
    assert_eq!(run.stdout, P04_REPORT);
    // Inputs are counted, but a waived surface cites none of them.
    let report = demo.check(&[&AS_OF[..], &WITH_PASS].concat()).report(0);
    assert_eq!(report["counts"]["passed"], 2);
    for obligation in report["obligations"].as_array().unwrap() {
        assert_eq!(obligation["evidence_method"], "none");
        assert_eq!(obligation["evidence"], json!([]));
    }
    for format in ["text", "markdown"] {
        let run = demo.keelume(&[
            "check",
            "--base",
            "B",
            "--as-of",
            "2027-01-15",
            "--format",
            format,
        ]);
        assert_eq!((run.code, run.stderr.as_str()), (0, ""));
        assert!(
            run.stdout
                .starts_with("schema_version: 1\ntrust_tier: advisory-in-repo\n")
        );
        assert!(run.stdout.contains("\ncounts: null\n"));
        assert!(run.stdout.contains("\nverdict: PASS\n"));
    }

    // N: without the exception each check-list entry lacks evidence, on any date. The default
    // date is today in UTC.
    let demo = Demo::new("p04-n", false, |_| {});
    let before = today();
    let report = demo.check(&[]).report(2);
    assert!([before, today()].contains(&report["as_of"].as_str().unwrap().to_owned()));
    let gaps: Vec<&Value> = report["obligations"].as_array().unwrap().iter().collect();
    assert_eq!(gaps.len(), 2);
    for (obligation, (id, entry)) in gaps.iter().zip([("api", "ok"), ("worker", "deny")]) {
        assert_eq!(obligation["id"], format!("INV-001/{id}"));
        assert_eq!(obligation["verdict"], "INCOMPLETE");
        let missing = json!([{"code": "no_evidence", "id": format!("unit:demo::{entry}")}]);
        assert_eq!(obligation["missing"], missing);
    }
}

/// The whole report, so that a green run on every CI host shows it is alike on all targets.
pub(super) const P04_REPORT: &str = r#"{
  "schema_version": 1,
  "trust_tier": "advisory-in-repo",
  "governance_changes": [],
  "policy_digest": "04a527710f2c52a42270900e841f16dac43b7543b4b613f7d35a9cdc697812e8",
  "counts": null,
  "tree_sha": "cffb1e760ddb96ea6d7815e90ae2b6b515fa3971",
  "as_of": "2027-01-15",
  "verdict": "PASS",
  "obligations": [
    {
      "id": "INV-001/api",
      "verdict": "PASS",
      "evidence_method": "none",
      "evidence": [],
      "missing": [],
      "witnesses": [],
      "overlap": []
    },
    {
      "id": "INV-001/worker",
      "verdict": "PASS",
      "evidence_method": "none",
      "evidence": [],
      "missing": [],
      "witnesses": [],
      "overlap": []
    }
  ],
  "findings": [],
  "notices": []
}
"#;

#[test]
fn p05_an_exception_waives_only_while_active_and_authorized() {
    let demo = Demo::new("p05", true, |_| {});
    for day in ["2027-01-02", "2027-01-31"] {
        assert_eq!(demo.check(&["--as-of", day]).report(0)["verdict"], "PASS");
    }
    for (day, code) in [("2027-01-01", "upcoming"), ("2027-02-01", "expired")] {
        let report = demo.check(&["--as-of", day]).report(2);
        assert_eq!(codes(&report, "notices"), [format!("{code} EXC-001")]);
        assert!(codes(&report, "findings").is_empty());
    }

    let other_dates: Variant = |files| {
        files.insert(DEC, decision("DEC-0001", "2027-01-02", "2027-02-28"));
    };
    for (name, vary) in [("p05-dates", other_dates), ("p05-withdrawn", withdrawn)] {
        let demo = Demo::new(name, true, vary);
        let report = demo.check(&AS_OF).report(2);
        let found = ["unauthorized_exception EXC-001"];
        assert_eq!(codes(&report, "findings"), found, "{name}");
        assert_eq!(report["obligations"][0]["verdict"], "INCOMPLETE");
        // With `pass`, the obligations pass and the finding sets the exit.
        let report = demo.check(&[&AS_OF[..], &WITH_PASS].concat()).report(1);
        assert_eq!(codes(&report, "findings"), found, "{name}");
        assert_eq!(report["obligations"][0]["verdict"], "PASS");
    }
    for (name, from, to) in [
        ("p05-target", "target = \"INV-001\"", "target = \"INV-002\""),
        ("p05-action", "\"exception\"", "\"approve\""),
        ("p05-revision", "target_revision = 1", "target_revision = 2"),
        ("p05-no-revision", "target_revision = 1\n", ""),
    ] {
        let report = Demo::new(name, true, edit(DEC, from, to))
            .check(&AS_OF)
            .report(2);
        let found = ["unauthorized_exception EXC-001"];
        assert_eq!(codes(&report, "findings"), found, "{name}");
    }

    let missing = |files: &mut BTreeMap<&str, String>| {
        files.remove(DEC);
    };
    fault("p05-missing", missing, "invariants/INV-001.toml");

    let report = Demo::new("p05-overlap", true, overlapping)
        .check(&AS_OF)
        .report(2);
    assert_eq!(report["verdict"], "CONFLICT");
    assert_eq!(
        codes(&report, "findings"),
        ["overlapping_exceptions INV-001"]
    );
    let obligations = report["obligations"].as_array().unwrap();
    assert_eq!(obligations.len(), 4);
    for obligation in &obligations[..2] {
        assert_eq!(obligation["verdict"], "CONFLICT");
        assert_eq!(
            obligation["witnesses"],
            json!(["EXC-001/DEC-0001", "EXC-002/DEC-0002"])
        );
        assert_eq!(obligation["overlap"], json!(["2027-01-10", "2027-01-31"]));
    }
    for obligation in &obligations[2..] {
        assert_eq!(obligation["verdict"], "INCOMPLETE");
        assert_eq!(obligation["witnesses"], json!([]));
    }
}

#[test]
fn p06_a_revision_rises_with_any_change_but_to_check_lists_and_exceptions() {
    let demo = Demo::new("p06", true, |_| {});
    let digest = renew(&demo, &raised(), 2);
    let head = BTreeMap::from([(DEC2, amend(2, &digest))]);
    demo.scratch.commit(&demo.dir, &head, "H raises INV-001");
    let report = demo.check(&AS_OF).report(0);
    assert_eq!(report["verdict"], "PASS");
    let changes = json!([
        {"id": "DEC-0002", "change": "added"},
        {"id": "DEC-0003", "change": "added"},
        {"id": "INV-001", "change": "modified"},
    ]);
    assert_eq!(report["governance_changes"], changes);
    // CRLF, comments and key order change no digest.
    for path in [INV, DEC2, DEC3] {
        let text = fs::read_to_string(demo.dir.join(path)).unwrap();
        put(&demo, path, &rewrite(&text));
    }
    assert_eq!(demo.check(&AS_OF).report(0), report);

    // N: even with a valid amend, naming the original decision cannot waive the new revision.
    put(&demo, INV, &raised());
    let report = demo.check(&[&AS_OF[..], &WITH_PASS].concat()).report(1);
    assert_eq!(
        codes(&report, "findings"),
        ["unauthorized_exception EXC-001"]
    );

    // N: the same change with the revision kept, though both decisions match it.
    let demo = Demo::new("p06-n", true, |_| {});
    let kept = demo_files(true)[INV].replace(STATEMENT, SHARPER);
    let digest = renew(&demo, &kept, 1);
    let head = BTreeMap::from([(DEC2, amend(1, &digest))]);
    demo.scratch
        .commit(&demo.dir, &head, "H keeps the revision");
    let report = demo.check(&AS_OF).report(1);
    assert_eq!(codes(&report, "findings"), ["revision_not_raised INV-001"]);
}

#[test]
fn record_digests_ignore_comments_key_order_layout_and_line_endings() {
    let demo = Demo::new("digests", true, |_| {});
    let before = demo.check(&AS_OF).report(0);
    write(&demo.dir.join(INV), &rewrite(&demo_files(true)[INV]));
    let after = demo.check(&AS_OF).report(0);
    assert_eq!(after["governance_changes"], json!([]));
    assert_eq!(after["policy_digest"], before["policy_digest"]);

    // A multi-line string keeps its line breaks, but not their CRLF form. No decision backs
    // the change (GUARD-01).
    let multi_line = demo_files(false)[INV]
        .replace("revision = 1", "revision = 2")
        .replace(
            STATEMENT,
            "statement = \"\"\"\nEvery demo request is authorized\nbefore it is served.\"\"\"",
        );
    write(&demo.dir.join(INV), &multi_line);
    let given = [&AS_OF[..], &WITH_PASS].concat();
    let lf = demo.check(&given).report(1);
    write(&demo.dir.join(INV), &multi_line.replace('\n', "\r\n"));
    let crlf = demo.check(&given).report(1);
    assert_eq!(crlf["policy_digest"], lf["policy_digest"]);

    fs::remove_file(demo.dir.join(INV)).expect("INV-001 is on disk");
    let report = demo.check(&AS_OF).report(2);
    let deleted = json!([{"id": "INV-001", "change": "deleted"}]);
    assert_eq!(report["governance_changes"], deleted);
    let found = ["unauthorized_change INV-001", "no_active_commitments demo"];
    assert_eq!(codes(&report, "findings"), found);
}
