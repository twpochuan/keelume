//! P09: the full and compact views of the same judgment.

use super::fixture::{AS_OF, Demo, INV, edit, overlapping, status, withdrawn, write};
use serde_json::json;
use std::fs;

#[test]
fn p09_status_lists_digests_exception_states_and_pending_items() {
    let demo = Demo::new("p09", true, |_| {});
    let run = status(&demo, &["--format", "json"]);
    assert_eq!((run.code, run.stderr.as_str()), (0, ""));
    assert_eq!(run.stdout, P09_STATUS);
    let check = demo.check(&AS_OF).report(0);
    let view = run.report(0);
    assert_eq!(view["policy_digest"], check["policy_digest"]);
    for format in ["text", "markdown"] {
        let run = status(&demo, &["--format", format]);
        assert_eq!((run.code, run.stderr.as_str()), (0, ""));
        let digest = check["policy_digest"].as_str().unwrap();
        let opening = format!("schema_version: 1\npolicy_digest: {digest}\nas_of: 2027-01-15\n");
        assert!(run.stdout.starts_with(&opening), "{format}: {run:?}");
        let exception = r#"{"id":"EXC-001","invariant":"INV-001","state":"active"}"#;
        assert!(run.stdout.contains(exception), "{format}: {run:?}");
    }
    // The role limits permitted commands without changing the project's next step.
    for (role, permitted) in [
        (&[][..], json!(["check"])),
        (&["--role", "maker"], json!(["check"])),
        (&["--role", "verifier"], json!(["check", "review"])),
        (&["--role", "owner"], json!(["check", "decide"])),
    ] {
        let run = status(
            &demo,
            &[&["--compact", "--format", "json"][..], role].concat(),
        );
        assert_eq!((run.code, run.stderr.as_str()), (0, ""));
        let mut expected: serde_json::Value = serde_json::from_str(P09_COMPACT).unwrap();
        expected["next_permitted"] = permitted;
        assert_eq!(run.report(0), expected, "{role:?}");
        if role.is_empty() {
            assert_eq!(run.stdout, P09_COMPACT);
        }
    }
    let lines = "policy_digest: 04a527710f2c52a42270900e841f16dac43b7543b4b613f7d35a9cdc697812e8\n\
                 pending_count: 0\nblockers: []\ntruncated: false\nnext_permitted: [\"check\"]\n\
                 next: check\n";
    for format in ["text", "markdown"] {
        let run = status(&demo, &["--compact", "--format", format]);
        assert_eq!((run.code, run.stdout.as_str()), (0, lines), "{format}");
    }

    // N: eleven pending surfaces give ten blockers, and `status` still exits 0.
    let demo = Demo::new("p09-eleven", false, |files| {
        for n in 1..=9 {
            let surface = format!("s{n:02} = [\"unit:demo::ok\"]\n");
            files.get_mut(INV).unwrap().push_str(&surface);
        }
    });
    let compact = status(&demo, &["--compact", "--format", "json"]).report(0);
    let mut blockers = vec!["INV-001/api".to_owned()];
    blockers.extend((1..=9).map(|n| format!("INV-001/s{n:02}")));
    assert_eq!(compact["pending_count"], 11);
    assert_eq!(compact["blockers"], json!(blockers));
    assert_eq!(compact["truncated"], true);
    let view = status(&demo, &["--format", "json"]).report(0);
    assert_eq!(view["records"][0]["id"], "INV-001");
    assert!(view["records"][0].get("bound_digest").is_none());
    let first = json!({"id": "INV-001/api", "verdict": "INCOMPLETE", "code": "no_evidence"});
    assert_eq!(view["pending"][0], first);
    assert_eq!(view["pending"].as_array().unwrap().len(), 11);

    // A finding is pending under its subject, and `status` exits 0 on a violation.
    let demo = Demo::new("p09-withdrawn", true, withdrawn);
    let view = status(&demo, &["--format", "json"]).report(0);
    let pending = json!([
        {"id": "EXC-001", "verdict": "VIOLATION", "code": "unauthorized_exception"},
        {"id": "INV-001/api", "verdict": "INCOMPLETE", "code": "no_evidence"},
        {"id": "INV-001/worker", "verdict": "INCOMPLETE", "code": "no_evidence"},
    ]);
    assert_eq!(view["pending"], pending);
    let active = json!([{"id": "EXC-001", "invariant": "INV-001", "state": "active"}]);
    assert_eq!(view["exceptions"], active);
    for role in ["maker", "owner", "verifier"] {
        let compact = status(&demo, &["--compact", "--format", "json", "--role", role]).report(0);
        assert_eq!(compact["next"], "decide");
    }
    // A subject with two findings is pending twice but blocks once: a staged protected path
    // marked assume-unchanged.
    let demo = Demo::new("p09-twice", true, |_| {});
    let path = "src/.Keelume/x";
    write(&demo.dir.join(path), "x\n");
    demo.scratch.git(&demo.dir, &["add", path]);
    let hide = ["update-index", "--assume-unchanged", path];
    demo.scratch.git(&demo.dir, &hide);
    let compact = status(&demo, &["--compact", "--format", "json"]).report(0);
    assert_eq!(compact["pending_count"], 2);
    assert_eq!(compact["blockers"], json!([path]));
    assert_eq!(compact["truncated"], false);
    // Truncation counts distinct IDs: nine pending surfaces and that subject make eleven items
    // under ten IDs.
    let demo = Demo::new("p09-ten", false, |files| {
        for n in 1..=7 {
            let surface = format!("s{n:02} = [\"unit:demo::ok\"]\n");
            files.get_mut(INV).unwrap().push_str(&surface);
        }
    });
    write(&demo.dir.join(path), "x\n");
    demo.scratch.git(&demo.dir, &["add", path]);
    demo.scratch.git(&demo.dir, &hide);
    let compact = status(&demo, &["--compact", "--format", "json"]).report(0);
    assert_eq!(compact["pending_count"], 11);
    assert_eq!(compact["blockers"].as_array().unwrap().len(), 10);
    assert_eq!(compact["truncated"], false);

    // A conflicting obligation has no gap, so no code. INV-001 declares EXC-003 before
    // EXC-002, and `status` lists them by ID.
    let demo = Demo::new("p09-overlap", true, |files| {
        overlapping(files);
        edit(INV, "id = \"EXC-001\"", "id = \"EXC-003\"")(files);
    });
    let view = status(&demo, &["--format", "json"]).report(0);
    let pending = json!([
        {"id": "INV-001", "verdict": "CONFLICT", "code": "overlapping_exceptions"},
        {"id": "INV-001/api", "verdict": "CONFLICT", "code": null},
        {"id": "INV-001/worker", "verdict": "CONFLICT", "code": null},
        {"id": "INV-002/api", "verdict": "INCOMPLETE", "code": "no_evidence"},
        {"id": "INV-002/worker", "verdict": "INCOMPLETE", "code": "no_evidence"},
    ]);
    assert_eq!(view["pending"], pending);
    let states = json!([
        {"id": "EXC-002", "invariant": "INV-001", "state": "active"},
        {"id": "EXC-003", "invariant": "INV-001", "state": "active"},
    ]);
    assert_eq!(view["exceptions"], states);
    // An exception's state follows the date, as in the judgment.
    let late = demo.keelume(&["status", "--as-of", "2027-02-05", "--format", "json"]);
    let states = json!([
        {"id": "EXC-002", "invariant": "INV-001", "state": "active"},
        {"id": "EXC-003", "invariant": "INV-001", "state": "expired"},
    ]);
    assert_eq!(late.report(0)["exceptions"], states);
    let early = demo.keelume(&["status", "--as-of", "2027-01-01", "--format", "json"]);
    assert_eq!(early.report(0)["exceptions"][1]["state"], "upcoming");

    // N: no root, or one only in `HEAD`, is the configuration error of `check`.
    let demo = Demo::new("p09-unconfigured", false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
    });
    let reason = demo.keelume(&["status"]).config_error();
    assert_eq!(reason, demo.keelume(&["check"]).config_error());
    let demo = Demo::new("p09-deleted", false, |_| {});
    fs::remove_dir_all(demo.dir.join(".keelume")).expect("the root is on disk");
    let reason = demo.keelume(&["status"]).config_error();
    assert_eq!(reason, "the head side has no governance root");
    assert_eq!(reason, demo.keelume(&["check"]).config_error());
}

/// The full `status` view of the Waived fixture. The record digests are SHA-256 of the
/// records' compact JSON, computed apart from Keelume.
pub(super) const P09_STATUS: &str = r#"{
  "schema_version": 1,
  "policy_digest": "04a527710f2c52a42270900e841f16dac43b7543b4b613f7d35a9cdc697812e8",
  "as_of": "2027-01-15",
  "records": [
    {
      "id": "DEC-0001",
      "digest": "7169e5897bb726be626c8da1e6d7d1df1abb7ceae7e3b37f4f9d7cda54298f29"
    },
    {
      "id": "INV-001",
      "digest": "15df43513829b7f5afadc945359d743c0e8c41b9ca4b38c94e3ed4f5e536c6f9",
      "bound_digest": "b1227fac8c7a4b642b9aaf39fbfe509370986033bccb175ec57c0d743c067059"
    },
    {
      "id": "demo",
      "digest": "36fef6858142101acf1fcc4f0aaa1b79ca7526d4ecd06773785e5f21e2342044"
    }
  ],
  "exceptions": [
    {
      "id": "EXC-001",
      "invariant": "INV-001",
      "state": "active"
    }
  ],
  "pending": []
}
"#;

const P09_COMPACT: &str = r#"{
  "policy_digest": "04a527710f2c52a42270900e841f16dac43b7543b4b613f7d35a9cdc697812e8",
  "pending_count": 0,
  "blockers": [],
  "truncated": false,
  "next_permitted": [
    "check"
  ],
  "next": "check"
}
"#;
