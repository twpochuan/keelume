//! P16: decisions authorizing changes to governance records.

use super::fixture::{
    AS_OF, DEC, DEC2, DEC3, DEC4, DEMO_BOUND, Demo, INV, INV2, PROJECT, amend, decision,
    demo_files, put, raised, ruling, second,
};
use super::{STORED, WITH_PASS, codes, printed, receipt, renew};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs};

/// A receipt of `unit` for another tree than the fixture's, which credits nothing.
fn foreign() -> Value {
    receipt(&"0".repeat(40), &"0".repeat(40))
}

/// P16's `B`: Waived, with an active INV-002 and a receipt committed.
fn p16(files: &mut BTreeMap<&str, String>) {
    files.insert(INV2, second("active", 1));
    files.insert(STORED, foreign().to_string());
}

/// A change to the head side given the new bound digest.
type Change = fn(&Demo, &str);

/// P16 with `B` varied and the head side's root changed in the work tree: the report of
/// `check` with `pass`, which exits with `code`.
fn guarded(
    name: &str,
    vary: impl FnOnce(&mut BTreeMap<&str, String>),
    change: impl FnOnce(&Demo),
    code: i32,
) -> Value {
    let demo = Demo::new(name, true, |files| {
        p16(files);
        vary(files);
    });
    change(&demo);
    demo.check(&[&AS_OF[..], &WITH_PASS].concat()).report(code)
}

#[test]
fn p16_an_invariant_changed_beyond_its_exceptions_needs_a_live_amend_of_its_bound_digest() {
    // C: P06's `H`, its amend's digest taken without EXC-001; another decision on the amend
    // than a `withdraw` leaves it live.
    let approved = |demo: &Demo| {
        let approve = ruling("DEC-0004", "approve", "DEC-0002", None, &"0".repeat(64));
        put(demo, DEC4, &approve);
    };
    for (name, more) in [("p16", None), ("p16-approved", Some(approved))] {
        let report = guarded(
            name,
            |_| {},
            |demo| {
                let digest = renew(demo, &raised(), 2);
                put(demo, DEC2, &amend(2, &digest));
                more.into_iter().for_each(|more| more(demo));
            },
            0,
        );
        assert_eq!(report["verdict"], "PASS", "{name}");
        let changes = report["governance_changes"].as_array().unwrap();
        let modified = json!({"id": "INV-001", "change": "modified"});
        assert!(changes.contains(&modified), "{name}: {changes:?}");
    }

    // N: no amend, or a stale one: binding the digest with EXC-001, the base side's, or the
    // base revision, or withdrawn.
    let cases: [(&str, Change); 5] = [
        ("p16-none", |_, _| {}),
        ("p16-exceptions", |demo, _| {
            put(demo, DEC2, &amend(2, &printed(demo, "INV-001")));
        }),
        ("p16-base", |demo, _| put(demo, DEC2, &amend(2, DEMO_BOUND))),
        ("p16-revision", |demo, digest| {
            put(demo, DEC2, &amend(1, digest));
        }),
        ("p16-not-live", |demo, digest| {
            put(demo, DEC2, &amend(2, digest));
            let withdraw = ruling("DEC-0004", "withdraw", "DEC-0002", None, &"0".repeat(64));
            put(demo, DEC4, &withdraw);
        }),
    ];
    for (name, decide) in cases {
        let change = |demo: &Demo| {
            let digest = renew(demo, &raised(), 2);
            decide(demo, &digest);
        };
        let report = guarded(name, |_| {}, change, 1);
        let mut found = vec!["unauthorized_change INV-001"];
        if name == "p16-not-live" {
            found.insert(0, "withdrawal_mismatch DEC-0004");
        }
        assert_eq!(codes(&report, "findings"), found, "{name}");
    }

    // SPEC G2: a check list is part of the bound digest, though its edit keeps the revision
    // (STORE-05), so the amend binds the same revision.
    let listed = || demo_files(true)[INV].replace("[\"unit:demo::deny\"]", "[\"unit\"]");
    let new_list = |demo: &Demo| {
        renew(demo, &listed(), 1);
    };
    let report = guarded("p16-list-n", |_| {}, new_list, 1);
    assert_eq!(codes(&report, "findings"), ["unauthorized_change INV-001"]);
    let change = |demo: &Demo| {
        let digest = renew(demo, &listed(), 1);
        put(demo, DEC2, &amend(1, &digest));
    };
    // Keeping the revision does not keep the old waiver valid for the new list.
    let stale = |demo: &Demo| {
        change(demo);
        put(demo, INV, &listed());
    };
    let report = guarded("p16-list-stale", |_| {}, stale, 1);
    assert_eq!(
        codes(&report, "findings"),
        ["unauthorized_exception EXC-001"]
    );
    let report = guarded("p16-list", |_| {}, change, 0);
    assert_eq!(report["findings"], json!([]));
}

#[test]
fn p16_a_deleted_or_newly_withdrawn_invariant_needs_a_live_withdraw_instead() {
    let withdraw = |demo: &Demo| {
        let digest = printed(demo, "INV-002");
        let decision = ruling("DEC-0002", "withdraw", "INV-002", Some(1), &digest);
        put(demo, DEC2, &decision);
    };
    let deleted = |demo: &Demo| fs::remove_file(demo.dir.join(INV2)).expect("INV-002 is on disk");
    let withdrawn = |demo: &Demo| put(demo, INV2, &second("withdrawn", 2));
    // C: deleting INV-002, or withdrawing it, with a live `withdraw`.
    let report = guarded(
        "p16-deleted",
        |_| {},
        |demo| {
            withdraw(demo);
            deleted(demo);
        },
        0,
    );
    let changes = json!([
        {"id": "DEC-0002", "change": "added"},
        {"id": "INV-002", "change": "deleted"},
    ]);
    assert_eq!(report["governance_changes"], changes);
    let change = |demo: &Demo| {
        withdraw(demo);
        withdrawn(demo);
    };
    let report = guarded("p16-withdraw", |_| {}, change, 0);
    assert_eq!(report["findings"], json!([]));

    // N: either unbacked, or withdrawn with a matching amend instead.
    let unauthorized = ["unauthorized_change INV-002"];
    let report = guarded("p16-deleted-n", |_| {}, deleted, 1);
    assert_eq!(codes(&report, "findings"), unauthorized);
    let report = guarded("p16-withdrawn-n", |_| {}, withdrawn, 1);
    assert_eq!(codes(&report, "findings"), unauthorized);
    let amended = |demo: &Demo| {
        withdrawn(demo);
        let digest = printed(demo, "INV-002");
        put(
            demo,
            DEC2,
            &ruling("DEC-0002", "amend", "INV-002", Some(2), &digest),
        );
    };
    let report = guarded("p16-amended-n", |_| {}, amended, 1);
    assert_eq!(codes(&report, "findings"), unauthorized);

    // SPEC G5: a withdrawn INV-002 made active needs the amend of any other change; the
    // bound digest of an invariant without exceptions is the digest `status` prints.
    let inactive = |files: &mut BTreeMap<&str, String>| {
        files.insert(INV2, second("withdrawn", 1));
    };
    let reactivated = |demo: &Demo| put(demo, INV2, &second("active", 2));
    let report = guarded("p16-reactivated-n", inactive, reactivated, 1);
    assert_eq!(codes(&report, "findings"), unauthorized);
    let change = |demo: &Demo| {
        reactivated(demo);
        let digest = printed(demo, "INV-002");
        put(
            demo,
            DEC2,
            &ruling("DEC-0002", "amend", "INV-002", Some(2), &digest),
        );
    };
    let report = guarded("p16-reactivated", inactive, change, 0);
    assert_eq!(report["verdict"], "PASS");
    // Even a withdrawal matching the base cannot authorize editing an already retired INV.
    let retitle = |demo: &Demo| {
        withdraw(demo);
        let text = second("withdrawn", 2).replace("are logged", "are kept");
        put(demo, INV2, &text);
    };
    let report = guarded("p16-retired-n", inactive, retitle, 1);
    assert_eq!(codes(&report, "findings"), unauthorized);
    let change = |demo: &Demo| {
        retitle(demo);
        let digest = printed(demo, "INV-002");
        put(
            demo,
            DEC3,
            &ruling("DEC-0003", "amend", "INV-002", Some(2), &digest),
        );
    };
    let report = guarded("p16-retired", inactive, change, 0);
    assert_eq!(report["findings"], json!([]));
}

#[test]
fn p16a_withdraw_binds_the_invariant_without_its_exceptions() {
    let change = |demo: &Demo| {
        let decision = ruling("DEC-0002", "withdraw", "INV-001", Some(1), DEMO_BOUND);
        put(demo, DEC2, &decision);
        fs::remove_file(demo.dir.join(INV)).unwrap();
    };
    assert_eq!(guarded("p16a-bound", |_| {}, change, 0)["verdict"], "PASS");
}

#[test]
fn p16a_withdraw_binds_the_base_revision_and_digest_even_after_reactivation() {
    let demo = Demo::new("p16a", true, p16);
    let check = |code| {
        let args = [
            "check",
            "--format",
            "json",
            "--evidence",
            "unit=out/fail.xml",
        ];
        demo.keelume(&[&args[..], &AS_OF].concat()).report(code)
    };
    let digest = printed(&demo, "INV-002");
    let withdraw = |revision, digest: &str| {
        let decision = ruling("DEC-0002", "withdraw", "INV-002", revision, digest);
        put(&demo, DEC2, &decision);
    };
    let unauthorized = ["unauthorized_change INV-002"];
    put(&demo, INV2, &second("withdrawn", 2));
    withdraw(None, &digest);
    assert_eq!(codes(&check(1), "findings"), unauthorized);
    withdraw(Some(2), &digest);
    assert_eq!(codes(&check(1), "findings"), unauthorized);
    withdraw(Some(1), &"0".repeat(64));
    assert_eq!(codes(&check(1), "findings"), unauthorized);
    withdraw(Some(1), &digest);
    assert_eq!(check(0)["verdict"], "PASS");
    demo.scratch
        .commit(&demo.dir, &BTreeMap::new(), "Withdraw INV-002");

    put(&demo, INV2, &second("active", 3));
    let current = printed(&demo, "INV-002");
    put(
        &demo,
        DEC3,
        &ruling("DEC-0003", "amend", "INV-002", Some(3), &current),
    );
    let report = check(1);
    assert_eq!(report["findings"], json!([]));
    assert_eq!(
        report["obligations"][2]["missing"][0]["code"],
        "failed_case"
    );
    demo.scratch
        .commit(&demo.dir, &BTreeMap::new(), "Reactivate INV-002");

    fs::remove_file(demo.dir.join(INV2)).unwrap();
    assert_eq!(codes(&check(1), "findings"), unauthorized);
    put(
        &demo,
        DEC4,
        &ruling("DEC-0004", "withdraw", "INV-002", Some(3), &current),
    );
    assert_eq!(check(0)["verdict"], "PASS");
}

#[test]
fn p16_a_changed_keelume_toml_needs_a_live_amend_of_the_project() {
    // C: `keelume.toml` edited with an amend of `demo` binding the digest `status` prints. N: no
    // amend, one binding the base side's digest, or one of another target.
    for (name, amend, code) in [
        ("p16-project", Some(("demo", false)), 0),
        ("p16-project-none", None, 1),
        ("p16-project-stale", Some(("demo", true)), 1),
        ("p16-project-target", Some(("INV-001", false)), 1),
    ] {
        let change = |demo: &Demo| {
            let base = printed(demo, "demo");
            let project =
                demo_files(true)[PROJECT].replace("output", "timeout_seconds = 60\noutput");
            put(demo, PROJECT, &project);
            let head = printed(demo, "demo");
            if let Some((target, stale)) = amend {
                let digest = if stale { base } else { head };
                put(
                    demo,
                    DEC2,
                    &ruling("DEC-0002", "amend", target, None, &digest),
                );
            }
        };
        let report = guarded(name, |_| {}, change, code);
        let found: &[&str] = match code {
            0 => &[],
            _ => &["unauthorized_change demo"],
        };
        assert_eq!(codes(&report, "findings"), found, "{name}");
        let modified = json!({"id": "demo", "change": "modified"});
        let changes = report["governance_changes"].as_array().unwrap();
        assert!(changes.contains(&modified), "{name}: {changes:?}");
    }
}

#[test]
fn p16_a_renamed_project_needs_an_amend_of_its_new_id() {
    for (target, code) in [("demo2", 0), ("demo", 1)] {
        let change = |demo: &Demo| {
            let project = demo_files(true)[PROJECT].replace("id = \"demo\"", "id = \"demo2\"");
            put(demo, PROJECT, &project);
            let digest = printed(demo, "demo2");
            let amend = ruling("DEC-0002", "amend", target, None, &digest);
            put(demo, DEC2, &amend);
        };
        let report = guarded(&format!("p16-renamed-{target}"), |_| {}, change, code);
        let found: &[&str] = match code {
            0 => &[],
            _ => &["unauthorized_change demo2"],
        };
        assert_eq!(codes(&report, "findings"), found, "{target}");
    }
}

#[test]
fn p16_decisions_and_receipts_of_the_base_side_are_never_altered() {
    // N: DEC-0001 or a receipt committed at `B`, edited or deleted, even unused.
    let approved = |files: &mut BTreeMap<&str, String>| {
        let approve = ruling("DEC-0002", "approve", "demo", None, &"0".repeat(64));
        files.insert(DEC2, approve);
    };
    let edited = |demo: &Demo| {
        let decision = decision("DEC-0001", "2027-01-02", "2027-01-31");
        put(
            demo,
            DEC,
            &decision.replace("Planned maintenance", "Planned upgrade"),
        );
    };
    let report = guarded("p16-decision", |_| {}, edited, 1);
    assert_eq!(codes(&report, "findings"), ["decision_changed DEC-0001"]);
    let gone = |demo: &Demo| fs::remove_file(demo.dir.join(DEC2)).expect("DEC-0002 is on disk");
    let report = guarded("p16-decision-deleted", approved, gone, 1);
    assert_eq!(codes(&report, "findings"), ["decision_changed DEC-0002"]);
    let deleted = json!([{"id": "DEC-0002", "change": "deleted"}]);
    assert_eq!(report["governance_changes"], deleted);

    let changed = "evidence_changed EV-0123456789ab";
    let edited = |demo: &Demo| {
        let mut receipt = foreign();
        receipt["commit_sha"] = json!("1".repeat(40));
        put(demo, STORED, &receipt.to_string());
    };
    let report = guarded("p16-receipt", |_| {}, edited, 1);
    assert_eq!(codes(&report, "findings"), [changed]);
    let modified = json!([{"id": "EV-0123456789ab", "change": "modified"}]);
    assert_eq!(report["governance_changes"], modified);
    let gone = |demo: &Demo| fs::remove_file(demo.dir.join(STORED)).expect("it is on disk");
    let report = guarded("p16-receipt-deleted", |_| {}, gone, 1);
    assert_eq!(codes(&report, "findings"), [changed]);
    let deleted = json!([{"id": "EV-0123456789ab", "change": "deleted"}]);
    assert_eq!(report["governance_changes"], deleted);

    // C: a receipt in another layout, with CRLF line endings, is no change (SPEC G8).
    let laid_out = |demo: &Demo| {
        let text = serde_json::to_string_pretty(&foreign()).expect("JSON");
        put(demo, STORED, &text.replace('\n', "\r\n"));
    };
    let report = guarded("p16-receipt-layout", |_| {}, laid_out, 0);
    assert_eq!(report["governance_changes"], json!([]));
}

#[test]
fn exception_edits_and_additions_need_no_decision() {
    // SPEC G3: INV-001 changed only in its `[[exceptions]]`.
    let reworded = |demo: &Demo| {
        let text = demo_files(true)[INV].replace("Planned maintenance", "Planned upgrade");
        put(demo, INV, &text);
    };
    let report = guarded("guard-exceptions", |_| {}, reworded, 0);
    let modified = json!([{"id": "INV-001", "change": "modified"}]);
    assert_eq!(report["governance_changes"], modified);
    assert_eq!(report["findings"], json!([]));

    // SPEC G6: an INV, a DEC and an EV added.
    let added = |demo: &Demo| {
        let third = second("active", 1).replace("INV-002", "INV-003");
        put(demo, ".keelume/invariants/INV-003.toml", &third);
        let approve = ruling("DEC-0002", "approve", "demo", None, &"0".repeat(64));
        put(demo, DEC2, &approve);
        let mut receipt = foreign();
        receipt["id"] = json!("EV-00000000000a");
        put(
            demo,
            ".keelume/evidence/EV-00000000000a.json",
            &receipt.to_string(),
        );
    };
    let report = guarded("guard-added", |_| {}, added, 0);
    let changes = json!([
        {"id": "DEC-0002", "change": "added"},
        {"id": "EV-00000000000a", "change": "added"},
        {"id": "INV-003", "change": "added"},
    ]);
    assert_eq!(report["governance_changes"], changes);
    assert_eq!(report["findings"], json!([]));
}
