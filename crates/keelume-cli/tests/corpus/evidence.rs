//! P13: reading, validating and comparing supplied evidence and stored receipts.

use super::fixture::{Demo, INV, PROJECT, edit, junit, status, write};
use super::{PASS_SHA256, STORED, WITH_PASS, gaps, head, owed, receipt};
use serde_json::{Value, json};
use std::fs;

#[test]
fn p13_native_output_is_cited_by_its_digest_and_counts_once() {
    let demo = Demo::new("p13", false, |_| {});
    let run = demo.check(&WITH_PASS);
    assert!(!run.stdout.contains("pass.xml"), "{run:?}");
    let report = run.report(0);
    assert_eq!(
        report["counts"],
        json!({"passed": 2, "failed": 0, "skipped": 0})
    );
    assert_eq!(
        report["inputs"],
        json!([{
            "check_id": "unit", "source": "unbound_import", "raw_sha256": PASS_SHA256,
            "receipt_relation": null, "counts": report["counts"]
        }])
    );
    for obligation in report["obligations"].as_array().unwrap() {
        assert_eq!(obligation["verdict"], "PASS");
        assert_eq!(obligation["input_indices"], json!([0]));
        assert!(obligation.get("witness_input_indices").is_none());
    }
    // The same file twice, and another file of equal bytes whose path holds `=`, are one input.
    write(&demo.dir.join("out/a=copy.xml"), &junit(""));
    let copy = ["--evidence", "unit=out/a=copy.xml"];
    let again = demo.check(&[WITH_PASS, WITH_PASS, copy].concat()).report(0);
    assert_eq!(again, report);
    for format in ["text", "markdown"] {
        let run = demo.keelume(
            &[
                &["check", "--base", "B", "--format", format],
                &WITH_PASS[..],
            ]
            .concat(),
        );
        assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{format}");
        assert!(run.stdout.contains(PASS_SHA256) && !run.stdout.contains("pass.xml"));
    }
}

#[test]
fn p13_receipts_prefer_a_matching_commit_then_explicit_supply() {
    let demo = Demo::new("p13-receipt", false, |_| {});
    let (tree, commit) = head(&demo);
    write(
        &demo.dir.join("out/receipt.json"),
        &receipt(&tree, &commit).to_string(),
    );
    let given = ["--evidence", "receipt=out/receipt.json"];
    let credit = |more: &[&str], source: &str, relation: Option<&str>| {
        let report = demo.check(more).report(0);
        assert_eq!(
            report["counts"],
            json!({"passed": 2, "failed": 0, "skipped": 0})
        );
        for obligation in report["obligations"].as_array().unwrap() {
            assert_eq!(obligation["input_indices"], json!([0]));
        }
        assert_eq!(
            report["inputs"],
            json!([{
                "check_id": "unit", "raw_sha256": PASS_SHA256, "source": source,
                "receipt_relation": relation, "counts": report["counts"]
            }])
        );
        assert_eq!(report["rejected_receipts"], json!([]));
    };
    let same = Some("same_commit");
    let other = Some("other_commit");
    credit(&given, "explicit_receipt", same);
    // `H2` is another commit of `H`'s tree. A native input of equal bytes beside the receipt
    // counts once, as a native import.
    demo.scratch
        .git(&demo.dir, &["commit", "-q", "--allow-empty", "-m", "H2"]);
    credit(&given, "explicit_receipt", other);
    credit(&[given, WITH_PASS].concat(), "unbound_import", None);
    credit(&[WITH_PASS, given].concat(), "unbound_import", None);
    // A native input of other bytes beside the reused receipt counts separately.
    write(&demo.dir.join("out/again.xml"), &format!("{}\n", junit("")));
    let again = ["--evidence", "unit=out/again.xml"];
    let report = demo.check(&[given, again].concat()).report(0);
    assert_eq!(report["counts"]["passed"], 4);
    let api = &report["obligations"][0];
    assert_eq!(api["input_indices"], json!([0, 1]));
    assert_eq!(report["inputs"][0]["source"], "unbound_import");
    assert_eq!(report["inputs"][1]["source"], "explicit_receipt");
    assert_eq!(report["inputs"][1]["receipt_relation"], "other_commit");

    // Stored on the head side, it counts too, shows as a change and stays out of the policy.
    let (_, h2) = head(&demo);
    let policy = demo.check(&given).report(0)["policy_digest"].clone();
    write(&demo.dir.join(STORED), &receipt(&tree, &commit).to_string());
    credit(&[], "automatic_receipt", other);
    let report = demo.check(&[]).report(0);
    let added = json!([{"id": "EV-0123456789ab", "change": "added"}]);
    assert_eq!(report["governance_changes"], added);
    assert_eq!(report["policy_digest"], policy);
    let run = status(&demo, &["--format", "json"]);
    assert!(!run.stdout.contains("EV-0123456789ab"), "{run:?}");
    assert_eq!(run.report(0)["policy_digest"], policy);
    // For otherwise identical receipts, prefer matching commits over explicit supply.
    credit(&given, "explicit_receipt", other);
    let current = ["--evidence", "receipt=out/current.json"];
    let direct = receipt(&tree, &h2).to_string();
    write(&demo.dir.join("out/current.json"), &direct);
    credit(&current, "explicit_receipt", same);
    for pair in [[given, current], [current, given]] {
        credit(&pair.concat(), "explicit_receipt", same);
    }
    write(&demo.dir.join(STORED), &direct);
    credit(&[], "automatic_receipt", same);
    credit(&current, "explicit_receipt", same);
    credit(&given, "automatic_receipt", same);
    let isolated = [&["--no-auto-receipts"][..], &given].concat();
    credit(&isolated, "explicit_receipt", other);
    // An explicit candidate supplies the reference even with a different HEAD.
    demo.scratch.git(&demo.dir, &["add", STORED]);
    demo.scratch.git(&demo.dir, &["commit", "-q", "-m", "H3"]);
    credit(&["--head", "HEAD"], "automatic_receipt", other);
    let stored = [
        "--evidence",
        "receipt=.keelume/evidence/EV-0123456789ab.json",
    ];
    let h2 = [&["--head", "HEAD~1"][..], &stored].concat();
    credit(&h2, "explicit_receipt", same);
}

#[test]
fn p13_equal_bytes_count_once_for_each_check_and_disagree_when_their_results_differ() {
    // Two checks given one file each keep it as their own input, which a surface naming both
    // cites separately.
    let demo = Demo::new("p13-equal-bytes", false, |files| {
        let other = "\n[checks.other]\ncommand = [\"python3\", \"emit.py\"]\nformat = \"junit\"\n";
        files.get_mut(PROJECT).unwrap().push_str(other);
        let both = "[\"other:demo::deny\", \"unit:demo::deny\"]";
        edit(INV, "[\"unit:demo::deny\"]", both)(files);
    });
    let check = |specs: &[&str], code| {
        let args: Vec<&str> = specs.iter().flat_map(|spec| ["--evidence", spec]).collect();
        demo.check(&args).report(code)
    };
    let report = check(&["unit=out/pass.xml", "other=out/pass.xml"], 0);
    assert_eq!(report["counts"]["passed"], 4);
    assert_eq!(report["obligations"][1]["input_indices"], json!([0, 1]));
    assert_eq!(report["inputs"][0]["check_id"], "other");
    assert_eq!(report["inputs"][1]["check_id"], "unit");
    let worker = owed("INCOMPLETE", &["no_evidence other:demo::deny"]);
    let report = check(&["unit=out/pass.xml"], 2);
    assert_eq!(gaps(&report), [owed("PASS", &[]), worker.clone()]);

    // Receipts that claim other results for the same bytes disagree in either order, with
    // each other and with the native output of those bytes.
    let (tree, commit) = head(&demo);
    let passed = receipt(&tree, &commit);
    let mut failed = passed.clone();
    failed["results"][0]["outcome"] = json!("fail");
    failed["counts"] = json!({"passed": 1, "failed": 1, "skipped": 0});
    write(&demo.dir.join("out/passed.json"), &passed.to_string());
    write(&demo.dir.join("out/failed.json"), &failed.to_string());
    let (passed, failed) = ("receipt=out/passed.json", "receipt=out/failed.json");
    for specs in [
        [passed, failed],
        [failed, passed],
        ["unit=out/pass.xml", failed],
        [failed, "unit=out/pass.xml"],
    ] {
        let report = check(&specs, 2);
        let conflict = owed("CONFLICT", &["contradictory_evidence unit:demo::ok"]);
        assert_eq!(gaps(&report), [conflict, worker.clone()], "{specs:?}");
        let api = &report["obligations"][0];
        assert_eq!(api["witnesses"], json!([]));
        assert_eq!(api["witness_input_indices"], json!([0, 1]), "{specs:?}");
        for row in report["inputs"].as_array().unwrap() {
            assert_eq!(row["raw_sha256"], PASS_SHA256);
        }
        assert_eq!(api["overlap"], json!(["unit:demo::ok"]), "{specs:?}");
    }
    // Duplicates must be adjacent for deduplication, even with an intervening disagreement.
    let report = check(&[passed, failed, passed], 2);
    assert_eq!(
        report["counts"],
        json!({"passed": 3, "failed": 1, "skipped": 0})
    );
    // Equal results for equal bytes stay one input.
    let report = check(&[passed, passed, "unit=out/pass.xml"], 2);
    assert_eq!(report["counts"]["passed"], 2);
}

#[test]
fn p13_an_undeclared_unreadable_or_malformed_input_is_a_configuration_error() {
    let demo = Demo::new("p13-n", false, |_| {});
    let error = |specs: &[&str]| {
        let args: Vec<&str> = specs.iter().flat_map(|spec| ["--evidence", spec]).collect();
        demo.check(&args).config_error()
    };
    let undeclared = "an evidence input names an undeclared check";
    let unreadable = "an evidence input cannot be read";
    let malformed = "an evidence input is malformed";
    assert_eq!(error(&["nope=out/pass.xml"]), undeclared);
    assert_eq!(
        error(&["unit=out/pass.xml", "nope=out/missing.xml"]),
        undeclared
    );
    for spec in [
        "unit=out/missing.xml",
        "unit=out",
        "receipt=out/missing.json",
    ] {
        assert_eq!(error(&[spec]), unreadable, "{spec}");
    }
    assert_eq!(error(&["receipt=out/pass.xml"]), malformed);
    // The first fault in argument order is reported.
    assert_eq!(
        error(&["unit=out/missing.xml", "nope=out/pass.xml"]),
        unreadable
    );

    let (tree, commit) = head(&demo);
    let path = demo.dir.join("out/receipt.json");
    let given = ["--evidence", "receipt=out/receipt.json"];
    let mut faults: Vec<fn(&mut Value)> = vec![
        |r| r["schema_version"] = json!(2),
        |r| r["extra"] = json!(1),
        |r| r["results"][0]["outcome"] = json!("passed"),
        |r| r["results"][0]["outcome"] = json!({"pass": null}),
        |r| r["execution_env"]["host"] = json!("x"),
        |r| r["id"] = json!("EV-bad"),
        |r| r["check_digest"] = json!("0".repeat(63)),
        |r| r["raw_sha256"] = json!("G".repeat(64)),
        |r| r["commit_sha"] = json!("HEAD"),
        |r| r["tree_sha"] = json!("0".repeat(39)),
        |r| r["counts"]["passed"] = json!(9),
        |r| r["execution_env"] = json!([std::env::consts::OS, std::env::consts::ARCH]),
        |r| r["counts"] = json!([2, 0, 0]),
        |r| r["results"][0] = json!(["demo::ok", "pass"]),
        |r| r["counts"] = json!(null),
        |r| r["counts"]["extra"] = json!(1),
        |r| r["results"][0]["extra"] = json!(1),
    ];
    for field in ["id", "commit_sha", "results", "counts"] {
        let remove: fn(&mut Value) = match field {
            "id" => |r| _ = r.as_object_mut().unwrap().remove("id"),
            "commit_sha" => |r| _ = r.as_object_mut().unwrap().remove("commit_sha"),
            "results" => |r| _ = r.as_object_mut().unwrap().remove("results"),
            _ => |r| _ = r.as_object_mut().unwrap().remove("counts"),
        };
        faults.push(remove);
    }
    for fault in faults {
        let mut text = receipt(&tree, &commit);
        fault(&mut text);
        write(&path, &text.to_string());
        assert_eq!(demo.check(&given).config_error(), malformed, "{text}");
    }
    let duplicate =
        receipt(&tree, &commit)
            .to_string()
            .replacen('{', "{\"id\":\"EV-0123456789ab\",", 1);
    write(&path, &duplicate);
    assert_eq!(demo.check(&given).config_error(), malformed);

    // A receipt of another check, check table, tree or host has a reason for rejection.
    let other: [(&str, &str, Value); 6] = [
        ("check_digest", "", json!("0".repeat(64))),
        ("execution_env", "os", json!("none")),
        ("execution_env", "arch", json!("none")),
        ("tree_sha", "", json!("0".repeat(40))),
        ("check_id", "", json!("other")),
        ("check_id", "", json!("receipt")),
    ];
    for (field, inner, value) in other {
        let mut text = receipt(&tree, &commit);
        match inner {
            "" => text[field] = value,
            _ => text[field][inner] = value,
        }
        write(&path, &text.to_string());
        let report = demo.check(&given).report(2);
        let none = [
            owed("INCOMPLETE", &["no_evidence unit:demo::ok"]),
            owed("INCOMPLETE", &["no_evidence unit:demo::deny"]),
        ];
        assert_eq!(gaps(&report), none, "{field} {inner}");
        assert_eq!(report["counts"], Value::Null);
        assert_eq!(report["obligations"][0]["input_indices"], json!([]));
        let reason = match field {
            "check_id" => "unknown_check",
            "check_digest" => "check_digest_mismatch",
            "tree_sha" => "tree_mismatch",
            _ => "environment_mismatch",
        };
        assert_eq!(
            report["rejected_receipts"],
            json!([{"evidence_ordinal": 1, "reasons": [reason]}])
        );
    }
}

#[test]
fn an_unconfigured_checkout_declares_no_check_but_reads_a_receipt() {
    let demo = Demo::new("evidence-unconfigured", false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
    });
    let (tree, commit) = ("0".repeat(40), "0".repeat(40));
    write(
        &demo.dir.join("out/receipt.json"),
        &receipt(&tree, &commit).to_string(),
    );
    let check = |spec: &str| demo.check(&["--allow-unconfigured", "--evidence", spec]);
    let reason = check("unit=out/pass.xml").config_error();
    assert_eq!(reason, "an evidence input names an undeclared check");
    assert_eq!(
        check("receipt=out/pass.xml").config_error(),
        "an evidence input is malformed"
    );
    let report = check("receipt=out/receipt.json").report(0);
    assert_eq!(report["rejected_receipts"], json!([]));
    assert_eq!(
        (&report["verdict"], &report["counts"]),
        (&json!("OBSERVED"), &Value::Null)
    );
}

#[test]
fn an_evidence_input_or_a_receipt_holds_at_most_4_mib() {
    const LIMIT: usize = 4 * 1024 * 1024;
    let demo = Demo::new("evidence-size", false, |_| {});
    let (tree, commit) = head(&demo);
    // Whitespace after the content pads each file to the size.
    let padded = |text: String, size: usize| text.clone() + &" ".repeat(size - text.len());
    let receipt = receipt(&tree, &commit).to_string();
    for (file, text) in [
        ("out/big.xml", junit("")),
        ("out/big.json", receipt.clone()),
    ] {
        let spec = match file {
            "out/big.xml" => "unit=out/big.xml",
            _ => "receipt=out/big.json",
        };
        write(&demo.dir.join(file), &padded(text.clone(), LIMIT));
        assert_eq!(
            demo.check(&["--evidence", spec]).report(0)["verdict"],
            "PASS",
            "{file}"
        );
        write(&demo.dir.join(file), &padded(text, LIMIT + 1));
        let reason = demo.check(&["--evidence", spec]).config_error();
        assert_eq!(reason, "an evidence input exceeds 4 MiB", "{file}");
    }
    let stored = demo.dir.join(STORED);
    write(&stored, &padded(receipt.clone(), LIMIT));
    assert_eq!(demo.check(&[]).report(0)["verdict"], "PASS");
    write(&stored, &padded(receipt, LIMIT + 1));
    let reason = demo.check(&[]).config_error();
    assert_eq!(
        reason,
        "evidence/EV-0123456789ab.json: the file is over 4 MiB"
    );
}

#[test]
fn a_faulty_stored_receipt_is_a_configuration_error_naming_it() {
    let demo = Demo::new("stored-receipt", false, |_| {});
    let (tree, commit) = head(&demo);
    let text = receipt(&tree, &commit).to_string();
    let name = "the id does not match the file name";
    for (file, content, what) in [
        ("EV-0123456789ab.json", "{".to_owned(), "invalid receipt"),
        (
            "EV-0123456789ab.json",
            text.replace("\"schema_version\":1", "\"schema_version\":2"),
            "unsupported_schema_version",
        ),
        (
            "EV-0123456789ab.json",
            text.replace("\"commit_sha\"", "\"commit\""),
            "invalid receipt",
        ),
        ("EV-0123456789ac.json", text.clone(), name),
        (
            "EV-0123456789AB.json",
            text.replace("EV-0123456789ab", "EV-0123456789AB"),
            "invalid receipt",
        ),
        (
            "EV-0123456789a.json",
            text.replace("EV-0123456789ab", "EV-0123456789a"),
            "invalid receipt",
        ),
        (
            "ev-0123456789ab.json",
            text.replace("EV-0123456789ab", "ev-0123456789ab"),
            "invalid receipt",
        ),
    ] {
        let path = demo.dir.join(".keelume/evidence").join(file);
        write(&path, &content);
        let reason = demo.check(&[]).config_error();
        assert!(
            reason.starts_with(&format!("evidence/{file}: ")),
            "{file}: {reason}"
        );
        assert!(reason.contains(what), "{file}: {reason}");
        fs::remove_file(path).unwrap();
    }
    // Only `*.json` files directly in `evidence/` are receipts.
    for file in [
        "EV-0123456789ab.json.tmp",
        "EV-0123456789ab.toml",
        "sub/EV-0123456789ab.json",
    ] {
        write(&demo.dir.join(".keelume/evidence").join(file), "{");
    }
    assert_eq!(demo.check(&[]).report(2)["counts"], Value::Null);
    write(&demo.dir.join(STORED), &text);
    assert_eq!(demo.check(&[]).report(0)["verdict"], "PASS");

    // A receipt's ID is one of the root's IDs (STORE-01).
    let renamed = edit(PROJECT, "id = \"demo\"", "id = \"EV-0123456789ab\"");
    let demo = Demo::new("stored-receipt-id", false, renamed);
    write(&demo.dir.join(STORED), &text);
    let reason = demo.check(&[]).config_error();
    let twice = "evidence/EV-0123456789ab.json: the ID EV-0123456789ab is used twice";
    assert_eq!(reason, twice);
}

#[test]
fn a_stored_receipt_lowers_the_pending_count_of_status() {
    let demo = Demo::new("status-receipt", false, |_| {});
    let compact = |demo: &Demo| status(demo, &["--compact", "--format", "json"]).report(0);
    assert_eq!(compact(&demo)["pending_count"], 2);
    let (tree, commit) = head(&demo);
    write(&demo.dir.join(STORED), &receipt(&tree, &commit).to_string());
    assert_eq!(compact(&demo)["pending_count"], 0);
    let run = status(&demo, &["--format", "json"]);
    assert!(!run.stdout.contains("EV-0123456789ab"), "{run:?}");
}
