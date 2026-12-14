//! Bind native reports to their expected check and commit before judging their cases.

use super::fixture::{AS_OF, CHECK, Demo, INV, PROJECT, Run, edit, junit, put, write};
use super::planned::{commit, planned};
use super::{WITH_PASS, gaps, owed, reported, with_run};
use serde_json::json;
use std::fs;

const HEAD: [&str; 2] = ["--head", "HEAD"];
const MAP: [&str; 2] = ["--evidence-map", "out/map.json"];
const PASS: &str = WITH_PASS[1];
const OK: &str = "unit=out/ok.xml";

/// Capture the producer's assignments independently of the subsequent CLI arguments.
/// The pretty printing and final newline are part of the map's raw digest.
fn write_map(demo: &Demo, expected: &[&str]) -> String {
    let head = demo.scratch.git(&demo.dir, &["rev-parse", "HEAD"]);
    let script = r#"
import hashlib, json, sys
from pathlib import Path

inputs = []
for spec in sys.argv[3:]:
    check, path = spec.split("=", 1)
    digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    inputs.append(dict(check_id=check, raw_sha256=digest))
data = dict(schema_version=1, commit_sha=sys.argv[1], inputs=inputs)
raw = json.dumps(data, indent=2).encode() + b"\n"
Path(sys.argv[2]).write_bytes(raw)
print(hashlib.sha256(raw).hexdigest())
"#;
    let output = demo
        .scratch
        .command("python3", &demo.dir)
        .args(["-c", script, head.trim(), MAP[1]])
        .args(expected)
        .output()
        .expect("python3 starts");
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn mapped(demo: &Demo, specs: &[&str]) -> Run {
    let mut args = [AS_OF, HEAD, MAP].concat();
    for spec in specs {
        args.extend(["--evidence", spec]);
    }
    demo.check(&args)
}

#[test]
fn binds_each_check_on_a_shared_surface() {
    let demo = Demo::new("map-pair", false, |files| {
        files.get_mut(PROJECT).unwrap().push_str(
            "\n[checks.release]\ncommand = [\"python3\", \"emit.py\"]\nformat = \"junit\"\n",
        );
        let both = "api = [\"unit:demo::ok\"]\nworker = [\"unit:demo::deny\"]";
        edit(INV, both, "api = [\"unit\", \"release\"]")(files);
        files.insert("out/release.xml", format!("{}\n", junit("")));
    });
    let release = "release=out/release.xml";
    let digest = write_map(&demo, &[PASS, release]);
    let swapped = ["unit=out/release.xml", "release=out/pass.xml"];
    let plain = |[a, b]: [&str; 2]| {
        demo.check(&[&AS_OF[..], &HEAD, &["--evidence", a, "--evidence", b]].concat())
            .report(0)
    };
    let mut expected = plain([PASS, release]);
    let extra_line = "0b8b1f24f985584deade3a668a5f871d895886d8150ca88c8ff9c4659bb349d3";
    let rows = |a: &str, b: &str, source: &str| {
        let row = |check: &str, digest: &str| {
            json!({
                "check_id": check, "raw_sha256": digest, "source": source, "receipt_relation": null,
                "counts": {"passed": 2, "failed": 0, "skipped": 0}
            })
        };
        json!([row("release", a), row("unit", b)])
    };
    assert_eq!(
        expected["inputs"],
        rows(extra_line, super::PASS_SHA256, "unbound_import")
    );
    assert_eq!(expected["obligations"][0]["input_indices"], json!([0, 1]));
    let bare = demo
        .check(
            &[
                &["--coverage"][..],
                &HEAD,
                &WITH_PASS,
                &["--evidence", release],
            ]
            .concat(),
        )
        .report(0);
    assert_eq!(bare["obligations"][0]["cases"], json!([]));
    expected["inputs"] = rows(super::PASS_SHA256, extra_line, "unbound_import");
    assert_eq!(plain(swapped), expected);
    expected["inputs"] = rows(extra_line, super::PASS_SHA256, "mapped_import");
    expected["execution"]["auto_receipts_enabled"] = json!(false);
    expected["evidence_map_sha256"] = json!(digest);
    assert_eq!(mapped(&demo, &[PASS, release]).report(0), expected);
    assert_eq!(mapped(&demo, &[release, PASS]).report(0), expected);
    mapped(&demo, &swapped).config_error();
    mapped(&demo, &[PASS]).config_error();

    // Replacing the release report with the same cases but different bytes is a mismatch.
    put(&demo, "out/release.xml", &junit(""));
    mapped(&demo, &[PASS, release]).config_error();
    // Two jobs may legitimately produce the same bytes when the producer expects both.
    write_map(&demo, &[PASS, release]);
    let report = mapped(&demo, &[release, PASS]).report(0);
    assert_eq!(report["counts"]["passed"], 4);
    mapped(&demo, &[PASS, PASS]).config_error();
}

#[test]
fn requires_the_resolved_commit_even_for_identical_trees() {
    let demo = Demo::new("map-commit", false, |_| {});
    write_map(&demo, &[PASS]);
    commit(&demo);
    demo.check(&[["--head", "HEAD^"], MAP, WITH_PASS].concat())
        .report(0);
    mapped(&demo, &[PASS]).config_error();
}

fn shards(name: &str) -> Demo {
    let demo = Demo::new(name, false, |_| {});
    for case in ["ok", "deny"] {
        let xml = format!(r#"<testsuite><testcase classname="demo" name="{case}"/></testsuite>"#);
        put(&demo, &format!("out/{case}.xml"), &xml);
    }
    demo
}

#[test]
fn matches_shard_multiplicity_before_deduplication() {
    let demo = shards("map-shards");
    let deny = "unit=out/deny.xml";
    write_map(&demo, &[OK, OK, deny]);
    let report = mapped(&demo, &[deny, OK, OK]).report(0);
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(report["counts"]["passed"], 2);
    let args = [
        "--coverage",
        "--evidence",
        OK,
        "--evidence",
        deny,
        "--evidence",
        OK,
    ];
    let detail = demo.check(&[&HEAD[..], &MAP, &args].concat()).report(0);
    assert_eq!(detail["inputs"], report["inputs"]);
    // SHA-256 of each shard computed independently of Keelume.
    for (index, case, hash) in [
        (
            0,
            "ok",
            "7150761435c24371e7f5805179e6050dfe907583f4571b8d1f1e8134531c7958",
        ),
        (
            1,
            "deny",
            "6843a2a9ac139aa00030c8aa8ff6ee067d9e11f8a542ca0dde9b597b804125f2",
        ),
    ] {
        let row = &detail["obligations"][index]["cases"][0];
        assert_eq!(row["id"], format!("unit:demo::{case}"));
        let matches = row["matches"].as_array().unwrap();
        assert_eq!(matches.len(), 1);
        let i = matches[0]["input_index"].as_u64().unwrap() as usize;
        assert_eq!(detail["inputs"][i]["source"], "mapped_import");
        assert_eq!(detail["inputs"][i]["raw_sha256"], hash);
    }
    mapped(&demo, &[OK, deny]).config_error();
    mapped(&demo, &[OK, deny, deny]).config_error();
    mapped(&demo, &[OK, OK, deny, OK]).config_error();
}

#[test]
fn preserves_failures_and_conflicts() {
    let demo = Demo::new("map-verdicts", false, |_| {});
    let fail = "unit=out/fail.xml";
    for (inputs, exit, verdict, reason) in [
        (&[fail][..], 1, "VIOLATION", "failed_case unit:demo::ok"),
        (
            &[fail, PASS],
            2,
            "CONFLICT",
            "contradictory_evidence unit:demo::ok",
        ),
    ] {
        write_map(&demo, inputs);
        let report = mapped(&demo, inputs).report(exit);
        assert_eq!(report["verdict"], verdict);
        assert_eq!(gaps(&report)[0], owed(verdict, &[reason]));
    }
}

#[test]
fn excludes_a_committed_receipt_that_would_fill_a_gap() {
    let demo = shards("map-receipt");
    with_run(&demo, &HEAD).report(0);
    demo.scratch.git(&demo.dir, &["add", ".keelume/evidence"]);
    demo.scratch
        .git(&demo.dir, &["commit", "-qm", "Keep the receipt"]);
    write_map(&demo, &[OK]);
    let plain = demo
        .check(&[&HEAD[..], &["--evidence", OK]].concat())
        .report(0);
    assert_eq!(plain["counts"]["passed"], 3);
    let report = mapped(&demo, &[OK]).report(2);
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert_eq!(report["counts"]["passed"], 1);
    assert_eq!(
        gaps(&report),
        [
            owed("PASS", &[]),
            owed("INCOMPLETE", &["missing_required_id unit:demo::deny"]),
        ]
    );
}

#[test]
fn reports_the_map_digest_and_mapped_assignments() {
    let demo = planned("map-reports");
    let digest = write_map(&demo, &[PASS]);
    let plain = demo.check(&[AS_OF, HEAD, WITH_PASS].concat());
    let mut expected = plain.report(0);
    assert_eq!(expected["schema_version"], 2);
    assert_eq!(expected["inputs"][0]["source"], "unbound_import");
    assert_eq!(expected["execution"]["auto_receipts_enabled"], true);
    expected["inputs"][0]["source"] = json!("mapped_import");
    expected["execution"]["auto_receipts_enabled"] = json!(false);
    expected["evidence_map_sha256"] = json!(digest);
    let json = mapped(&demo, &[PASS]);
    assert_eq!(json.report(0), expected);
    let args = [&CHECK[..3], &AS_OF, &HEAD, &WITH_PASS].concat();
    let dir = demo.dir.join("out/r");
    for (format, bullet) in [("text", ""), ("markdown", "- ")] {
        let args = [&args[..], &["--format", format]].concat();
        let original = demo.keelume(&args);
        assert_eq!(original.code, 0);
        assert!(!original.stdout.contains("evidence_map_sha256"));
        let run = demo.keelume(&[&args[..], &MAP, &["--report-dir", "out/r"]].concat());
        assert_eq!(run.code, 0, "{run:?}");
        let line = format!("{bullet}evidence_map_sha256: {digest}\n");
        let mut opening = run
            .stdout
            .lines()
            .skip_while(|s| !s.contains("evidence_inputs:"));
        assert_eq!(opening.nth(1), Some(line.trim_end()), "{run:?}");
        assert!(opening.next().unwrap().contains("selection: default"));
        let mapped_text = original
            .stdout
            .replace("unbound_import", "mapped_import")
            .replace(
                r#""auto_receipts_enabled":true"#,
                r#""auto_receipts_enabled":false"#,
            );
        assert_eq!(run.stdout.replacen(&line, "", 1), mapped_text);
        assert_eq!(reported(&dir, "keelume-report.json"), json.stdout);
        if format == "markdown" {
            assert_eq!(reported(&dir, "keelume-report.md"), run.stdout);
        }
    }
    let raw = fs::read_to_string(demo.dir.join(MAP[1])).unwrap();
    put(&demo, MAP[1], raw.trim_end());
    let reformatted = mapped(&demo, &[PASS]).report(0);
    assert_ne!(reformatted["evidence_map_sha256"], digest);
    assert_eq!(
        reformatted["evidence_map_sha256"].as_str().unwrap().len(),
        64
    );
    expected["evidence_map_sha256"] = reformatted["evidence_map_sha256"].clone();
    assert_eq!(reformatted, expected);
}

#[test]
fn evidence_map_requires_native_reports_and_a_commit() {
    let demo = Demo::new("map-flags", false, |_| {});
    let (tree, commit) = super::head(&demo);
    write_map(&demo, &[PASS]);
    let args = [MAP, WITH_PASS].concat();
    let check = |more: &[&str]| demo.check(&[args.as_slice(), more].concat());
    check(&["--head", "HEAD", "--no-auto-receipts"]).report(0);
    check(&[]).config_error();
    check(&["--head", "WORKTREE"]).config_error();
    check(&["--run", "--head", "HEAD"]).config_error();
    assert_eq!(super::taken(&demo), "");
    assert!(super::receipts(&demo.dir.join(".keelume")).is_empty());
    let receipt = super::receipt(&tree, &commit);
    write(&demo.dir.join("out/receipt.json"), &receipt.to_string());
    check(&["--head", "HEAD", "--evidence", "receipt=out/receipt.json"]).config_error();
    write_map(&demo, &[]);
    mapped(&demo, &[]).config_error();
}

#[test]
fn invalid_evidence_maps_preserve_reports_and_private_inputs() {
    let demo = Demo::new("map-boundary", false, |_| {});
    let (_, commit) = super::head(&demo);
    let path = "out/keelume-path-canary.json";
    let file = demo.dir.join(path);
    let check = || {
        demo.check(&[
            "--head",
            "HEAD",
            "--evidence-map",
            path,
            "--evidence",
            "unit=out/pass.xml",
            "--report-dir",
            "out/summary",
        ])
    };
    let row = format!(
        r#"{{"check_id":"unit","raw_sha256":"{}"}}"#,
        super::PASS_SHA256
    );
    let map = format!(r#"{{"schema_version":1,"commit_sha":"{commit}","inputs":[{row}]}}"#);
    let limit = 4 * 1024 * 1024;
    let padded = map.clone() + &" ".repeat(limit - map.len());
    check().config_error();
    write(&file, &padded);
    check().report(0);
    let saved = || {
        ["json", "md"].map(|ext| {
            fs::read(demo.dir.join(format!("out/summary/keelume-report.{ext}"))).unwrap()
        })
    };
    let before = saved();
    for bad in [
        format!("{padded} "),
        "keelume-secret-canary".into(),
        map.replace("schema_version", "unknown"),
        map.replace(":1,", ":2,"),
        map.replace(":1,", r#":1,"schema_version":1,"#),
        map.replace(":1,", r#":1,"unknown":1,"#),
        map.replace(&row, ""),
        map.replace(&row, &format!(r#"["unit","{}"]"#, super::PASS_SHA256)),
        format!(r#"[1,"{commit}",[{row}]]"#),
        map.replace("\"unit\"", r#""unit","check_id":"unit""#),
        map.replace("\"unit\"", r#""unit","extra":"keelume-user-canary""#),
        map.replace(super::PASS_SHA256, &super::PASS_SHA256.to_uppercase()),
        map.replace("unit", "keelume-user-canary"),
    ] {
        write(&file, &bad);
        check().config_error();
        assert_eq!(saved(), before);
    }
    assert!(super::receipts(&demo.dir.join(".keelume")).is_empty());
}
