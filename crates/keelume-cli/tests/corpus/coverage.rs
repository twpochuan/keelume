//! Case attribution and compact counts describe the same judgments as the default reports.

use super::fixture::{
    AS_OF, Demo, INV, INV2, PROJECT, edit, overlapping, put, second, status, withdrawn,
};
use super::{WITH_PASS, receipts, reported, taken, with_run};
use serde_json::json;

const PARTIAL: &str = r#"<testsuite><testcase classname="demo" name="ok"/></testsuite>"#;

#[test]
fn coverage_traces_overlapping_results_without_counting_them_as_unique_cases() {
    let demo = Demo::new("case-sources", false, |_| {});
    let first = with_run(&demo, &["--coverage"]).report(0);
    assert_eq!(first["inputs"][0]["source"], "current_run");
    assert_eq!(
        first["obligations"][0]["cases"],
        json!([{
            "id":"unit:demo::ok","verdict":"PASS","matches":[{"input_index":0,"outcome":"pass"}]
        }])
    );
    put(&demo, "out/partial.xml", PARTIAL);
    let import = ["--evidence", "unit=out/partial.xml"];
    let args = [AS_OF, import].concat();
    let ordinary = demo.check(&args).report(0);
    let extra = ["--coverage", "--report-dir", "out/coverage"];
    let run = demo.check(&[&args[..], &extra, &import].concat());
    let saved = demo.dir.join("out/coverage");
    assert_eq!(
        reported(&saved, "keelume-report.json").trim(),
        run.stdout.trim()
    );
    let mut report = run.report(0);
    assert_eq!(report["counts"]["passed"], 3);
    assert_eq!(report["inputs"][0]["source"], "unbound_import");
    assert_eq!(report["inputs"][1]["source"], "automatic_receipt");
    let both = json!({"id":"unit:demo::ok","verdict":"PASS","matches":[
        {"input_index":0,"outcome":"pass"},{"input_index":1,"outcome":"pass"}]});
    let history = json!({"id":"unit:demo::deny","verdict":"PASS","matches":[
        {"input_index":1,"outcome":"pass"}]});
    let mut cases = Vec::new();
    for row in report["obligations"].as_array_mut().unwrap() {
        cases.push(row.as_object_mut().unwrap().remove("cases").unwrap());
    }
    assert_eq!(cases, [json!([both]), json!([history])]);
    assert_eq!(report, ordinary);
    let later = demo.check(&["--coverage"]).report(0);
    assert_eq!(later["inputs"].as_array().unwrap().len(), 1);
    assert_eq!(later["inputs"][0]["source"], "automatic_receipt");
    for row in later["obligations"].as_array().unwrap() {
        assert_eq!(
            row["cases"][0]["matches"],
            json!([{"input_index":0,"outcome":"pass"}])
        );
    }
    for format in ["text", "markdown"] {
        let output = demo.keelume(
            &[
                &["check", "--base", "B", "--format", format, "--coverage"][..],
                &args,
            ]
            .concat(),
        );
        assert_eq!(output.code, 0);
        assert!(output.stdout.contains(r#""id":"unit:demo::deny","verdict":"PASS","matches":[{"input_index":1,"outcome":"pass"}]"#));
        if format == "markdown" {
            assert_eq!(
                reported(&saved, "keelume-report.md").trim(),
                output.stdout.trim()
            );
        }
    }

    let only = demo
        .check(&[&args[..], &["--coverage", "--no-auto-receipts"]].concat())
        .report(2);
    assert_eq!(
        only["obligations"][1]["cases"],
        json!([{
            "id":"unit:demo::deny","verdict":"INCOMPLETE","matches":[]
        }])
    );
    let ev = &receipts(&demo.dir.join(".keelume"))[0];
    let supplied = format!("receipt=.keelume/evidence/{ev}");
    let explicit = demo
        .check(&["--no-auto-receipts", "--coverage", "--evidence", &supplied])
        .report(0);
    assert_eq!(explicit["inputs"][0]["source"], "explicit_receipt");
    assert_eq!(explicit["obligations"], first["obligations"]);
    assert_eq!(taken(&demo), "emit.py\n");
}

#[test]
fn coverage_keeps_a_requested_run_gap_even_with_a_passed_import() {
    let demo = Demo::new("case-freshness", false, |_| {});
    put(&demo, "out/complete.xml", &super::fixture::junit(""));
    let compare = |code| {
        let report = with_run(
            &demo,
            &["--coverage", "--evidence", "unit=out/complete.xml"],
        )
        .report(2);
        let row = &report["obligations"][1];
        let index = row["cases"][0]["matches"][0]["input_index"]
            .as_u64()
            .unwrap() as usize;
        assert_eq!(report["inputs"][index]["source"], "unbound_import");
        assert_eq!(
            row["cases"],
            json!([{"id":"unit:demo::deny","verdict":"INCOMPLETE",
            "matches":[{"input_index":index,"outcome":"pass"}]}])
        );
        assert_eq!(row["missing"][0]["code"], code);
    };
    put(&demo, "out/pass.xml", PARTIAL);
    compare("missing_required_id");
    put(&demo, "out/pass.xml", "invalid");
    compare("no_evidence");
}

#[test]
fn coverage_reports_required_ids_once_and_keeps_private_names_out() {
    let demo = Demo::new("case-required", false, |files| {
        files
            .get_mut(PROJECT)
            .unwrap()
            .push_str("required_ids = [\"ok\", \"deny\"]\n");
        edit(INV, "unit:demo::ok", "unit:ok")(files);
        edit(INV, "unit:demo::deny", "unit")(files);
    });
    for row in demo.check(&["--coverage"]).report(2)["obligations"]
        .as_array()
        .unwrap()
    {
        assert_eq!(
            row["cases"],
            json!([
                {"id":"unit:deny","verdict":"INCOMPLETE","matches":[]},
                {"id":"unit:ok","verdict":"INCOMPLETE","matches":[]}
            ])
        );
    }
    for (element, outcome, code, verdict) in [
        ("<failure/>", "fail", 1, "VIOLATION"),
        ("<error/>", "error", 2, "INCOMPLETE"),
        ("<skipped/>", "skip", 2, "INCOMPLETE"),
    ] {
        let xml = super::fixture::junit(element).replace("demo", "private-marker");
        put(&demo, "out/pass.xml", &xml);
        let run = demo.check(&[&["--coverage"][..], &WITH_PASS].concat());
        assert!(!run.stdout.contains("private-marker"));
        for row in run.report(code)["obligations"].as_array().unwrap() {
            assert_eq!(
                row["cases"],
                json!([
                    {"id":"unit:deny","verdict":"PASS","matches":[{"input_index":0,"outcome":"pass"}]},
                    {"id":"unit:ok","verdict":verdict,"matches":[{"input_index":0,"outcome":outcome}]}
                ])
            );
        }
    }
}

#[test]
fn coverage_keeps_bare_failures_beside_a_passing_required_id() {
    let demo = Demo::new("case-bare-failure", false, |files| {
        files
            .get_mut(PROJECT)
            .unwrap()
            .push_str("required_ids = [\"demo::deny\"]\n");
        edit(INV, "unit:demo::ok", "unit")(files);
    });
    let report = demo
        .check(&["--coverage", "--evidence", "unit=out/fail.xml"])
        .report(1);
    let bare = &report["obligations"][0];
    assert_eq!(bare["verdict"], "VIOLATION");
    assert_eq!(bare["missing"][0]["code"], "failed_case");
    assert_eq!(
        bare["cases"],
        json!([{
            "id":"unit:demo::deny","verdict":"PASS","matches":[{"input_index":0,"outcome":"pass"}]
        }])
    );
    assert_eq!(report["obligations"][1]["verdict"], "PASS");
}

#[test]
fn coverage_distinguishes_an_empty_required_id_from_a_bare_check() {
    let demo = Demo::new("case-empty", false, |files| {
        files
            .get_mut(PROJECT)
            .unwrap()
            .push_str("required_ids = [\"\"]\n");
        edit(INV, "unit:demo::ok", "unit")(files);
    });
    let report = demo
        .check(&[&["--coverage"][..], &WITH_PASS].concat())
        .report(2);
    assert_eq!(
        report["obligations"][0]["cases"],
        json!([{
            "id":"unit:","verdict":"INCOMPLETE","matches":[]
        }])
    );
}

#[test]
fn coverage_preserves_imports_when_preflight_schedules_no_checks() {
    let demo = Demo::new("case-blocked", false, |_| {});
    put(
        &demo,
        INV,
        &super::fixture::demo_files(false)[INV].replace("unit:demo::ok", "unit:ok"),
    );
    let run = with_run(
        &demo,
        &[["--coverage", "--no-auto-receipts"], WITH_PASS].concat(),
    )
    .report(1);
    assert_eq!(run["execution"]["run"], "blocked");
    assert_eq!(run["findings"][0]["code"], "unauthorized_change");
    assert_eq!(run["obligations"][0]["cases"][0]["verdict"], "PASS");
    assert_eq!(run["inputs"][0]["source"], "unbound_import");
    assert_eq!(taken(&demo), "");
}

#[test]
fn compact_coverage_distinguishes_waivers_from_verification_and_pending_work() {
    let brief = |demo: &Demo| {
        let old = status(demo, &["--compact", "--format", "json"]).report(0);
        let mut current = status(demo, &["--compact", "--coverage", "--format", "json"]).report(0);
        let counts = current.as_object_mut().unwrap().remove("coverage").unwrap();
        assert_eq!(current, old);
        (counts, current["pending_count"].clone())
    };
    let counts = |verified: usize, waived: usize, unresolved: usize| {
        json!({
            "total":verified+waived+unresolved, "verified":verified, "waived":waived, "unresolved":unresolved
        })
    };
    let waived = Demo::new("compact-waived", true, |_| {});
    assert_eq!(brief(&waived), (counts(0, 2, 0), json!(0)));
    for format in ["text", "markdown"] {
        let output = status(&waived, &["--compact", "--coverage", "--format", format]);
        assert_eq!(output.code, 0);
        assert!(
            output.stdout.ends_with(
                "coverage: {\"total\":2,\"verified\":0,\"waived\":2,\"unresolved\":0}\n"
            )
        );
    }
    let waived_report = with_run(&waived, &["--coverage"]).report(0);
    assert_eq!(waived_report["obligations"][0]["cases"], json!([]));
    let mixed = Demo::new("compact-mixed", true, |files| {
        files.insert(INV2, second("active", 1));
    });
    assert_eq!(brief(&mixed), (counts(0, 2, 1), json!(1)));
    with_run(&mixed, &[]).report(0);
    assert_eq!(brief(&mixed), (counts(1, 2, 0), json!(0)));
    let plain = Demo::new("compact-verified", false, |_| {});
    with_run(&plain, &[]).report(0);
    assert_eq!(brief(&plain), (counts(2, 0, 0), json!(0)));
    assert_eq!(taken(&plain), "emit.py\n");

    let revoked = Demo::new("compact-revoked", true, withdrawn);
    assert_eq!(brief(&revoked), (counts(0, 0, 2), json!(3)));
    let conflict = Demo::new("compact-conflict", true, overlapping);
    assert_eq!(brief(&conflict), (counts(0, 0, 4), json!(5)));
    let report = with_run(&conflict, &["--coverage"]).report(2);
    assert_eq!(report["obligations"][0]["cases"], json!([]));
}
