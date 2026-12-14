//! P14 and P15: matching case IDs and interpreting producer formats.

use super::fixture::{Demo, GO_PASS, INV, PROJECT, edit, fault, junit, lens, write};
use super::{FAIL_SHA256, PASS_SHA256, WITH_PASS, gaps, owed};
use serde_json::json;
use std::collections::BTreeMap;

#[test]
fn p14_each_entry_needs_one_passed_case_in_every_input() {
    let twice = junit("").replace(
        "<testcase name=\"deny\"",
        "<testcase name=\"ok\" classname=\"demo\"/>\n<testcase name=\"deny\"",
    );
    let demo = Demo::new("p14", false, |files| {
        files.insert("out/twice.xml", twice);
        files.insert("out/error.xml", junit("<error/>"));
        let ok = "<testcase name=\"ok\" classname=\"demo\"></testcase>\n";
        files.insert("out/deny.xml", junit("").replace(ok, ""));
    });
    let check = |specs: &[&str], code| {
        let args: Vec<&str> = specs.iter().flat_map(|spec| ["--evidence", spec]).collect();
        demo.check(&args).report(code)
    };
    let worker = owed("PASS", &[]);
    let report = check(&["unit=out/fail.xml"], 1);
    assert_eq!(
        gaps(&report),
        [
            owed("VIOLATION", &["failed_case unit:demo::ok"]),
            worker.clone()
        ]
    );
    assert_eq!(
        report["counts"],
        json!({"passed": 1, "failed": 1, "skipped": 0})
    );
    let report = check(&["unit=out/skip.xml"], 2);
    assert_eq!(
        gaps(&report),
        [
            owed("INCOMPLETE", &["not_executed unit:demo::ok"]),
            worker.clone()
        ]
    );
    assert_eq!(
        report["counts"],
        json!({"passed": 1, "failed": 0, "skipped": 1})
    );
    let report = check(&["unit=out/twice.xml"], 2);
    assert_eq!(
        gaps(&report),
        [
            owed("INCOMPLETE", &["ambiguous_locator unit:demo::ok"]),
            worker.clone()
        ]
    );

    // Inputs that disagree on a case conflict, whatever their order.
    for specs in [
        ["unit=out/pass.xml", "unit=out/fail.xml"],
        ["unit=out/fail.xml", "unit=out/pass.xml"],
    ] {
        let report = check(&specs, 2);
        assert_eq!(report["verdict"], "CONFLICT");
        let api = &report["obligations"][0];
        assert_eq!(
            gaps(&report),
            [
                owed("CONFLICT", &["contradictory_evidence unit:demo::ok"]),
                worker.clone()
            ]
        );
        assert_eq!(api["witness_input_indices"], json!([0, 1]));
        assert_eq!(api["witnesses"], json!([]));
        assert_eq!(report["inputs"][0]["raw_sha256"], PASS_SHA256);
        assert_eq!(report["inputs"][1]["raw_sha256"], FAIL_SHA256);
        assert_eq!(api["overlap"], json!(["unit:demo::ok"]));
        assert_eq!(api["input_indices"], json!([0, 1]));
        assert!(
            report["obligations"][1]
                .get("witness_input_indices")
                .is_none()
        );
        assert_eq!(report["obligations"][1]["witnesses"], json!([]));
        assert_eq!(
            report["counts"],
            json!({"passed": 3, "failed": 1, "skipped": 0})
        );
    }
    // A case is absent only when no input reports it, and a case skipped in one input and
    // errored in another is in one outcome class.
    check(&["unit=out/pass.xml", "unit=out/deny.xml"], 0);
    let report = check(&["unit=out/skip.xml", "unit=out/error.xml"], 2);
    assert_eq!(
        gaps(&report),
        [
            owed("INCOMPLETE", &["not_executed unit:demo::ok"]),
            worker.clone()
        ]
    );

    // A required ID binds every obligation that names its check.
    let required = edit(
        PROJECT,
        "output = \"out/unit.xml\"\n",
        "output = \"out/unit.xml\"\nrequired_ids = [\"demo::gone\"]\n",
    );
    let report = Demo::new("p14-required", false, required)
        .check(&WITH_PASS)
        .report(2);
    let gone = owed("INCOMPLETE", &["missing_required_id unit:demo::gone"]);
    assert_eq!(gaps(&report), [gone.clone(), gone]);

    // A bare check needs cases.
    let bare = |files: &mut BTreeMap<&str, String>| {
        edit(INV, "api = [\"unit:demo::ok\"]", "api = [\"unit\"]")(files);
        let none = "<testsuites name=\"nextest-run\" tests=\"0\">\n</testsuites>\n";
        files.insert("out/none.xml", none.to_owned());
    };
    let demo = Demo::new("p14-bare", false, bare);
    let report = demo.check(&[]).report(2);
    assert_eq!(gaps(&report)[0], owed("INCOMPLETE", &["no_evidence unit"]));
    let report = demo.check(&["--evidence", "unit=out/none.xml"]).report(2);
    let none = [
        owed("INCOMPLETE", &["no_cases unit"]),
        owed("INCOMPLETE", &["missing_required_id unit:demo::deny"]),
    ];
    assert_eq!(gaps(&report), none);
    assert_eq!(
        report["counts"],
        json!({"passed": 0, "failed": 0, "skipped": 0})
    );
    assert_eq!(report["obligations"][0]["input_indices"], json!([0]));
    assert_eq!(report["inputs"][0]["source"], "unbound_import");
    assert_eq!(report["inputs"][0]["counts"], report["counts"]);
    assert_eq!(demo.check(&WITH_PASS).report(0)["verdict"], "PASS");
}

#[test]
fn an_entry_names_cases_by_suffix_and_a_bare_check_judges_each_case_by_its_id() {
    // `x::demo::ok` also ends in `::demo::ok`, and `demo::ok` is skipped beside it.
    let shadow = junit("<skipped/>").replace(
        "<testcase name=\"deny\"",
        "<testcase name=\"demo::ok\" classname=\"x\"/>\n<testcase name=\"deny\"",
    );
    let demo = Demo::new("evid-02", false, |files| {
        // `unit:ok` names `demo::ok`, but `unit:eny` names no case: `demo::deny` does not end
        // in `::eny`.
        let surfaces = "api = [\"unit:ok\", \"unit:zz\", \"unit:aa\", \"unit:eny\"]\n\
                        shadow = [\"unit:demo::ok\", \"unit\"]\n";
        edit(INV, "api = [\"unit:demo::ok\"]\n", surfaces)(files);
        edit(INV, "worker = [\"unit:demo::deny\"]", "worker = [\"unit\"]")(files);
        files.insert("out/shadow.xml", shadow);
    });
    let check = |specs: &[&str], code| {
        let args: Vec<&str> = specs.iter().flat_map(|spec| ["--evidence", spec]).collect();
        demo.check(&args).report(code)
    };
    // The obligation takes its worst gap's verdict, and lists its gaps worst first, then by
    // ID. A bare check names each case by its full ID.
    let report = check(&["unit=out/fail.xml"], 2);
    let expected = [
        owed(
            "INCOMPLETE",
            &[
                "missing_required_id unit:aa",
                "missing_required_id unit:eny",
                "missing_required_id unit:zz",
                "failed_case unit:ok",
            ],
        ),
        owed("VIOLATION", &["failed_case unit:demo::ok"]),
        owed("VIOLATION", &["failed_case unit:demo::ok"]),
    ];
    assert_eq!(gaps(&report), expected);
    // Gaps of one ID and verdict are listed by code.
    let report = check(&["unit=out/shadow.xml"], 2);
    let expected = [
        owed(
            "INCOMPLETE",
            &[
                "missing_required_id unit:aa",
                "missing_required_id unit:eny",
                "ambiguous_locator unit:ok",
                "missing_required_id unit:zz",
            ],
        ),
        owed(
            "INCOMPLETE",
            &[
                "ambiguous_locator unit:demo::ok",
                "not_executed unit:demo::ok",
            ],
        ),
        owed("INCOMPLETE", &["not_executed unit:demo::ok"]),
    ];
    assert_eq!(gaps(&report), expected);
    // A conflict's overlap names the case by its full ID.
    let report = check(&["unit=out/pass.xml", "unit=out/fail.xml"], 2);
    assert_eq!(
        report["obligations"][0]["missing"][0],
        json!({"code": "contradictory_evidence", "id": "unit:ok"})
    );
    assert_eq!(
        report["obligations"][0]["overlap"],
        json!(["unit:demo::ok"])
    );
    assert_eq!(
        gaps(&report)[2],
        owed("CONFLICT", &["contradictory_evidence unit:demo::ok"])
    );
}

/// The ex/demo package failing to build, as Go 1.24 and later report it.
const GO_BROKEN: &str = r##"
{"ImportPath":"ex/demo [ex/demo.test]","Action":"build-output","Output":"# ex/demo\n"}
{"ImportPath":"ex/demo [ex/demo.test]","Action":"build-fail"}
{"Action":"start","Package":"ex/demo"}
{"Action":"output","Package":"ex/demo","Output":"FAIL\tex/demo [build failed]\n"}
{"Action":"fail","Package":"ex/demo","Elapsed":0,"FailedBuild":"ex/demo [ex/demo.test]"}
"##;

/// The fixture with a `go-test` check `go` and a `cratelens-v2` check `arch`, both cited by
/// INV-001's `build` surface, and their outputs.
fn p15(files: &mut BTreeMap<&str, String>) {
    let checks = "\n[checks.go]\ncommand = [\"go\", \"test\", \"-json\", \"-count=1\", \"./...\"]\n\
        format = \"go-test\"\n\n\
        [checks.arch]\ncommand = [\"cratelens\", \"check\", \"--format\", \"json\"]\n\
        format = \"cratelens-v2\"\n";
    files.get_mut(PROJECT).unwrap().push_str(checks);
    let build = "build = [\"go:ex/demo::TestOk\", \"go:TestOk\", \"arch\"]\n";
    edit(
        INV,
        "[surface_checks]\n",
        &format!("[surface_checks]\n{build}"),
    )(files);
    files.insert("out/go.jsonl", GO_PASS.to_owned());
    files.insert("out/cached.jsonl", GO_PASS.replace("0.002s", "(cached)"));
    files.insert("out/broken.jsonl", GO_BROKEN.to_owned());
    files.insert("out/arch.json", lens(true, "PASS"));
    files.insert("out/observed.json", lens(false, "PASS"));
    files.insert("out/violation.json", lens(false, "VIOLATION"));
}

#[test]
fn p15b_go_needs_the_package_result_after_a_test_pass() {
    let demo = Demo::new("p15b", false, p15);
    let args = [
        &WITH_PASS[..],
        &[
            "--evidence",
            "go=out/go.jsonl",
            "--evidence",
            "arch=out/arch.json",
        ],
    ]
    .concat();
    let input = demo.dir.join("out/go.jsonl");
    let replay = GO_PASS
        .split_once(r#"{"Action":"output","Package":"ex/demo","Output":"PASS"#)
        .unwrap()
        .0;
    write(&input, replay);
    let report = demo.check(&args).report(2);
    let missing = ["not_executed go:TestOk", "not_executed go:ex/demo::TestOk"];
    assert_eq!(gaps(&report)[1], owed("INCOMPLETE", &missing));

    // A cached package interleaved before ex/demo finishes affects only its own cases.
    let cached = GO_PASS
        .replace("ex/demo", "q")
        .replace("TestOk", "TestY")
        .replace("0.002s", "(cached)");
    write(
        &input,
        &GO_PASS.replace(replay, &format!("{replay}{cached}")),
    );
    assert_eq!(demo.check(&args).report(0)["counts"]["skipped"], 1);

    // An ordinary TestMain log happens to include the cache marker.
    write(
        &input,
        &GO_PASS.replace(r#"PASS\n"#, r#"fixtures\t(cached)\n"#),
    );
    let report = demo.check(&args).report(0);
    assert_eq!(gaps(&report)[1], owed("PASS", &[]));
}

#[test]
fn p15_go_test_and_cratelens_outputs_are_read_as_cases() {
    let demo = Demo::new("p15", false, p15);
    let check = |go: &str, arch: &str, code| {
        let args = [&WITH_PASS[..], &["--evidence", go, "--evidence", arch]].concat();
        let report = demo.check(&args).report(code);
        let build = report["obligations"][1].clone();
        assert_eq!(build["id"], "INV-001/build");
        (report, build)
    };
    let (report, build) = check("go=out/go.jsonl", "arch=out/arch.json", 0);
    assert_eq!(
        report["counts"],
        json!({"passed": 4, "failed": 0, "skipped": 0})
    );
    assert_eq!(build["input_indices"], json!([0, 1]));
    for (i, check) in ["arch", "go", "unit"].into_iter().enumerate() {
        assert_eq!(report["inputs"][i]["check_id"], check);
        assert_eq!(report["inputs"][i]["source"], "unbound_import");
    }
    // Each obligation cites the inputs of the checks it names only.
    assert_eq!(report["obligations"][0]["input_indices"], json!([2]));
    assert_eq!(report["inputs"][2]["raw_sha256"], PASS_SHA256);

    let (_, build) = check("go=out/cached.jsonl", "arch=out/arch.json", 2);
    let cached = ["not_executed go:TestOk", "not_executed go:ex/demo::TestOk"];
    assert_eq!(
        gaps(&json!({"obligations": [build]})),
        [owed("INCOMPLETE", &cached)]
    );
    let (_, build) = check("go=out/go.jsonl", "arch=out/observed.json", 2);
    assert_eq!(
        build["missing"],
        json!([{"code": "not_executed", "id": "arch"}])
    );
    let (_, build) = check("go=out/go.jsonl", "arch=out/violation.json", 1);
    assert_eq!(
        build["missing"],
        json!([{"code": "failed_case", "id": "arch"}])
    );
    // Two CrateLens reports that disagree overlap on the bare check.
    let args = [
        &WITH_PASS[..],
        &[
            "--evidence",
            "go=out/go.jsonl",
            "--evidence",
            "arch=out/arch.json",
            "--evidence",
            "arch=out/violation.json",
        ],
    ]
    .concat();
    let build = demo.check(&args).report(2)["obligations"][1].clone();
    assert_eq!(
        build["missing"],
        json!([{"code": "contradictory_evidence", "id": "arch"}])
    );
    assert_eq!(build["overlap"], json!(["arch"]));
    // A package that failed with no failed test is one case that never passed.
    let (_, build) = check("go=out/broken.jsonl", "arch=out/arch.json", 2);
    let missing = [
        "missing_required_id go:TestOk",
        "missing_required_id go:ex/demo::TestOk",
    ];
    assert_eq!(
        gaps(&json!({"obligations": [build]})),
        [owed("INCOMPLETE", &missing)]
    );
    let bare = |files: &mut BTreeMap<&str, String>| {
        p15(files);
        edit(
            INV,
            "build = [\"go:ex/demo::TestOk\", \"go:TestOk\", \"arch\"]",
            "build = [\"go\"]",
        )(files);
    };
    let other = Demo::new("p15-bare", false, bare);
    let args = [&WITH_PASS[..], &["--evidence", "go=out/broken.jsonl"]].concat();
    let report = other.check(&args).report(2);
    assert_eq!(
        report["obligations"][1]["missing"],
        json!([{"code": "not_executed", "id": "go:#b07c287d8d5627af24ea2b55c697085f152966d5c0404cc9e588a58f87bb6914"}])
    );
    assert_eq!(
        report["counts"],
        json!({"passed": 2, "failed": 0, "skipped": 1})
    );

    // Malformed native output, in each format.
    write(
        &demo.dir.join("out/doctype.xml"),
        // Well-formed, with a DOCTYPE after the XML declaration.
        &junit("").replacen("?>\n", "?>\n<!DOCTYPE testsuites>\n", 1),
    );
    write(
        &demo.dir.join("out/text.jsonl"),
        &format!("FAIL\tex/demo [build failed]\n{GO_PASS}"),
    );
    write(
        &demo.dir.join("out/partial.json"),
        &lens(true, "PASS").replace(",\"gating\":true", ""),
    );
    write(
        &demo.dir.join("out/root.xml"),
        r#"<data><testcase name="ok"/></data>"#,
    );
    write(
        &demo.dir.join("out/package.jsonl"),
        r#"{"Action":"pass","Test":"TestOk"}"#,
    );
    for spec in [
        "unit=out/doctype.xml",
        "unit=out/root.xml",
        "go=out/package.jsonl",
        "go=out/text.jsonl",
        "arch=out/partial.json",
        "unit=out/go.jsonl",
        "arch=out/pass.xml",
    ] {
        let reason = demo.check(&["--evidence", spec]).config_error();
        assert_eq!(reason, "an evidence input is malformed", "{spec}");
    }

    // A case of a `cratelens-v2` check cannot be cited or required.
    let cited = |files: &mut BTreeMap<&str, String>| {
        p15(files);
        edit(INV, "\"arch\"]", "\"arch:x\"]")(files);
    };
    let reason = fault("p15-case", cited, "invariants/INV-001.toml");
    assert!(
        reason.ends_with(": a check-list entry names a case of a cratelens-v2 check"),
        "{reason}"
    );
    let required = |files: &mut BTreeMap<&str, String>| {
        p15(files);
        edit(
            PROJECT,
            "format = \"cratelens-v2\"\n",
            "format = \"cratelens-v2\"\nrequired_ids = []\n",
        )(files);
    };
    let reason = fault("p15-required", required, "keelume.toml");
    assert_eq!(
        reason,
        "keelume.toml: a cratelens-v2 check has required_ids"
    );
    let named = edit(PROJECT, "[checks.unit]", "[checks.receipt]");
    let reason = fault("check-receipt", named, "keelume.toml");
    assert_eq!(reason, "keelume.toml: a check is named receipt");
}
