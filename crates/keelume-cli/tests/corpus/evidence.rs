//! Native evidence is credited by check and the two original identity fields.

use super::fixture::*;
use serde_json::{Value, json};

// The first two rows in requirement order are demo/deny and demo/ok.
// Any added intents below sort after the fixture's api intent.
const OK: &str = r#"<testsuite><testcase classname="demo" name="ok"/></testsuite>"#;
const DENY: &str = r#"<testsuite><testcase classname="demo" name="deny"/></testsuite>"#;
const WHOLE: &str = "[verify.suite]\ncheck = 'unit'\nall = true\n";
const PEER: &str = "[verify.peer]\ncheck = 'peer'\ncases = [['demo', 'deny']]\n";

fn extend(checks: &str, intents: &str) -> Repo {
    let repo = Repo::new();
    repo.write(PROJECT, &format!("{CONFIG}{checks}"));
    repo.write(INV, &format!("{PROMISE}\n{intents}"));
    repo.commit("Add verification");
    repo
}

fn extra(cases: &str) -> String {
    junit("").replace("</testsuite>", &format!("{cases}</testsuite>"))
}

#[test]
fn shards_keep_exact_sources_after_deduplication() {
    let repo = extend(
        "",
        "[verify.permission]\ncheck = 'unit'\ncases = [['demo', 'deny']]\n",
    );
    repo.write("out/ok.xml", OK);
    repo.write("out/deny.xml", DENY);
    repo.write("out/keelume-path-canary=copy.xml", OK);
    let ok = ["--evidence", "unit=out/ok.xml"];
    let deny = ["--evidence", "unit=out/deny.xml"];
    let copy = ["--evidence", "unit=out/keelume-path-canary=copy.xml"];
    let report = repo.check(0, &[ok, deny].concat());
    assert_eq!(report, repo.check(0, &[deny, ok, copy, ok].concat()));
    let inputs = report["inputs"].as_array().unwrap();
    assert_eq!(inputs.len(), 2);
    let expected = [
        (
            "deny",
            "6843a2a9ac139aa00030c8aa8ff6ee067d9e11f8a542ca0dde9b597b804125f2",
        ),
        (
            "ok",
            "7150761435c24371e7f5805179e6050dfe907583f4571b8d1f1e8134531c7958",
        ),
    ];
    for (i, (name, hash)) in expected.into_iter().enumerate() {
        assert_eq!(
            inputs[i],
            json!({
                "check_id": "unit", "raw_sha256": hash, "source": "unbound_import",
                "counts": {"passed": 1, "failed": 0, "skipped": 0, "errors": 0}
            })
        );
        let row = &report["requirements"][i];
        assert_eq!(row["id"], "INV-001/api");
        assert_eq!(row["case"], json!(["demo", name]));
        assert_eq!(
            row["matches"],
            json!([{"input_index": i, "outcome": "pass"}])
        );
    }
    let rows = &report["requirements"];
    assert_eq!(rows[2]["id"], "INV-001/permission");
    assert_eq!(rows[2]["matches"], rows[0]["matches"]);
    // A distinct, overlapping report contributes a second match for each case.
    let overlap = repo.check(0, &[PASS, ok, deny].concat());
    for i in 0..2 {
        assert_eq!(
            overlap["requirements"][i]["matches"],
            json!([
                {"input_index": i, "outcome": "pass"}, {"input_index": 2, "outcome": "pass"}
            ])
        );
    }
}

#[test]
fn only_current_reports_for_the_same_check_can_supply_a_case() {
    let repo = extend("peer = 'junit'\n", PEER);
    let peer = ["--evidence", "peer=out/pass.xml"];
    let both = repo.check(0, &[PASS, peer].concat());
    let inputs = &both["inputs"];
    assert_eq!(inputs.as_array().unwrap().len(), 2);
    assert_eq!(inputs[0]["check_id"], "peer");
    assert_eq!(inputs[1]["check_id"], "unit");
    assert_eq!(inputs[0]["raw_sha256"], inputs[1]["raw_sha256"]);
    let rows = &both["requirements"];
    for (index, source) in [(0, 1), (1, 1), (2, 0)] {
        assert_eq!(
            rows[index]["matches"],
            json!([{"input_index": source, "outcome": "pass"}])
        );
    }
    // An untracked v3 receipt cannot complete a later invocation.
    let old = json!({
        "schema_version": 1, "id": "EV-0123456789ab", "check_id": "unit",
        "check_digest": "3d45f090e8cb4311e399b60f4d717c8346919f4c9a9fdeb604e80f78160fbb2f",
        "tree_sha": repo.git(&["rev-parse","HEAD^{tree}"]), "commit_sha": repo.git(&["rev-parse","HEAD"]),
        "execution_env": {"os": std::env::consts::OS, "arch": std::env::consts::ARCH},
        "raw_sha256": inputs[1]["raw_sha256"], "counts": {"passed": 2, "failed": 0, "skipped": 0},
        "results": [{"id": "demo::ok", "outcome": "pass"},{"id": "demo::deny", "outcome": "pass"}]
    });
    repo.write(".keelume/evidence/EV-0123456789ab.json", &old.to_string());
    let none = repo.check(2, &[]);
    assert_eq!(none["inputs"], json!([]));
    assert_eq!(none["requirements"][0]["gaps"], json!(["no_evidence"]));
    repo.write("out/ok.xml", OK);
    let partial = repo.check(2, &[peer, ["--evidence", "unit=out/ok.xml"]].concat());
    let rows = &partial["requirements"];
    assert_eq!(rows[0]["case"], json!(["demo", "deny"]));
    assert_eq!(rows[0]["gaps"], json!(["missing_required_id"]));
    assert_eq!(rows[0]["matches"], json!([]));
    assert_eq!(rows[1]["verdict"], "PASS");
    assert_eq!(rows[2]["verdict"], "PASS");
}

#[test]
fn junit_requires_both_original_identity_fields() {
    let repo = extend(
        "",
        "[verify.cost]\ncheck = 'unit'\ncases = [['module', 'cost::rebate']]\n",
    );
    for attrs in [
        r#"classname="different" name="cost::rebate""#,
        r#"classname="module" name="other::cost::rebate""#,
        r#"classname="keelume-user-canary::module" name="cost::rebate""#,
        r#"classname="module::cost" name="rebate""#,
        r#"name="module::cost::rebate""#,
        r#"classname="module" name="Cost::rebate""#,
    ] {
        repo.write("out/pass.xml", &extra(&format!("<testcase {attrs}/>")));
        let report = repo.check(2, &PASS);
        let row = &report["requirements"][2];
        assert_eq!(row["case"], json!(["module", "cost::rebate"]));
        assert_eq!(row["gaps"], json!(["missing_required_id"]));
        assert_eq!(row["matches"], json!([]));
    }
    let xml = extra(
        r#"<testcase classname="module" name="cost::rebate"/>
        <testcase classname="module::cost" name="rebate"><failure/></testcase>"#,
    );
    repo.write("out/pass.xml", &xml);
    let pass = repo.check(0, &PASS);
    assert_eq!(pass["requirements"][2]["verdict"], "PASS");
    assert_eq!(pass["unlisted_failures"], json!(["unit"]));

    // An ISO-8859-1 producer can write a different name with these same UTF-8 bytes.
    repo.write(
        INV,
        &format!("{PROMISE}\n[verify.text]\ncheck='unit'\ncases=[['demo','caf\u{e9}']]\n"),
    );
    repo.commit("Require the original non-ASCII case");
    let body = extra("<testcase classname='demo' name='caf\u{e9}'/>");
    let xml = format!("\u{feff}<?xml version='1.0'\r\nencoding = 'uTf-8'?>{body}");
    repo.write("out/pass.xml", &xml);
    repo.check(0, &PASS);
    repo.write(
        "out/other.xml",
        &xml.replace("\u{feff}", "").replace("uTf-8", "iso-8859-1"),
    );
    let other = ["--evidence", "unit=out/other.xml"];
    repo.run(3, &[CHECK.as_slice(), &other].concat());
    repo.run(3, &[CHECK.as_slice(), &PASS, &other].concat());
}

#[test]
fn junit_uses_only_plain_attributes_for_identity_and_execution() {
    let repo = extend("", WHOLE);
    let write = |attrs: &str, body: &str| {
        let xml = format!(
            r#"<testsuite xmlns:x="urn:extension" status="disabled">
            <testcase x:name="ok" name="deny" classname="demo"/>
            <testcase {attrs}>{body}</testcase>
        </testsuite>"#
        );
        repo.write("out/pass.xml", &xml);
    };
    let plain = r#"name="ok" classname="demo""#;
    let ext = r#"x:name="deny" x:classname="keelume-user-canary""#;
    for attrs in [format!("{ext} {plain}"), format!("{plain} {ext}")] {
        write(&format!(r#"{attrs} x:status="disabled""#), "");
        repo.check(0, &PASS);
        for (body, code, outcome, gap) in [
            ("", 2, "skip", "not_executed"),
            ("<error/>", 2, "error", "not_executed"),
            ("<failure/>", 1, "fail", "failed_case"),
        ] {
            write(
                &format!(r#"{attrs} x:status="run" status="disab&#108;ed""#),
                body,
            );
            let report = repo.check(code, &PASS);
            let rows = &report["requirements"];
            assert_eq!(rows[0]["verdict"], "PASS");
            for i in [1, 2] {
                assert_eq!(rows[i]["gaps"], json!([gap]));
                assert_eq!(
                    rows[i]["matches"],
                    json!([{"input_index": 0, "outcome": outcome}])
                );
            }
        }
    }
    // GoogleTest can report a skipped case without a skipped child.
    for marker in [
        "status='run' result='skipped'",
        "status='notrun'",
        "status='notrun' result='suppressed'",
    ] {
        write(&format!("{plain} {marker}"), "");
        let report = repo.check(2, &PASS);
        assert_eq!(
            report["inputs"][0]["counts"],
            json!({"passed": 1, "failed": 0, "skipped": 1, "errors": 0})
        );
        let rows = &report["requirements"];
        assert_eq!(rows[0]["verdict"], "PASS");
        for i in [1, 2] {
            assert_eq!(rows[i]["verdict"], "INCOMPLETE");
            assert_eq!(rows[i]["gaps"], json!(["not_executed"]));
            assert_eq!(
                rows[i]["matches"],
                json!([{"input_index": 0, "outcome": "skip"}])
            );
        }
    }
    for attrs in [
        "x:name='ok' name='different' classname='demo'",
        "x:classname='demo' name='ok'",
        "x:classname='demo' classname='other' name='ok'",
    ] {
        write(attrs, "");
        let report = repo.check(2, &PASS);
        assert_eq!(
            report["requirements"][1]["gaps"],
            json!(["missing_required_id"])
        );
        assert_eq!(report["requirements"][2]["verdict"], "PASS");
    }
    for attrs in ["x:name='ok'", "x:name='ok' name=''"] {
        write(attrs, "keelume-secret-canary");
        repo.run(3, &[CHECK.as_slice(), &PASS].concat());
    }
}

#[test]
fn ambiguous_cases_neither_create_nor_erase_conflicts() {
    let repo = extend("", WHOLE);
    let repeated = extra(
        r#"<testcase xmlns:x="urn:other" x:name="other" name="ok"
        classname="demo" status="disabled"/>"#,
    );
    repo.write("out/twice.xml", &repeated);
    repo.write("out/fail.xml", &junit("<failure/>"));
    repo.write("out/error.xml", &junit("<error/>"));
    repo.write(
        "out/skip.xml",
        &junit("").replace("name=\"ok\"", "name=\"ok\" status=\"disabled\""),
    );
    let twice = ["--evidence", "unit=out/twice.xml"];
    let fail = ["--evidence", "unit=out/fail.xml"];
    let skip = ["--evidence", "unit=out/skip.xml"];
    let error = ["--evidence", "unit=out/error.xml"];
    for (inputs, verdict, gaps) in [
        (vec![PASS, twice], "INCOMPLETE", json!(["ambiguous_case"])),
        (
            vec![twice, fail],
            "INCOMPLETE",
            json!(["ambiguous_case", "failed_case"]),
        ),
        (
            vec![twice, skip, error],
            "INCOMPLETE",
            json!(["ambiguous_case", "not_executed"]),
        ),
        (vec![skip, error], "INCOMPLETE", json!(["not_executed"])),
        (
            vec![skip, PASS],
            "CONFLICT",
            json!(["contradictory_evidence", "not_executed"]),
        ),
        (
            vec![fail, PASS, twice],
            "CONFLICT",
            json!(["ambiguous_case", "contradictory_evidence", "failed_case"]),
        ),
    ] {
        let report = repo.check(2, &inputs.concat());
        assert_eq!(report["verdict"], verdict);
        let rows = &report["requirements"];
        assert_eq!(rows[0]["verdict"], "PASS");
        for i in [1, 2] {
            assert_eq!(rows[i]["verdict"], verdict);
            assert_eq!(rows[i]["gaps"], gaps);
        }
    }
    let conflict = repo.check(2, &[twice, PASS, fail].concat());
    assert_eq!(conflict, repo.check(2, &[fail, twice, PASS, fail].concat()));
    let sources = &conflict["inputs"];
    assert_eq!(sources[0]["counts"]["skipped"], 1);
    assert_eq!(sources[1]["counts"]["failed"], 1);
    assert_eq!(sources[2]["counts"]["passed"], 2);
    assert_eq!(
        conflict["requirements"][1]["matches"],
        json!([
            {"input_index": 0, "outcome": "pass"}, {"input_index": 0, "outcome": "skip"},
            {"input_index": 1, "outcome": "fail"}, {"input_index": 2, "outcome": "pass"}
        ])
    );
}

#[test]
fn whole_checks_require_results_from_every_shard() {
    let repo = extend("", WHOLE);
    repo.write("out/empty.xml", "<testsuite/>");
    let empty = ["--evidence", "unit=out/empty.xml"];
    let alone = repo.check(2, &empty);
    let rows = &alone["requirements"];
    assert_eq!(rows[0]["gaps"], json!(["missing_required_id"]));
    assert_eq!(rows[2].get("case"), Some(&Value::Null));
    assert_eq!(rows[2]["gaps"], json!(["no_cases"]));
    assert_eq!(rows[2]["matches"], json!([]));
    assert_eq!(
        alone["inputs"][0]["counts"],
        json!({"passed":0,"failed":0,"errors":0,"skipped":0})
    );
    let mixed = repo.check(2, &[PASS, empty].concat());
    assert_eq!(mixed["inputs"].as_array().unwrap().len(), 2);
    assert_eq!(
        mixed["requirements"][2]["matches"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let rows = &mixed["requirements"];
    assert_eq!(rows[0]["verdict"], "PASS");
    assert_eq!(rows[1]["verdict"], "PASS");
    assert_eq!(rows[2]["gaps"], json!(["no_cases"]));
    // An unrelated passing result satisfies only the whole check.
    repo.write(
        "out/pass.xml",
        r#"<testsuite><testcase name="keelume-secret-canary"/></testsuite>"#,
    );
    let unrelated = repo.check(2, &PASS);
    assert_eq!(
        unrelated["requirements"][0]["gaps"],
        json!(["missing_required_id"])
    );
    assert_eq!(unrelated["requirements"][2]["verdict"], "PASS");
    let failed = OK.replace("/>", "><failure/></testcase>");
    repo.write("out/pass.xml", &failed);
    let partial = repo.check(2, &PASS);
    assert_eq!(partial["verdict"], "INCOMPLETE");
    assert_eq!(partial["requirements"][1]["gaps"], json!(["failed_case"]));
}

#[test]
fn unlisted_failures_are_private_and_reported_once_per_check() {
    let repo = extend("peer = 'junit'\n", PEER);
    let private = extra(
        r#"<testcase name="keelume-secret-canary"><failure/></testcase>
        <testcase classname="keelume-path-canary" name="other"><failure/></testcase>"#,
    );
    repo.write("out/pass.xml", &private);
    let peer = ["--evidence", "peer=out/pass.xml"];
    let both = [PASS, peer].concat();
    let pass = repo.check(0, &both);
    assert_eq!(pass["unlisted_failures"], json!(["peer", "unit"]));
    assert_eq!(pass["inputs"][0]["counts"]["failed"], 2);
    let text = |code| {
        let args = [&["check", "--base", "B"][..], &both].concat();
        String::from_utf8(repo.run(code, &args).stdout).unwrap()
    };
    let summary = text(0);
    for check in ["peer", "unit"] {
        let notice = format!("Unlisted failure or error in {check}");
        assert_eq!(summary.matches(&notice).count(), 1);
    }
    // The same private failures block a whole check but remain unlisted for its peer.
    repo.write(INV, &format!("{PROMISE}{PEER}{WHOLE}"));
    repo.commit("Require every unit test");
    let failed = repo.check(1, &both);
    assert_eq!(failed["unlisted_failures"], json!(["peer"]));
    let rows = &failed["requirements"];
    assert_eq!(rows[1]["verdict"], "PASS");
    assert_eq!(rows[3]["gaps"], json!(["failed_case"]));
    assert!(text(1).contains("failed_case"));
}

#[test]
fn go_needs_the_exact_package_and_an_uncached_finish() {
    let repo = extend(
        "go = 'go-test'\n",
        r#"
[verify.go]
check = "go"
cases = [["ex/demo", "TestOk"]]
[verify.suite]
check = "go"
all = true
"#,
    );
    let pass = r#"{"Action":"pass","Package":"ex/demo","Test":"TestOk"}"#;
    let finish = r#"{"Action":"pass","Package":"ex/demo"}"#;
    let cached = r#"{"Action":"output","Package":"ex/demo","Output":"ok  \tex/demo\t(cached)\n"}"#;
    let args = [PASS, ["--evidence", "go=out/go.json"]].concat();
    let complete = format!("{pass}\n{finish}");
    let wrong = complete.replace("ex/demo", "ex/other");
    let subtest = complete.replace("TestOk", "TestParent/TestOk");
    let replay = format!("{pass}\n{cached}\n{finish}");
    let start = r#"{"Action":"start","Package":"ex/demo"}"#;
    let restarted = format!(
        "{pass}\n{start}\n{}",
        complete.replace("TestOk", "TestOther")
    );
    // TestMain may fail after TestOk has passed.
    let failed = format!("{pass}\n{}", finish.replace("pass", "fail"));
    for (text, code, named, whole) in [
        (complete.as_str(), 0, json!([]), json!([])),
        (&wrong, 2, json!(["missing_required_id"]), json!([])),
        (&subtest, 2, json!(["missing_required_id"]), json!([])),
        (&replay, 2, json!(["not_executed"]), json!(["not_executed"])),
        (
            &restarted,
            2,
            json!(["not_executed"]),
            json!(["not_executed"]),
        ),
        (pass, 2, json!(["not_executed"]), json!(["not_executed"])),
        (&failed, 2, json!([]), json!(["not_executed"])),
        ("", 2, json!(["missing_required_id"]), json!(["no_cases"])),
    ] {
        repo.write("out/go.json", text);
        let report = repo.check(code, &args);
        let rows = &report["requirements"];
        assert_eq!(rows[2]["case"], json!(["ex/demo", "TestOk"]));
        assert_eq!(rows[2]["gaps"], named);
        assert_eq!(rows[3]["gaps"], whole);
    }
    let damaged = [b"{\"Time\":\"\xff\",".as_slice(), &complete.as_bytes()[1..]].concat();
    std::fs::write(repo.path.join("out/go.json"), damaged).unwrap();
    repo.run(3, &[CHECK.as_slice(), &args].concat());
    let bad = r#"{"Action":"  ","Package":"keelume-user-canary"}"#;
    repo.write("out/go.json", &format!("{complete}\n{bad}"));
    repo.run(3, &[CHECK.as_slice(), &args].concat());
}

#[test]
fn cratelens_requires_a_gating_schema_two_pass() {
    let repo = extend(
        "arch = 'cratelens-v2'\n",
        "[verify.build]\ncheck = 'arch'\nall = true\n",
    );
    for (path, schema, gating, verdict, code, outcome) in [
        ("out/fail.json", 2, false, "VIOLATION", 1, "fail"),
        ("out/observed.json", 2, false, "PASS", 2, "error"),
        ("out/new.json", 3, true, "PASS", 2, "error"),
        ("out/pass.json", 2, true, "PASS", 0, "pass"),
    ] {
        let lens = json!({"schema_version": schema, "gating": gating, "verdict": verdict});
        repo.write(path, &lens.to_string());
        let arch = format!("arch={path}");
        let report = repo.check(code, &[PASS, ["--evidence", &arch]].concat());
        let row = &report["requirements"][2];
        assert_eq!(row.get("case"), Some(&Value::Null));
        assert_eq!(
            row["matches"],
            json!([{"input_index": 0, "outcome": outcome}])
        );
    }
    let arch = ["--evidence", "arch=out/pass.json"];
    let failure = ["--evidence", "arch=out/fail.json"];
    let conflict = repo.check(2, &[PASS, arch, failure].concat());
    assert_eq!(conflict["verdict"], "CONFLICT");
    let row = &conflict["requirements"][2];
    assert_eq!(
        row["gaps"],
        json!(["contradictory_evidence", "failed_case"])
    );
    assert_eq!(row["matches"].as_array().unwrap().len(), 2);
    std::fs::write(
        repo.path.join("out/pass.json"),
        b"{\"schema_version\":2,\"gating\":true,\"verdict\":\"PASS\",\"extra\":\"\xff\"}",
    )
    .unwrap();
    repo.run(3, &[CHECK.as_slice(), &PASS, &arch].concat());
    repo.write(
        "out/pass.json",
        r#"{"schema_version": 2, "verdict": "keelume-secret-canary"}"#,
    );
    repo.run(3, &[CHECK.as_slice(), &PASS, &arch].concat());
}
