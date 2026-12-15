#![cfg(test)]

//! The readers on literals shaped after real outputs of cargo-nextest 0.9, pytest 7.1, Vitest 3.2,
//! `go test -json` of Go 1.25 and CrateLens 0.1.1. Host names, paths and package names are
//! replaced, long tags are wrapped, and most Go events lose their `Time`, which no reader reads.

use super::cases;
use keelume_model::records::{Format, Outcome};

/// The cases an output decodes to, each as its ID and outcome.
fn read(format: Format, text: &str) -> Option<Vec<(String, &'static str)>> {
    let name = |outcome| match outcome {
        Outcome::Pass => "pass",
        Outcome::Fail => "fail",
        Outcome::Skip => "skip",
        Outcome::Error => "error",
    };
    let cases = cases(&format, text.as_bytes())?;
    Some(cases.into_iter().map(|c| (c.id, name(c.outcome))).collect())
}

fn expected(cases: &[(&str, &'static str)]) -> Option<Vec<(String, &'static str)>> {
    Some(cases.iter().map(|(id, o)| (id.to_string(), *o)).collect())
}

const NEXTEST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="nextest-run" tests="5" skipped="0" failures="1" errors="1"
        timestamp="2026-12-11T19:30:05.668+00:00" time="0.376">
    <testsuite name="hexyl" tests="2" skipped="0" errors="0" failures="1">
        <testcase name="tests::multiple_panels" classname="hexyl"
            timestamp="2026-12-11T19:30:05.668+00:00" time="0.012"/>
        <testcase name="tests::squeeze_works" classname="hexyl"
                timestamp="2026-12-11T19:30:05.668+00:00" time="0.015">
            <failure type="test failure with exit code 101">thread panicked</failure>
            <system-out>running 1 test</system-out>
        </testcase>
    </testsuite>
    <testsuite name="hexyl::integration_tests" tests="3" skipped="0" errors="1" failures="0">
        <testcase name="basic::fails_on_non_existing_input" classname="hexyl::integration_tests"
            time="0.298"/>
        <testcase name="leaky::passes" classname="hexyl::integration_tests" time="0.010">
            <error type="test passed but leaked handles"/>
        </testcase>
        <testcase name="flaky::passes" classname="hexyl::integration_tests" time="0.020">
            <flakyFailure type="test failure">thread panicked</flakyFailure>
            <system-out/>
        </testcase>
    </testsuite>
</testsuites>
"#;

#[test]
fn junit_names_nextest_cases_by_binary_and_test_path() {
    let cases = expected(&[
        ("hexyl::tests::multiple_panels", "pass"),
        ("hexyl::tests::squeeze_works", "fail"),
        (
            "hexyl::integration_tests::basic::fails_on_non_existing_input",
            "pass",
        ),
        // A leaky pass is an `<error>`, and a flaky pass has no `<failure>`.
        ("hexyl::integration_tests::leaky::passes", "error"),
        ("hexyl::integration_tests::flaky::passes", "pass"),
    ]);
    assert_eq!(read(Format::Junit, NEXTEST), cases);
}

const PYTEST: &str = concat!(
    r#"<?xml version="1.0" encoding="utf-8"?><testsuites><testsuite name="pytest" errors="2" "#,
    r#"failures="1" skipped="2" tests="6" time="4.077" timestamp="2026-12-11T19:20:34.708757" "#,
    r#"hostname="localhost"><testcase classname="tests.test_escape" "#,
    r#"name="test_escape[markupsafe._native-abcd&amp;&gt;&lt;'&quot;efgh-abcd&amp;amp;]" "#,
    r#"time="0.002" /><testcase classname="tests.test_escape" name="test_escape[None--]" "#,
    r#"time="0.001"><skipped type="pytest.skip" message="speedups unavailable">tests/conftest.py:"#,
    r#"10: speedups unavailable</skipped></testcase><testcase classname="tests.test_markupsafe" "#,
    r#"name="test_xfail" time="0.001"><skipped type="pytest.xfail" message="known bug" />"#,
    r#"</testcase><testcase classname="tests.test_markupsafe" name="test_strict" time="0.001">"#,
    r#"<failure message="[XPASS(strict)] known bug" /></testcase><testcase "#,
    r#"classname="tests.test_markupsafe" name="test_setup" time="0.001"><error "#,
    r#"message="failed on setup with &quot;ValueError&quot;">fixture failed</error></testcase>"#,
    r#"<testcase classname="" name="tests.test_broken" time="0.000"><error "#,
    r#"message="collection failure">SyntaxError</error></testcase></testsuite></testsuites>"#,
);

#[test]
fn junit_reads_pytest_skips_xfails_errors_and_escaped_names() {
    let cases = expected(&[
        (
            "tests.test_escape::test_escape[markupsafe._native-abcd&><'\"efgh-abcd&amp;]",
            "pass",
        ),
        ("tests.test_escape::test_escape[None--]", "skip"),
        ("tests.test_markupsafe::test_xfail", "skip"),
        ("tests.test_markupsafe::test_strict", "fail"),
        ("tests.test_markupsafe::test_setup", "error"),
        // A collection error has an empty classname.
        ("tests.test_broken", "error"),
    ]);
    assert_eq!(read(Format::Junit, PYTEST), cases);
}

const VITEST: &str = r#"<?xml version="1.0" encoding="UTF-8" ?>
<testsuites name="vitest tests" tests="5" failures="1" errors="0" time="0.006474667">
    <testsuite name="sample/shape.test.mjs" timestamp="2026-12-11T11:30:18.129Z"
            hostname="localhost" tests="5" failures="1" errors="0" skipped="2" time="0.006474667">
        <testcase classname="sample/shape.test.mjs" name="outer &gt; plain" time="0.000759458">
        </testcase>
        <testcase classname="sample/shape.test.mjs" name="outer &gt; inner &gt; breaks"
                time="0.004493417">
            <failure message="expected 2 to be 1 // Object.is equality" type="AssertionError">
AssertionError: expected 2 to be 1 // Object.is equality
            </failure>
        </testcase>
        <testcase classname="sample/shape.test.mjs" name="outer &gt; inner &gt; later" time="0">
            <skipped/>
        </testcase>
        <testcase classname="sample/shape.test.mjs" name="outer &gt; inner &gt; same"
                time="0.000062542">
        </testcase>
        <testcase classname="sample/shape.test.mjs" name="outer &gt; inner &gt; same"
                time="0.000034709">
        </testcase>
    </testsuite>
</testsuites>
"#;

#[test]
fn junit_keeps_vitest_describe_names_and_a_repeated_id() {
    let cases = expected(&[
        ("sample/shape.test.mjs::outer > plain", "pass"),
        ("sample/shape.test.mjs::outer > inner > breaks", "fail"),
        ("sample/shape.test.mjs::outer > inner > later", "skip"),
        ("sample/shape.test.mjs::outer > inner > same", "pass"),
        ("sample/shape.test.mjs::outer > inner > same", "pass"),
    ]);
    assert_eq!(read(Format::Junit, VITEST), cases);
    // Windows line endings and a UTF-8 byte order mark change nothing.
    let windows = format!("\u{feff}{}", VITEST.replace('\n', "\r\n"));
    assert_eq!(read(Format::Junit, &windows), cases);
    // `--passWithNoTests` with nothing to run, and pytest selecting nothing.
    let empty = "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n\
                 <testsuites name=\"vitest tests\" tests=\"0\" failures=\"0\" errors=\"0\">\n\
                 </testsuites>\n";
    assert_eq!(read(Format::Junit, empty), Some(Vec::new()));
    let none = "<testsuites><testsuite name=\"pytest\" tests=\"0\" /></testsuites>";
    assert_eq!(read(Format::Junit, none), Some(Vec::new()));
}

#[test]
fn junit_that_is_not_well_formed_or_declares_a_doctype_is_malformed() {
    let cut = &VITEST[..VITEST.find("        <testcase").unwrap()];
    for text in [
        "<!DOCTYPE x [<!ENTITY a \"aaaa\">]><testsuites><testcase name=\"&a;\"/></testsuites>",
        "<!DOCTYPE testsuites SYSTEM \"junit.dtd\"><testsuites/>",
        cut,
        "",
        "<testsuites><testcase name=\"a\"/>",
        "<testsuites/><testsuites/>",
        "<testsuites/>text",
        "<testsuites><testcase classname=\"a\"/></testsuites>",
        "<testsuites><testcase name=\"a\" name=\"b\"/></testsuites>",
        "<testsuites><testcase name=\"a<b\"/></testsuites>",
        "{\"tests\": []}",
    ] {
        assert_eq!(read(Format::Junit, text), None, "{text}");
    }
    let latin1 = b"<testsuites><testcase name=\"caf\xe9\"/></testsuites>";
    assert!(cases(&Format::Junit, latin1).is_none());
    let utf16: Vec<u8> = "<testsuites/>"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert!(cases(&Format::Junit, &[&[0xff, 0xfe][..], &utf16].concat()).is_none());
}

const GO: &str = r#"{"Time":"2026-12-11T19:30:58.864391+00:00","Action":"start","Package":"ex/hz"}
{"Action":"run","Package":"ex/hz","Test":"TestOk"}
{"Action":"output","Package":"ex/hz","Test":"TestOk","Output":"=== RUN   TestOk\n"}
{"Action":"output","Package":"ex/hz","Test":"TestOk","Output":"--- PASS: TestOk (0.00s)\n"}
{"Action":"pass","Package":"ex/hz","Test":"TestOk","Elapsed":0}
{"Action":"run","Package":"ex/hz","Test":"TestSub"}
{"Action":"run","Package":"ex/hz","Test":"TestSub/a"}
{"Action":"pass","Package":"ex/hz","Test":"TestSub/a","Elapsed":0}
{"Action":"run","Package":"ex/hz","Test":"TestSub/b_c"}
{"Action":"fail","Package":"ex/hz","Test":"TestSub/b_c","Elapsed":0}
{"Action":"fail","Package":"ex/hz","Test":"TestSub","Elapsed":0}
{"Action":"run","Package":"ex/hz","Test":"TestSkip"}
{"Action":"skip","Package":"ex/hz","Test":"TestSkip","Elapsed":0}
{"Action":"run","Package":"ex/hz","Test":"TestSlow"}
{"Action":"output","Package":"ex/hz","Test":"TestSlow","Output":"panic: test timed out after 3s\n"}
{"Action":"output","Package":"ex/hz","Output":"FAIL\tex/hz\t3.012s\n"}
{"Action":"fail","Package":"ex/hz","Elapsed":3.012}
{"Time":"2026-12-11T19:30:58.864507+00:00","Action":"start","Package":"ex/hz/en"}
{"Action":"run","Package":"ex/hz/en","Test":"TestOk"}
{"Action":"pass","Package":"ex/hz/en","Test":"TestOk","Elapsed":0}
{"Action":"output","Package":"ex/hz/en","Output":"PASS\n"}
{"Action":"output","Package":"ex/hz/en","Output":"ok  \tex/hz/en\t0.002s\n"}
{"Action":"pass","Package":"ex/hz/en","Elapsed":0.002}
"#;

#[test]
fn go_test_names_each_test_and_subtest_by_package_and_final_action() {
    let cases = expected(&[
        ("ex/hz::TestOk", "pass"),
        ("ex/hz::TestSub", "fail"),
        ("ex/hz::TestSub/a", "pass"),
        ("ex/hz::TestSub/b_c", "fail"),
        ("ex/hz::TestSkip", "skip"),
        // A test that timed out has no final action.
        ("ex/hz::TestSlow", "error"),
        ("ex/hz/en::TestOk", "pass"),
    ]);
    assert_eq!(read(Format::GoTest, GO), cases);
    // Windows line endings and blank lines change nothing.
    let windows = GO.replace('\n', "\r\n\r\n");
    assert_eq!(read(Format::GoTest, &windows), cases);
}

#[test]
fn go_test_skips_every_test_of_a_cached_package() {
    let cached = GO.replace("ex/hz/en\\t0.002s", "ex/hz/en\\t(cached)");
    let cases = read(Format::GoTest, &cached).unwrap();
    assert_eq!(cases[0], ("ex/hz::TestOk".to_owned(), "pass"));
    assert_eq!(cases[6], ("ex/hz/en::TestOk".to_owned(), "skip"));
    // `-count=2` runs a test twice, and both runs are cases.
    let english = &GO[GO.find("{\"Time\":\"2026-12-11T19:30:58.864507").unwrap()..];
    let ids = read(Format::GoTest, &english.repeat(2)).unwrap();
    let ids: Vec<String> = ids.into_iter().map(|c| c.0).collect();
    assert_eq!(ids, ["ex/hz/en::TestOk"; 2]);
}

#[test]
fn interleaved_go_tests_only_take_their_own_package_result() {
    let go = r#"{"Action":"pass","Package":"ex/a","Test":"TestX"}
{"Action":"pass","Package":"ex/b","Test":"TestY"}
{"Action":"output","Package":"ex/b","Output":"ok  \tex/b\t(cached)\tcoverage: 90%\n"}
{"Action":"pass","Package":"ex/b"}
{"Action":"pass","Package":"ex/c","Test":"TestZ"}
{"Action":"output","Package":"ex/c","Output":"fixtures\t(cached)\n"}
{"Action":"pass","Package":"ex/c"}
"#;
    let cases = expected(&[
        ("ex/a::TestX", "error"),
        ("ex/b::TestY", "skip"),
        ("ex/c::TestZ", "pass"),
    ]);
    assert_eq!(read(Format::GoTest, go), cases);
}

#[test]
fn a_go_package_that_fails_without_a_failed_test_is_an_errored_case() {
    let build = r##"
{"ImportPath":"ex/bad [ex/bad.test]","Action":"build-output","Output":"# ex/bad\n"}
{"ImportPath":"ex/bad [ex/bad.test]","Action":"build-output","Output":"bad.go:2:13: undefined: x\n"}
{"ImportPath":"ex/bad [ex/bad.test]","Action":"build-fail"}
{"Time":"2026-12-11T19:31:00.235335+00:00","Action":"start","Package":"ex/bad"}
{"Action":"output","Package":"ex/bad","Output":"FAIL\tex/bad [build failed]\n"}
{"Action":"fail","Package":"ex/bad","Elapsed":0,"FailedBuild":"ex/bad [ex/bad.test]"}
"##;
    assert_eq!(
        read(Format::GoTest, build),
        expected(&[("ex/bad", "error")])
    );
    // A `TestMain` that exits 1 after its tests passed.
    let main = GO.replace(
        "\"Action\":\"pass\",\"Package\":\"ex/hz/en\",\"Elapsed\"",
        "\"Action\":\"fail\",\"Package\":\"ex/hz/en\",\"Elapsed\"",
    );
    let cases = read(Format::GoTest, &main).unwrap();
    assert_eq!(cases.last(), Some(&("ex/hz/en".to_owned(), "error")));
    assert_eq!(
        cases.len(),
        8,
        "a failed package with a failed test adds no case"
    );
    // A package without test files adds no case.
    let empty = r#"{"Time":"2026-12-11T19:31:00.378888+00:00","Action":"start","Package":"ex/empty"}
{"Action":"output","Package":"ex/empty","Output":"?   \tex/empty\t[no test files]\n"}
{"Action":"skip","Package":"ex/empty","Elapsed":0}
"#;
    assert_eq!(read(Format::GoTest, empty), Some(Vec::new()));
    assert_eq!(read(Format::GoTest, ""), Some(Vec::new()));
}

#[test]
fn go_test_output_with_a_line_that_is_no_event_is_malformed() {
    // Go before 1.24 prints a build failure as plain text on standard output.
    let text = format!("FAIL\tex/bad [build failed]\n{GO}");
    assert_eq!(read(Format::GoTest, &text), None);
    for line in [
        "[1]",
        "[]",
        "[\"pass\", \"ex/hz\", \"TestOk\", \"\"]",
        "\"pass\"",
        "null",
        "{\"Action\":\"pass\",\"Action\":\"fail\"}",
        "{\"Action\":\"pass\",\"Test\":5}",
        "{\"Action\":\"pass\"",
    ] {
        let text = format!("{GO}{line}\n");
        assert_eq!(read(Format::GoTest, &text), None, "{line}");
    }
}

/// A CrateLens v2 report with the top-level fields in the order CrateLens writes them.
fn lens(gating: &str, verdict: &str) -> String {
    format!(
        "{{\n  \"schema_version\": 2,\n  \"scenarios\": {{\"dev\": {{\"verdict\": \"PASS\"}}}},\n  \
         \"policy_snapshot\": null,\n  \"comparison\": null,\n  \"gating\": {gating},\n  \
         \"verdict\": {verdict},\n  \"exit_code\": 0,\n  \"findings\": []\n}}\n"
    )
}

#[test]
fn a_cratelens_report_is_one_case_with_an_empty_id() {
    for (gating, verdict, outcome) in [
        ("true", "\"PASS\"", "pass"),
        ("true", "\"VIOLATION\"", "fail"),
        ("false", "\"VIOLATION\"", "fail"),
        // Without a policy, and without its driver.
        ("false", "\"OBSERVED\"", "error"),
        ("true", "\"INCOMPLETE\"", "error"),
        ("false", "\"PASS\"", "error"),
        ("true", "\"CONFIG_ERROR\"", "error"),
    ] {
        let report = lens(gating, verdict);
        let case = expected(&[("", outcome)]);
        assert_eq!(read(Format::CratelensV2, &report), case, "{report}");
    }
    // Another schema is never read as a pass or a failure.
    for verdict in ["\"PASS\"", "\"VIOLATION\""] {
        let schema = lens("true", verdict).replace(": 2,", ": 3,");
        let case = expected(&[("", "error")]);
        assert_eq!(read(Format::CratelensV2, &schema), case, "{schema}");
    }
    let missing = lens("true", "\"PASS\"").replace("\"gating\": true,", "");
    let twice = lens("true", "\"PASS\"").repeat(2);
    for text in [
        missing.as_str(),
        &lens("true", "1"),
        &lens("\"true\"", "\"PASS\""),
        &twice,
        "[]",
        "[2, true, \"PASS\"]",
        "",
        "{\"schema_version\": 2, \"gating\": true, \"verdict\": \"PASS\", \"verdict\": \"PASS\"}",
    ] {
        assert_eq!(read(Format::CratelensV2, text), None, "{text}");
    }
}

#[test]
fn junit_identifies_cases_by_their_own_unqualified_attributes() {
    let xml = r#"<testsuite xmlns="urn:report" xmlns:x="urn:other" classname="parent">
        <testcase x:name="alt" x:classname="other" name="A&amp;B" classname="p&#107;g"/>
        <testcase name="A&amp;B" classname="p&#107;g" x:name="alt" x:classname="other"/>
        <testcase x:classname="other" name="bare"/>
        <testcase x:classname="other" classname="" name=" Mixed "/>
    </testsuite>"#;
    assert_eq!(
        read(Format::Junit, xml),
        expected(&[
            ("pkg::A&B", "pass"),
            ("pkg::A&B", "pass"),
            ("bare", "pass"),
            (" Mixed ", "pass"),
        ])
    );
    for attrs in ["x:name='alt'", "x:name='alt' name=''"] {
        let xml =
            format!("<testsuite xmlns:x='urn:other' name='suite'><testcase {attrs}/></testsuite>");
        assert_eq!(read(Format::Junit, &xml), None, "{xml}");
    }
}

#[test]
fn junit_distinguishes_unqualified_status_from_extension_attributes() {
    let xml = r#"<testsuite xmlns="urn:report" xmlns:x="urn:other">
        <testcase name="one" status="disab&#108;ed"/>
        <testcase name="two" x:status="disabled"/>
        <testcase name="three" status="disabled"><error/></testcase>
    </testsuite>"#;
    assert_eq!(
        read(Format::Junit, xml),
        expected(&[("one", "skip"), ("two", "pass"), ("three", "error")])
    );
}

#[test]
fn a_failure_fails_a_junit_case_whatever_else_it_holds() {
    let both = "<testsuites><testcase classname=\"t\" name=\"a\"><failure/><error/><skipped/>\
                </testcase></testsuites>";
    assert_eq!(read(Format::Junit, both), expected(&[("t::a", "fail")]));
}

#[test]
fn a_go_package_that_fails_without_a_failed_test_is_not_hidden_by_a_longer_package_name() {
    let go = r#"{"Action":"fail","Package":"ex/a","Elapsed":0}
{"Action":"run","Package":"ex/ab","Test":"TestX"}
{"Action":"fail","Package":"ex/ab","Test":"TestX","Elapsed":0}
{"Action":"fail","Package":"ex/ab","Elapsed":0}
"#;
    let cases = expected(&[("ex/ab::TestX", "fail"), ("ex/a", "error")]);
    assert_eq!(read(Format::GoTest, go), cases);
}

#[test]
fn a_cached_go_package_does_not_skip_the_tests_of_a_longer_package_name() {
    let go = r#"{"Action":"run","Package":"ex/a","Test":"TestX"}
{"Action":"pass","Package":"ex/a","Test":"TestX","Elapsed":0}
{"Action":"output","Package":"ex/a","Output":"ok  \tex/a\t(cached)\n"}
{"Action":"pass","Package":"ex/a","Elapsed":0}
{"Action":"run","Package":"ex/ab","Test":"TestY"}
{"Action":"pass","Package":"ex/ab","Test":"TestY","Elapsed":0}
{"Action":"pass","Package":"ex/ab","Elapsed":0}
"#;
    let cases = expected(&[("ex/a::TestX", "skip"), ("ex/ab::TestY", "pass")]);
    assert_eq!(read(Format::GoTest, go), cases);
}
