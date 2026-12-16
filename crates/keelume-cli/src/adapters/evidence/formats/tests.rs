#![cfg(test)]

//! The readers on literals shaped after real outputs of cargo-nextest 0.9, pytest 7.1, Vitest 3.2,
//! `go test -json` of Go 1.25 and CrateLens 0.1.1. Host names, paths and package names are
//! replaced, long tags are wrapped, and most Go events lose their `Time`, which no reader reads.

mod go;

use super::cases;
use keelume_model::records::{Format, Outcome};

type Row = (String, String, &'static str);

fn read(format: Format, text: &str) -> Option<Vec<Row>> {
    let name = |outcome| match outcome {
        Outcome::Pass => "pass",
        Outcome::Fail => "fail",
        Outcome::Skip => "skip",
        Outcome::Error => "error",
    };
    let cases = cases(&format, text.as_bytes())?;
    Some(
        cases
            .into_iter()
            .map(|c| (c.id.0, c.id.1, name(c.outcome)))
            .collect(),
    )
}

fn expected(cases: &[(&str, &str, &'static str)]) -> Option<Vec<Row>> {
    Some(
        cases
            .iter()
            .map(|&(group, name, outcome)| (group.to_owned(), name.to_owned(), outcome))
            .collect(),
    )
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
        ("hexyl", "tests::multiple_panels", "pass"),
        ("hexyl", "tests::squeeze_works", "fail"),
        (
            "hexyl::integration_tests",
            "basic::fails_on_non_existing_input",
            "pass",
        ),
        // A leaky pass is an `<error>`, and a flaky pass has no `<failure>`.
        ("hexyl::integration_tests", "leaky::passes", "error"),
        ("hexyl::integration_tests", "flaky::passes", "pass"),
    ]);
    assert_eq!(read(Format::Junit, NEXTEST), cases);
}

#[test]
fn junit_keeps_distinct_cases_that_would_share_a_joined_name() {
    let xml = r#"<testsuite>
        <testcase classname="hexyl::integration_tests" name="base::base2"/>
        <testcase classname="hexyl::integration_tests::base" name="base2"><failure/></testcase>
        <testcase name="hexyl::integration_tests::base::base2"/>
    </testsuite>"#;
    assert_eq!(
        read(Format::Junit, xml),
        expected(&[
            ("hexyl::integration_tests", "base::base2", "pass"),
            ("hexyl::integration_tests::base", "base2", "fail"),
            ("", "hexyl::integration_tests::base::base2", "pass"),
        ])
    );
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
            "tests.test_escape",
            "test_escape[markupsafe._native-abcd&><'\"efgh-abcd&amp;]",
            "pass",
        ),
        ("tests.test_escape", "test_escape[None--]", "skip"),
        ("tests.test_markupsafe", "test_xfail", "skip"),
        ("tests.test_markupsafe", "test_strict", "fail"),
        ("tests.test_markupsafe", "test_setup", "error"),
        // A collection error has an empty classname.
        ("", "tests.test_broken", "error"),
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
        ("sample/shape.test.mjs", "outer > plain", "pass"),
        ("sample/shape.test.mjs", "outer > inner > breaks", "fail"),
        ("sample/shape.test.mjs", "outer > inner > later", "skip"),
        ("sample/shape.test.mjs", "outer > inner > same", "pass"),
        ("sample/shape.test.mjs", "outer > inner > same", "pass"),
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
        r#"<data><testcase name="ok"/></data>"#,
        "<?xml version=\"1.0\"?>\n<!DOCTYPE testsuites>\n<testsuites/>",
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
    for declaration in [
        "<?xml version='1.0' encoding='us-ascii'?>",
        "\u{feff}<?xml\tversion=\"1.0\" encoding = \"utf-16\"?>",
    ] {
        assert_eq!(
            read(Format::Junit, &format!("{declaration}<testsuite/>")),
            None
        );
    }
    let stylesheet = r#"<?xml-stylesheet encoding="other" href="view.xsl"?>
        <!-- encoding="other" --><testsuite encoding="other"/>"#;
    assert_eq!(read(Format::Junit, stylesheet), Some(Vec::new()));
    let latin1 = b"<testsuites><testcase name=\"caf\xe9\"/></testsuites>";
    assert!(cases(&Format::Junit, latin1).is_none());
    let utf16: Vec<u8> = "<testsuites/>"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert!(cases(&Format::Junit, &[&[0xff, 0xfe][..], &utf16].concat()).is_none());
}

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
        let case = expected(&[("", "", outcome)]);
        assert_eq!(read(Format::CratelensV2, &report), case, "{report}");
    }
    // Another schema is never read as a pass or a failure.
    for verdict in ["\"PASS\"", "\"VIOLATION\""] {
        let schema = lens("true", verdict).replace(": 2,", ": 3,");
        let case = expected(&[("", "", "error")]);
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
        <testcase x:name="ok" name="deny" classname="demo"/>
        <testcase x:name="deny" name="ok" classname="demo"><failure/></testcase>
    </testsuite>"#;
    assert_eq!(
        read(Format::Junit, xml),
        expected(&[
            ("pkg", "A&B", "pass"),
            ("pkg", "A&B", "pass"),
            ("", "bare", "pass"),
            ("", " Mixed ", "pass"),
            ("demo", "deny", "pass"),
            ("demo", "ok", "fail"),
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
    for (attrs, body, outcome) in [
        (
            "",
            "<properties><property name='status' value='disabled'/></properties>",
            "pass",
        ),
        ("status='run'", "<system-out>disabled</system-out>", "pass"),
        ("status='Disabled'", "", "pass"),
        ("status='disabled '", "", "pass"),
        ("x:status='disabled'", "", "pass"),
        ("x:status='disabled' status='run'", "", "pass"),
        ("status='run' x:status='disabled'", "", "pass"),
        ("x:status='run' status='disabled'", "", "skip"),
        ("status='disabled' x:status='run'", "", "skip"),
        ("status='disab&#108;ed'", "", "skip"),
        ("status='notrun'", "", "skip"),
        ("result='suppressed'", "", "pass"),
        ("status='notrun' x:result='suppressed'", "", "skip"),
        ("x:status='notrun' result='suppressed'", "", "pass"),
        ("status='notrun' result='Suppressed'", "", "skip"),
        ("result='suppressed' status='notr&#117;n'", "", "skip"),
        ("status='notrun' result='suppressed'", "<error/>", "error"),
        ("status='notrun' result='suppressed'", "<failure/>", "fail"),
        ("result='skipped'", "", "pass"),
        ("status='run' x:result='skipped'", "", "pass"),
        ("x:status='run' result='skipped'", "", "pass"),
        ("status='run' result='Skipped'", "", "pass"),
        ("status='run' result='skipped '", "", "pass"),
        ("result='skipp&#101;d' status='r&#117;n'", "", "skip"),
        ("status='run' result='skipped'", "", "skip"),
        ("status='run' result='skipped'", "<error/>", "error"),
        ("status='run' result='skipped'", "<failure/>", "fail"),
        ("status='run'", "<skipped/>", "skip"),
        ("status='disabled'", "<error/>", "error"),
        ("status='disabled'", "<skipped/><error/>", "error"),
        ("status='disabled'", "<error/><failure/>", "fail"),
    ] {
        let xml = format!(
            r#"<testsuite xmlns="urn:report" xmlns:x="urn:other" status="disabled">
            <testcase name="ok" {attrs}>{body}</testcase>
            <testcase name="deny"/></testsuite>"#
        );
        assert_eq!(
            read(Format::Junit, &xml),
            expected(&[("", "ok", outcome), ("", "deny", "pass")]),
            "{xml}"
        );
    }
}

#[test]
fn a_failure_fails_a_junit_case_whatever_else_it_holds() {
    let both = "<testsuites><testcase classname=\"t\" name=\"a\"><failure/><error/><skipped/>\
                </testcase></testsuites>";
    assert_eq!(read(Format::Junit, both), expected(&[("t", "a", "fail")]));
}
