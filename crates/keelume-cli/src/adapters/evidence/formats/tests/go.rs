#![cfg(test)]

//! Package-level events can complete, invalidate or qualify individual Go tests.
use super::{expected, read};
use keelume_model::records::Format;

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
        ("ex/hz", "TestOk", "pass"),
        ("ex/hz", "TestSub", "fail"),
        ("ex/hz", "TestSub/a", "pass"),
        ("ex/hz", "TestSub/b_c", "fail"),
        ("ex/hz", "TestSkip", "skip"),
        // A test that timed out has no final action.
        ("ex/hz", "TestSlow", "error"),
        ("ex/hz/en", "TestOk", "pass"),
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
    assert_eq!(cases[0], ("ex/hz".to_owned(), "TestOk".to_owned(), "pass"));
    assert_eq!(
        cases[6],
        ("ex/hz/en".to_owned(), "TestOk".to_owned(), "skip")
    );
    // `-count=2` runs a test twice, and both runs are cases.
    let english = &GO[GO.find("{\"Time\":\"2026-12-11T19:30:58.864507").unwrap()..];
    assert_eq!(
        read(Format::GoTest, &english.repeat(2)),
        expected(&[("ex/hz/en", "TestOk", "pass"); 2])
    );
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
        ("ex/a", "TestX", "error"),
        ("ex/b", "TestY", "skip"),
        ("ex/c", "TestZ", "pass"),
    ]);
    assert_eq!(read(Format::GoTest, go), cases);
    let finished = format!(r#"{go}{{"Action":"pass","Package":"ex/a"}}"#);
    let cases = read(Format::GoTest, &finished).unwrap();
    assert_eq!(cases[0], ("ex/a".to_owned(), "TestX".to_owned(), "pass"));

    let restarted = r#"{"Action":"pass","Package":"ex/a","Test":"Previous"}
{"Action":"output","Package":"ex/a","Output":"ok  \tex/a\t(cached)\n"}
{"Action":"pass","Package":"ex/b","Test":"Concurrent"}
{"Action":"start","Package":"ex/a"}
{"Action":"pass","Package":"ex/a","Test":"Current"}
{"Action":"pass","Package":"ex/a"}
{"Action":"pass","Package":"ex/b"}
"#;
    assert_eq!(
        read(Format::GoTest, restarted),
        expected(&[
            ("ex/a", "Previous", "error"),
            ("ex/b", "Concurrent", "pass"),
            ("ex/a", "Current", "pass"),
        ])
    );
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
        expected(&[("ex/bad", "", "error")])
    );
    // A `TestMain` that exits 1 after its tests passed.
    let main = GO.replace(
        "\"Action\":\"pass\",\"Package\":\"ex/hz/en\",\"Elapsed\"",
        "\"Action\":\"fail\",\"Package\":\"ex/hz/en\",\"Elapsed\"",
    );
    let cases = read(Format::GoTest, &main).unwrap();
    assert_eq!(
        cases.last(),
        Some(&("ex/hz/en".to_owned(), String::new(), "error"))
    );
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
    let future = r#"{"Action":"future","Package":"q","Test":"TestY"}"#;
    assert_eq!(
        read(Format::GoTest, &format!("{GO}{future}\n")),
        read(Format::GoTest, GO)
    );
    for line in [
        r#"{"Action":"pass","Test":"TestOk"}"#,
        r#"{"Package":"q","Test":"TestY"}"#,
        r#"{"Action":"","Package":"q","Test":"TestY"}"#,
        r#"{"Action":"  ","Package":"q","Test":"TestY"}"#,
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

#[test]
fn a_go_package_that_fails_without_a_failed_test_is_not_hidden_by_a_longer_package_name() {
    let go = r#"{"Action":"fail","Package":"ex/a","Elapsed":0}
{"Action":"run","Package":"ex/ab","Test":"TestX"}
{"Action":"fail","Package":"ex/ab","Test":"TestX","Elapsed":0}
{"Action":"fail","Package":"ex/ab","Elapsed":0}
"#;
    let cases = expected(&[("ex/ab", "TestX", "fail"), ("ex/a", "", "error")]);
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
    let cases = expected(&[("ex/a", "TestX", "skip"), ("ex/ab", "TestY", "pass")]);
    assert_eq!(read(Format::GoTest, go), cases);
}
