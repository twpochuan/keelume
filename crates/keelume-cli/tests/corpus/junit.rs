//! Case identity in JUnit reports, including extension attributes.

use super::fixture::{Demo, INV, PROJECT, edit, write};
use super::{WITH_PASS, codes, gaps, owed, receipts, taken, with_run};

#[test]
fn p15e_junit_imports_use_plain_names_and_classes_in_either_order() {
    let demo = Demo::new("p15e", false, |_| {});
    let plain = r#"name="ok" classname="demo""#;
    let extra = r#"x:name="other" x:classname="alt""#;
    for (attrs, code) in [
        (format!("{extra} {plain}"), 0),
        (format!("{plain} {extra}"), 0),
        (r#"x:name="ok" name="other" classname="demo""#.to_owned(), 2),
        (
            r#"x:classname="demo" name="ok" classname="alt""#.to_owned(),
            2,
        ),
        (r#"x:classname="demo" name="ok""#.to_owned(), 2),
    ] {
        let xml = format!(
            r#"<testsuite xmlns:x="urn:demo">
            <testcase {attrs}/>
            <testcase classname="demo" name="deny"/></testsuite>"#
        );
        write(&demo.dir.join("out/pass.xml"), &xml);
        let report = demo.check(&WITH_PASS).report(code);
        let api = if code == 0 {
            owed("PASS", &[])
        } else {
            owed("INCOMPLETE", &["missing_required_id unit:demo::ok"])
        };
        assert_eq!(gaps(&report), [api, owed("PASS", &[])], "{xml}");
    }
}

#[test]
fn p15e_junit_outcomes_follow_plain_ids_on_import_run_and_reuse() {
    let demo = Demo::new("p15e-run", false, |files| {
        edit(INV, "unit:demo::ok", "unit")(files);
        edit(INV, "unit:demo::deny", "unit:deny")(files);
        files
            .get_mut(PROJECT)
            .unwrap()
            .push_str("required_ids = [\"demo::ok\"]\n");
    });
    let failed = r#"<testsuite xmlns:x="urn:demo">
        <testcase x:name="ok" name="deny" classname="demo"/>
        <testcase x:name="deny" name="ok" classname="demo"><failure/></testcase>
    </testsuite>"#;
    let input = demo.dir.join("out/pass.xml");
    let disabled = failed.replace("><failure/>", " status='disabled'>");
    let duplicate = failed.replace("<failure/>", "").replace(
        "</testsuite>",
        "<testcase x:name='other' name='ok' classname='demo'/></testsuite>",
    );
    for (xml, reason) in [
        (disabled, "not_executed unit:demo::ok"),
        (duplicate, "ambiguous_locator unit:demo::ok"),
    ] {
        write(&input, &xml);
        let gap = owed("INCOMPLETE", &[reason]);
        assert_eq!(gaps(&demo.check(&WITH_PASS).report(2)), [gap.clone(), gap]);
    }
    write(&input, failed);
    for (run, source) in [
        (demo.check(&WITH_PASS), "unbound_import"),
        (with_run(&demo, &[]), "current_run"),
        (demo.check(&[]), "automatic_receipt"),
    ] {
        let report = run.report(1);
        assert_eq!(report["inputs"][0]["source"], source);
        let gap = owed("VIOLATION", &["failed_case unit:demo::ok"]);
        assert_eq!(gaps(&report), [gap.clone(), gap]);
    }
}

#[test]
fn p15e_junit_requires_a_plain_name_on_import_and_run() {
    let demo = Demo::new("p15e-name", false, |_| {});
    let xml = r#"<testsuite xmlns:x="urn:demo">
        <testcase classname="demo" x:name="ok"/>
        <testcase classname="demo" name="deny"/></testsuite>"#;
    write(&demo.dir.join("out/pass.xml"), xml);
    assert_eq!(
        demo.check(&WITH_PASS).config_error(),
        "an evidence input is malformed"
    );
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["not_run unit"]);
    assert_eq!(taken(&demo), "emit.py\n");
    assert!(receipts(&demo.dir.join(".keelume")).is_empty());
}
