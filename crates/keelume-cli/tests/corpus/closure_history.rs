//! P22: the base records accepted closures, never credit for today's tests.
use super::super::super::fixture::demo_files;
use super::*;

const EV: &str = "EV-0123456789ab";

#[test]
fn p22_no_auto_receipts_keeps_closure_proof_and_record_guards() {
    let demo = opened("p22-no-auto", &blocking());
    let flag = "--no-auto-receipts";
    let initial = demo.check(&[flag, "--run"]).report(1);
    expect(&initial, "open_finding");
    assert_eq!(initial["execution"]["run"], "attempted");
    let names = receipts(&demo.dir.join(".keelume"));
    let id = names[0].strip_suffix(".json").unwrap();
    rebase_demo(&demo); // The base has the receipt and an open blocker.
    let resolved = close(blocking(), "resolved", id);
    assert_eq!(file_finding(&demo, &resolved).code, 0);
    demo.check(&[]).report(0);

    let missing = demo.check(&[flag]).report(2);
    assert_eq!(missing["findings"], json!([]));
    assert!(missing["counts"].is_null());
    assert_eq!(missing["inputs"], json!([]));
    assert_eq!(missing["rejected_receipts"], json!([]));
    for obligation in missing["obligations"].as_array().unwrap() {
        assert_eq!(obligation["missing"][0]["code"], "no_evidence");
    }
    let explicit = [flag, "--evidence", "unit=out/pass.xml"];
    demo.check(&explicit).report(0);

    let path = demo.dir.join(".keelume/evidence").join(&names[0]);
    let copy = "../resolution.json";
    fs::copy(&path, demo.dir.join(copy)).unwrap();
    let explain = [&explicit[..], &["--explain-receipt", copy]].concat();
    let supported = demo.check(&explain).report(0);
    assert_eq!(supported["findings"], json!([]));
    fs::write(&path, "{").unwrap();
    assert!(demo.check(&explicit).config_error().contains(id));
    fs::remove_file(path).unwrap();
    let deleted = demo.check(&explicit).report(1);
    expect(&deleted, "evidence_changed");
    expect(&deleted, "open_finding");
    let mut unsupported = demo.check(&explain).report(1);
    assert_eq!(unsupported["receipt_comparison"]["id"], id);
    unsupported
        .as_object_mut()
        .unwrap()
        .remove("receipt_comparison");
    assert_eq!(unsupported, deleted);
}

#[test]
fn p22_a_committed_resolution_survives_another_wps_edit_but_does_not_prove_it() {
    let demo = setup("p22-history", second_wp);
    pass_review(&demo, "WP-002");
    assert_eq!(file_finding(&demo, &blocking()).code, 0);
    rebase_demo(&demo);
    let (tree, base) = head(&demo);
    put(&demo, STORED, &receipt(&tree, &base).to_string());
    assert_eq!(
        file_finding(&demo, &close(blocking(), "resolved", EV)).code,
        0
    );
    demo.check(&[]).report(0);
    rebase_demo(&demo);
    let first = fs::read(demo.dir.join(WP_REVIEW)).unwrap();
    put(&demo, "docs/help", "Updated instructions");
    commit(&demo);
    judged(&demo, 2, "stale_review");
    pass_review(&demo, "WP-002");

    let missing = demo.check(&[]).report(2);
    assert!(missing["counts"].is_null());
    assert_eq!(missing["findings"], json!([]));
    let failed = demo.check(&["--evidence", "unit=out/fail.xml"]).report(1);
    assert_eq!(failed["counts"]["failed"], 1);
    assert_eq!(failed["findings"], json!([]));
    let passed = demo.check(&["--wp", "WP-002", "--run"]).report(0);
    assert_ne!(passed["tree_sha"], tree);
    demo.check(&[]).report(0);
    assert_eq!(fs::read(demo.dir.join(WP_REVIEW)).unwrap(), first);
}

#[test]
fn p22_a_foreign_receipt_can_be_history_but_cannot_support_a_new_closure() {
    let demo = opened("p22-foreign", &blocking());
    let (tree, base) = head(&demo);
    let mut ev = receipt(&tree, &base);
    put(&demo, STORED, &ev.to_string());
    let resolved = close(blocking(), "resolved", EV);
    assert_eq!(file_finding(&demo, &resolved).code, 0);
    // Simulate a closure accepted and committed on another host.
    ev["execution_env"] = json!({"os":"other", "arch":"elsewhere"});
    put(&demo, STORED, &ev.to_string());
    judged(&demo, 1, "open_finding");
    rebase_demo(&demo);
    assert!(demo.check(&[]).report(2)["counts"].is_null());
    let fresh = demo.check(&["--run"]).report(0);
    assert_eq!(fresh["counts"]["passed"], 2);
    assert_eq!(receipts(&demo.dir.join(".keelume")).len(), 2);
    demo.check(&[]).report(0);
}

#[test]
fn p22_an_unchanged_key_alone_cannot_preserve_a_resolution() {
    let demo = setup("p22-binding", |files| {
        edit(PLAN, "[\"api\"]", "[\"api\", \"also\"]")(files);
        let plan = files.get_mut(PLAN).unwrap();
        *plan = plan.replace("{ api = ", "{ also = [\"unit:demo::deny\"], api = ");
    });
    let (tree, base) = head(&demo);
    put(&demo, STORED, &receipt(&tree, &base).to_string());
    let resolved = close(blocking(), "resolved", EV);
    assert_eq!(file_finding(&demo, &resolved).code, 0);
    rebase_demo(&demo);
    let original = fs::read_to_string(demo.dir.join(WP_REVIEW)).unwrap();
    demo.check(&[]).report(0);
    for (old, new) in [
        ("resolved", "open"),
        ("resolved", "invalidated"),
        (EV, "EV-000000000000"),
        ("REQ-01/api", "REQ-01/also"),
        ("unit:demo::deny", "unit:demo::ok"),
    ] {
        // The same receipt passes both locators. Neither may replace the original.
        put(&demo, WP_REVIEW, &original.replace(old, new));
        judged(&demo, 1, "open_finding");
    }
}

#[test]
fn p22_an_accepted_invalidation_follows_the_target_across_seats() {
    let demo = two_seats("p22-invalidation");
    assert_eq!(review(&demo, "eve", "security", PASS, &[]).code, 0);
    let dec = decide(&demo, "approve", "WP-001", &["--scope", "F-1"]);
    let invalidated = close(blocking(), "invalidated", &dec);
    assert_eq!(file_finding(&demo, &invalidated).code, 0);
    demo.check(&WITH_PASS).report(0);
    rebase_demo(&demo);
    let first = read(&demo, WP_REVIEW);
    let mut second = read(&demo, SECURITY);
    second.insert("findings".into(), first["findings"].clone());
    pass_review(&demo, "WP-001");
    put(&demo, SECURITY, &toml::to_string(&second).unwrap());
    decide(&demo, "withdraw", &dec, &[]);
    demo.check(&WITH_PASS).report(0);
}

#[test]
fn p22_without_a_base_root_an_unsupported_closure_is_new() {
    let demo = Demo::new("p22-new", false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
    });
    put(&demo, PROJECT, &demo_files(false)[PROJECT]);
    put(&demo, PLAN, PLAN_TEXT);
    put(&demo, WP, WP_TEXT);
    decide(&demo, "approve", "PLAN-001", &[]);
    decide(&demo, "approve", "WP-001", &[]);
    pass_review(&demo, "PLAN-001");
    assert_eq!(file_finding(&demo, &blocking()).code, 0);
    let open = fs::read_to_string(demo.dir.join(WP_REVIEW)).unwrap();
    let changed = open.replace("status = \"open\"", "status = \"resolved\"");
    put(&demo, WP_REVIEW, &changed);
    judged(&demo, 1, "open_finding");
}

#[test]
fn p22_a_withdrawal_cannot_discard_an_open_blocker_with_its_wp() {
    let demo = opened("p22-remove-wp", &blocking());
    decide(&demo, "withdraw", "PLAN-001", &[]);
    decide(&demo, "withdraw", "WP-001", &[]);
    for path in [PLAN, WP, WP_REVIEW, PLAN_REVIEW] {
        fs::remove_file(demo.dir.join(path)).unwrap();
    }
    judged(&demo, 1, "open_finding");
}
