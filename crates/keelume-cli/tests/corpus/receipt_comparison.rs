//! A receipt can be inspected even when supplying it as evidence would change the verdict.

use super::fixture::{AS_OF, Demo, SECRET_CANARY, junit, put};
use super::planned::{planned, second_wp, setup};
use super::{PASS_SHA256, WITH_PASS, codes, files_under, head, receipt, receipts, taken};
use serde_json::{Value, json};
use std::fs;

const EV: &str = "../receipt.json";
const EXPLAIN: [&str; 2] = ["--explain-receipt", EV];

/// Compare the exit, every original field and its exact formatting on the same snapshot.
fn compare(demo: &Demo, flags: &[&str], code: i32) -> Value {
    let args = [&["check", "--format", "json"][..], &AS_OF, flags].concat();
    let plain = demo.keelume(&args);
    let extra = demo.keelume(&[&args[..], &EXPLAIN].concat());
    let mut report = extra.report(code);
    let comparison = report
        .as_object_mut()
        .unwrap()
        .remove("receipt_comparison")
        .unwrap();
    assert_eq!(report, plain.report(code));
    let original = plain.stdout.strip_suffix("\n}\n").unwrap();
    let addition = extra.stdout.strip_prefix(original).expect("original bytes");
    assert!(addition.starts_with(",\n  \"receipt_comparison\": {"));
    comparison
}

fn counts(total: usize, md: usize) -> Value {
    json!({"path_count": total, "md_suffix_count": md})
}

fn current(demo: &Demo) -> Value {
    let (tree, commit) = head(demo);
    let ev = receipt(&tree, &commit);
    put(demo, EV, &ev.to_string());
    ev
}

#[test]
fn p35_explaining_a_pass_preserves_the_latest_attempt_and_conflicts() {
    let demo = Demo::new("p35-attempts", false, |_| {});
    demo.check(&["--run"]).report(0);
    let root = demo.dir.join(".keelume");
    let name = &receipts(&root)[0];
    fs::copy(root.join("evidence").join(name), demo.dir.join(EV)).unwrap();
    let snapshot = || {
        let git = demo.dir.join(".git");
        let mut files = files_under(&root);
        files.extend(files_under(&git.join("keelume")));
        files.push(git.join("index"));
        files.push(demo.dir.join(EV));
        files
            .into_iter()
            .map(|p| (fs::read(&p).unwrap(), p))
            .collect::<Vec<_>>()
    };
    let explicit = ["--evidence", "receipt=../receipt.json", "--coverage"];
    let before = snapshot();
    for flags in [&[][..], &explicit] {
        let ev = compare(&demo, flags, 0);
        assert_eq!(ev["identity_mismatches"], json!([]));
        assert_eq!(ev["changes"], counts(0, 0));
    }
    assert_eq!(snapshot(), before);
    put(&demo, "out/pass.xml", "no usable results");
    demo.check(&["--run"]).report(2);
    let empty = snapshot();
    compare(&demo, &["--coverage"], 2);
    compare(&demo, &explicit, 0);
    assert_eq!(snapshot(), empty);
    put(&demo, "out/pass.xml", &junit("<failure/>"));
    demo.check(&["--run"]).report(1);
    let failed = snapshot();
    compare(&demo, &["--coverage"], 1);
    compare(&demo, &explicit, 2);
    assert_eq!(demo.check(&explicit).report(2)["verdict"], "CONFLICT");
    assert_eq!(demo.check(&[]).report(1)["counts"]["failed"], 1);
    assert_eq!(snapshot(), failed);
    assert_eq!(taken(&demo), "emit.py\nemit.py\nemit.py\n");
}

#[test]
fn p35_reports_only_public_identity_in_rejection_order() {
    let demo = Demo::new("p35-identity", false, |_| {});
    let mut ev = current(&demo);
    ev["check_digest"] = json!("1".repeat(64));
    ev["tree_sha"] = json!("2".repeat(40));
    ev["execution_env"]["os"] = json!(SECRET_CANARY);
    ev["results"][0]["id"] = json!(SECRET_CANARY);
    for (name, first, shown) in [
        ("unit", "check_digest_mismatch", json!("unit")),
        (SECRET_CANARY, "unknown_check", Value::Null),
    ] {
        ev["check_id"] = json!(name);
        put(&demo, EV, &ev.to_string());
        let reasons = json!([first, "tree_mismatch", "environment_mismatch"]);
        let expected = json!({
            "id": ev["id"], "check_id": shown, "commit_sha": ev["commit_sha"],
            "tree_sha": ev["tree_sha"], "raw_sha256": PASS_SHA256,
            "identity_mismatches": reasons, "changes": null
        });
        let flags = [&WITH_PASS[..], &["--evidence", "receipt=../receipt.json"]].concat();
        let rejected = demo.check(&flags).report(0);
        assert_eq!(
            rejected["rejected_receipts"],
            json!([{"evidence_ordinal": 2, "reasons": reasons}])
        );
        assert_eq!(compare(&demo, &flags, 0), expected);
        for format in ["text", "markdown"] {
            let args = ["check", "--format", format];
            let plain = demo.keelume(&args);
            let extra = demo.keelume(&[&args[..], &EXPLAIN].concat());
            assert_eq!((plain.code, extra.code), (2, 2));
            let section = extra.stdout.strip_prefix(&plain.stdout).unwrap();
            let row = section
                .lines()
                .last()
                .unwrap()
                .trim()
                .trim_start_matches("- ")
                .trim_matches('`');
            assert!(section.contains("receipt_comparison"));
            assert_eq!(serde_json::from_str::<Value>(row).unwrap(), expected);
        }
    }
}

#[test]
fn p35_only_native_arguments_participate_in_the_map() {
    let demo = planned("p35-map");
    let mut ev = current(&demo);
    let map = json!({
        "schema_version": 1, "commit_sha": ev["commit_sha"],
        "inputs": [{"check_id": "unit", "raw_sha256": PASS_SHA256}]
    });
    put(&demo, "out/map", &map.to_string());
    ev["results"][0]["outcome"] = json!("fail");
    ev["counts"] = json!({"passed": 1, "failed": 1, "skipped": 0});
    ev["commit_sha"] = json!("f".repeat(40));
    put(&demo, EV, &ev.to_string());
    let flags = ["--head", "HEAD", "--coverage", "--evidence-map", "out/map"];
    let report = compare(&demo, &[&flags[..], &WITH_PASS].concat(), 0);
    assert_eq!(report["commit_sha"], ev["commit_sha"]);
    assert_eq!(report["changes"], counts(0, 0));
    assert_eq!(report["identity_mismatches"], json!([]));
    demo.check(&[&flags[..], &EXPLAIN, &["--evidence", "unit=out/fail.xml"]].concat())
        .config_error();

    let shared = [&flags[..], &["--all-plans", "--wp", "WP-001"]].concat();
    let named = [&shared[..], &WITH_PASS].concat();
    assert_eq!(
        compare(&demo, &[&["--base", "B"][..], &named].concat(), 0),
        report
    );
    let detail = demo
        .check(&[&named[..], &AS_OF, &EXPLAIN].concat())
        .report(0);
    assert_eq!(
        detail["selection"],
        json!({"mode": "explicit", "targets": ["PLAN-001", "WP-001"]})
    );
    assert_eq!(codes(&detail, "notices"), ["all_plans demo"]);
    assert_eq!(detail["execution"]["auto_receipts_enabled"], false);
    assert_eq!(detail["inputs"].as_array().unwrap().len(), 1);
    let input = &detail["inputs"][0];
    assert_eq!(input["source"], "mapped_import");
    assert_eq!(input["check_id"], "unit");
    assert_eq!(input["raw_sha256"], PASS_SHA256);
    let case = |id| {
        json!({
            "id": id, "verdict": "PASS", "matches": [{"input_index": 0, "outcome": "pass"}]
        })
    };
    let req = detail["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "REQ-01/api")
        .unwrap();
    assert_eq!(
        req["cases"],
        json!([case("unit:demo::deny"), case("unit:demo::ok")])
    );
    demo.check(&[&shared[..], &EXPLAIN, &["--evidence", "unit=out/fail.xml"]].concat())
        .config_error();
}

#[test]
fn p35_requires_one_readable_bounded_receipt_and_a_policy() {
    let demo = Demo::new("p35-errors", false, |_| {});
    demo.check(&EXPLAIN).config_error();
    put(&demo, EV, SECRET_CANARY);
    demo.check(&EXPLAIN).config_error();
    let mut text = current(&demo).to_string();
    text.extend(std::iter::repeat_n(' ', 4 * 1024 * 1024 - text.len()));
    put(&demo, EV, &text);
    compare(&demo, &[], 2);
    text.push(' ');
    put(&demo, EV, &text);
    assert_eq!(
        demo.check(&EXPLAIN).config_error(),
        "an evidence input exceeds 4 MiB"
    );
    let bare = Demo::new("p35-no-policy", false, |files| files.clear());
    put(&bare, EV, text.trim_end());
    let observed = ["--allow-unconfigured"];
    assert_eq!(bare.check(&observed).report(0)["verdict"], "OBSERVED");
    bare.check(&[&observed[..], &EXPLAIN].concat())
        .config_error();
    assert_eq!(taken(&demo), "");
    assert!(receipts(&demo.dir.join(".keelume")).is_empty());
}

#[test]
fn p35a_counts_both_rename_sides_deletions_and_visible_peer_files() {
    let demo = setup("p35a-peer", |files| {
        second_wp(files);
        files.insert("src/old.md", "move".into());
        files.insert("src/delete.md", "remove".into());
    });
    current(&demo);
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let file = demo.dir.join("src/a.rs");
    let original = fs::read(&file).unwrap();
    put(&demo, "src/a.rs", "only in index");
    git(&["add", "src/a.rs"]);
    fs::write(file, original).unwrap();
    put(
        &demo,
        ".keelume-local.toml",
        "ignore = [\"docs\", \"scratch\"]\n",
    );
    put(&demo, "scratch/ignored.md", "hidden");
    assert_eq!(compare(&demo, &[], 2)["changes"], counts(0, 0));
    git(&["mv", "src/old.md", "src/moved.MD"]);
    fs::remove_file(demo.dir.join("src/delete.md")).unwrap();
    put(&demo, "docs/new.md", "visible");
    put(&demo, "src/new.rs", "visible");
    let flags = ["--wp", "WP-001"];
    let diag = compare(&demo, &flags, 2);
    assert_eq!(diag["changes"], counts(5, 3));
    assert_eq!(diag["identity_mismatches"], json!(["tree_mismatch"]));
    let result = demo.check(&flags).report(2);
    assert!(codes(&result, "findings").contains(&"out_of_scope docs/new.md".to_owned()));
    git(&["update-index", "--assume-unchanged", "src/a.rs"]);
    assert_eq!(compare(&demo, &flags, 2)["changes"], Value::Null);
    assert_eq!(
        compare(&demo, &["--head", "HEAD"], 2)["changes"],
        counts(0, 0)
    );
}

#[test]
fn p35a_counts_depend_on_the_selected_product_base_even_without_an_external_head() {
    let demo = Demo::new("p35a-external", false, |_| {});
    let policy = demo.scratch.repo("policy");
    fs::rename(demo.dir.join(".keelume"), policy.join("root")).unwrap();
    let flags = ["--governance-dir", "../policy/root"];
    let base = demo
        .check(&[&flags[..], &["--head", "B"]].concat())
        .report(2);
    assert_eq!(base["comparison"]["external_base_sha"], Value::Null);
    let ev = receipt(base["tree_sha"].as_str().unwrap(), &"0".repeat(40));
    put(&demo, EV, &ev.to_string());
    let selected = [&flags[..], &["--base", "B"]].concat();
    assert_eq!(compare(&demo, &selected, 2)["changes"], counts(1, 0));
    let pinned = [&selected[..], &["--head", "HEAD"]].concat();
    assert_eq!(compare(&demo, &pinned, 2)["changes"], counts(1, 0));
    assert_eq!(compare(&demo, &flags, 2)["changes"], Value::Null);
    demo.keelume(&["check", "--base", "missing", "--explain-receipt", EV])
        .config_error();
}

#[test]
fn p35a_historical_reserved_names_do_not_inflate_the_product_delta() {
    let demo = Demo::new("p35a-reserved", false, |_| {});
    current(&demo);
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let blob = git(&["rev-parse", "HEAD:src/a.rs"]);
    let add = |mode: &str, path: &str| {
        let entry = format!("{mode},{},{path}", blob.trim());
        git(&["update-index", "--add", "--cacheinfo", &entry]);
    };
    add("100644", ".keelume-local.toml/extra.md");
    git(&["commit", "-qm", "Historical local directory"]);
    let base = git(&["rev-parse", "HEAD"]);
    git(&["rm", "-qr", "--cached", ".keelume-local.toml"]);
    add("120000", "link.md");
    add("100755", "src/a.rs");
    git(&["commit", "-qm", "Add link and change file mode"]);
    let pinned = ["--base", base.trim(), "--head", "HEAD"];
    assert_eq!(compare(&demo, &pinned, 2)["changes"], counts(2, 1));
    assert_eq!(
        compare(&demo, &["--head", "HEAD"], 2)["changes"],
        Value::Null
    );
}

#[test]
fn p35a_counts_gitlink_updates_but_leaves_dirty_submodules_unknown() {
    let demo = Demo::new("p35a-link", false, |_| {});
    super::git_cases::add_dependency(&demo);
    current(&demo);
    let sub = demo.dir.join("vendor lib");
    demo.scratch
        .git(&demo.dir, &["config", "submodule.vendor lib.ignore", "all"]);
    demo.scratch.git(&sub, &["checkout", "-q", "HEAD~1"]);
    assert_eq!(compare(&demo, &[], 2)["changes"], counts(1, 0));
    put(&demo, "vendor lib/new.md", "private");
    assert_eq!(compare(&demo, &[], 2)["changes"], Value::Null);
}

#[cfg(unix)]
#[test]
fn p35a_distinguishes_invalid_git_bytes_from_a_valid_replacement_character() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let demo = Demo::new("p35a-utf8", false, |_| {});
    current(&demo);
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let blob = git(&["rev-parse", "HEAD:src/a.rs"]);
    let add = |path: &[u8]| {
        let entry = format!("100644,{},", blob.trim());
        let bytes = [entry.as_bytes(), path].concat();
        let status = demo
            .scratch
            .command("git", &demo.dir)
            .args(["update-index", "--add", "--cacheinfo"])
            .arg(OsStr::from_bytes(&bytes))
            .status()
            .unwrap();
        assert!(status.success());
    };
    add(b".keelume-local.toml/old\xff.md");
    git(&["commit", "-qm", "Historical reserved name"]);
    let base = git(&["rev-parse", "HEAD"]);
    git(&["rm", "-qr", "--cached", ".keelume-local.toml"]);
    let pinned = ["--base", base.trim(), "--head", "HEAD"];
    add("o\u{fffd}.md".as_bytes());
    git(&["commit", "-qm", "Valid UTF-8"]);
    assert_eq!(compare(&demo, &pinned, 2)["changes"], counts(1, 1));
    add(b"o\xfe.md");
    add(b"o\xff.md");
    git(&["commit", "-qm", "Distinct names with the same display"]);
    assert_eq!(compare(&demo, &pinned, 2)["changes"], Value::Null);
}
