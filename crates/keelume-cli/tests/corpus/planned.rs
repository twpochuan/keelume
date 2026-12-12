//! Planned variants of the demo. Write real reviews so the fixture covers the same Git
//! snapshots, digests and paths as a user. Individual tests also inspect the written TOML.

use super::fixture::{Demo, Scratch, demo_files};
use std::{collections::BTreeMap, fs};

pub(super) const PLAN: &str = ".keelume/plans/PLAN-001.toml";
pub(super) const WP: &str = ".keelume/work/WP-001.toml";
pub(super) const SECOND_WP: &str = ".keelume/work/WP-002.toml";
pub(super) const PLAN_TEXT: &str = r#"schema_version = 1
id = "PLAN-001"
revision = 1
title = "Demo requests"
status = "active"
authors = ["alice"]

[[requirements]]
id = "REQ-01"
revision = 1
summary = "Authorize every request"
surfaces = ["api"]
positive_checks = { api = ["unit:demo::ok"] }
negative_checks = { api = ["unit:demo::deny"] }
"#;
pub(super) const WP_TEXT: &str = r#"schema_version = 1
id = "WP-001"
revision = 1
plan = "PLAN-001"
title = "Implement request checks"
status = "active"
authors = ["alice"]
depends_on = []
owns = ["REQ-01"]
in_scope = ["requests"]
out_of_scope = ["retries"]
allowed_paths = ["src"]
risk_tags = []
"#;

pub(super) fn second_wp(files: &mut BTreeMap<&str, String>) {
    let req = PLAN_TEXT.split_once("\n\n").unwrap().1;
    files
        .get_mut(PLAN)
        .unwrap()
        .push_str(&req.replace("REQ-01", "REQ-02"));
    let wp = WP_TEXT
        .replace("WP-001", "WP-002")
        .replace("REQ-01", "REQ-02");
    files.insert(SECOND_WP, wp.replace("\"src\"", "\"docs\""));
}

pub(super) fn unreviewed(name: &str, vary: impl FnOnce(&mut BTreeMap<&str, String>)) -> Demo {
    let scratch = Scratch::new(name);
    let dir = scratch.repo("demo");
    let mut files = demo_files(false);
    files.insert(PLAN, PLAN_TEXT.to_owned());
    files.insert(WP, WP_TEXT.to_owned());
    vary(&mut files);
    scratch.commit(&dir, &files, "Add a plan and its work");
    scratch.git(&dir, &["tag", "B"]);
    Demo { scratch, dir }
}

pub(super) fn setup(name: &str, vary: impl FnOnce(&mut BTreeMap<&str, String>)) -> Demo {
    let demo = unreviewed(name, vary);
    pass_review(&demo, "PLAN-001");
    pass_review(&demo, "WP-001");
    rebase_demo(&demo);
    demo
}

pub(super) fn planned(name: &str) -> Demo {
    setup(name, |_| {})
}

pub(super) fn commit(demo: &Demo) {
    demo.scratch
        .commit(&demo.dir, &BTreeMap::new(), "Update the demo");
}

/// Make this version the base for subsequent comparisons in this checkout.
pub(super) fn rebase_demo(demo: &Demo) {
    commit(demo);
    demo.scratch.git(&demo.dir, &["tag", "-f", "B"]);
}

pub(super) fn read(demo: &Demo, path: &str) -> toml::Table {
    let text = fs::read_to_string(demo.dir.join(path)).expect("a record on disk");
    text.parse().expect("a TOML record")
}

pub(super) fn pass_review(demo: &Demo, target: &str) {
    let flag = if target.starts_with("WP-") {
        "--wp"
    } else {
        "--plan"
    };
    let run = demo.keelume(&[
        "review",
        flag,
        target,
        "--seat",
        "review",
        "--by",
        "bob",
        "--requirement-coverage",
        "pass",
        "--verification-sufficiency",
        "pass",
    ]);
    assert_eq!(run.code, 0, "{run:?}");
    assert_eq!(run.stdout, format!("reviews/{target}/review.toml\n"));
}

pub(super) fn decide(demo: &Demo, action: &str, target: &str, more: &[&str]) -> String {
    let args = [
        "decide", action, "--target", target, "--by", "alice", "--reason", "Accepted",
    ];
    let run = demo.keelume(&[&args[..], more].concat());
    assert_eq!(run.code, 0, "{run:?}");
    assert!(run.stdout.starts_with("DEC-"), "{run:?}");
    run.stdout.trim().to_owned()
}
