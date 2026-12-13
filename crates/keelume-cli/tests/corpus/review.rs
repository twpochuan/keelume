//! P21 and P22: review validity and the evidence or decision that closes a blocking finding.

use super::fixture::{DEC, Demo, Run, edit, junit, put};
use super::planned::*;
use super::{WITH_PASS, printed};
use serde_json::Value;
use std::fs;

const PLAN_REVIEW: &str = ".keelume/reviews/PLAN-001/review.toml";
const WP_REVIEW: &str = ".keelume/reviews/WP-001/review.toml";
const SECURITY: &str = ".keelume/reviews/WP-001/security.toml";
const PASS: [&str; 2] = ["pass", "pass"];

fn review(
    demo: &Demo,
    who: &str,
    seat: &str,
    [coverage, sufficiency]: [&str; 2],
    more: &[&str],
) -> Run {
    let args = [
        "review",
        "--wp",
        "WP-001",
        "--by",
        who,
        "--seat",
        seat,
        "--requirement-coverage",
        coverage,
        "--verification-sufficiency",
        sufficiency,
    ];
    demo.keelume(&[&args[..], more].concat())
}

fn bob(demo: &Demo, more: &[&str]) -> Run {
    review(demo, "bob", "review", PASS, more)
}

fn expect(report: &Value, code: &str) {
    let found = report["findings"].as_array().unwrap();
    assert!(found.iter().any(|f| f["code"] == code), "{code}: {report}");
}

fn judged(demo: &Demo, exit: i32, code: &str) {
    expect(&demo.check(&WITH_PASS).report(exit), code);
}

#[test]
fn p21_decisions_and_reviews_end_with_one_lf() {
    let demo = unreviewed("p21-record-endings", |_| {});
    decide(&demo, "approve", "PLAN-001", &[]);
    pass_review(&demo, "PLAN-001");
    pass_review(&demo, "WP-001");
    demo.check(&WITH_PASS).report(0);

    for path in [DEC, PLAN_REVIEW, WP_REVIEW] {
        let text = fs::read_to_string(demo.dir.join(path)).unwrap();
        assert_eq!(&text[text.trim_end().len()..], "\n", "{path}");
    }
    demo.scratch
        .git(&demo.dir, &["add", "-N", DEC, PLAN_REVIEW, WP_REVIEW]);
    demo.scratch.git(&demo.dir, &["diff", "--check"]);
}

#[test]
fn p21_reviews_bind_the_target_requirements_and_implementation() {
    let demo = unreviewed("p21-records", |_| {});
    judged(&demo, 2, "missing_seat");
    pass_review(&demo, "PLAN-001");
    let plan = read(&demo, PLAN_REVIEW);
    assert_eq!(plan["scope"].as_str(), Some("spec"));
    assert!(!plan.contains_key("reviewed_tree_sha"));
    assert!(!plan.contains_key("reviewed_scope_digest"));
    assert_eq!(bob(&demo, &["--spec-only"]).code, 0);
    judged(&demo, 2, "stale_review");

    let note = "Test both paths.\nCheck \"denied\" too.";
    let run = bob(&demo, &["--notes", note]);
    assert_eq!(run.code, 0, "{run:?}");
    assert_eq!(run.stdout, "reviews/WP-001/review.toml\n");
    let wp = read(&demo, WP_REVIEW);
    assert_eq!(wp["notes"].as_str(), Some(note));
    assert_eq!(wp["scope"].as_str(), Some("implementation"));
    assert_eq!(wp["reviewed_scope_digest"].as_str().unwrap().len(), 64);
    let pass = demo.check(&WITH_PASS).report(0);
    assert_eq!(wp["reviewed_tree_sha"].as_str(), pass["tree_sha"].as_str());
    assert_eq!(plan["obligation_digests"], wp["obligation_digests"]);
    for (id, record) in [("PLAN-001", &plan), ("WP-001", &wp)] {
        assert_eq!(record["target_revision"].as_integer(), Some(1));
        assert_eq!(
            record["target_digest"].as_str().unwrap(),
            printed(&demo, id)
        );
        let pair = &record["obligation_digests"]["REQ-01"];
        for key in ["requirement", "verification"] {
            assert_eq!(pair[key].as_str().unwrap().len(), 64);
        }
    }

    for conclusions in [["fail", "pass"], ["pass", "fail"]] {
        let run = review(&demo, "bob", "review", conclusions, &[]);
        assert_eq!(run.code, 0, "{run:?}");
        judged(&demo, 1, "review_failed");
        assert!(!read(&demo, WP_REVIEW).contains_key("notes"));
    }
    pass_review(&demo, "WP-001");
    assert_eq!(plan, read(&demo, PLAN_REVIEW));
    demo.check(&WITH_PASS).report(0);
}

fn two_seats(name: &str) -> Demo {
    setup(
        name,
        edit(WP, "risk_tags = []", "risk_tags = [\"authority\"]"),
    )
}

#[test]
fn p21_reviewers_are_independent_within_a_target() {
    let demo = two_seats("p21-seats");
    let first = fs::read_to_string(demo.dir.join(WP_REVIEW)).unwrap();
    let request = |actor, seat| review(&demo, actor, seat, PASS, &[]);
    assert_eq!(request("alice", "review").code, 1);
    assert_eq!(request("bob", "security").code, 1);
    request("eve", "unknown").config_error();
    assert_eq!(first, fs::read_to_string(demo.dir.join(WP_REVIEW)).unwrap());
    assert!(fs::metadata(demo.dir.join(SECURITY)).is_err());
    judged(&demo, 2, "missing_seat");
    assert_eq!(request("eve", "security").code, 0);
    demo.check(&WITH_PASS).report(0);
    let second = fs::read_to_string(demo.dir.join(SECURITY)).unwrap();
    put(&demo, SECURITY, &second.replace("eve", "bob"));
    judged(&demo, 1, "reviewer_reused");
    put(&demo, SECURITY, &second.replace("eve", "alice"));
    judged(&demo, 1, "self_review");
    put(&demo, WP_REVIEW, &first.replace("bob", "alice"));
    let report = demo.check(&WITH_PASS).report(1);
    expect(&report, "self_review");
    expect(&report, "reviewer_reused");
}

#[test]
fn p21a_a_wp_review_survives_an_empty_commit_a_clone_and_another_wps_edit() {
    let demo = setup("p21-other", second_wp);
    pass_review(&demo, "WP-002");
    rebase_demo(&demo);
    let initial = demo.check(&WITH_PASS).report(0);
    commit(&demo);
    demo.check(&WITH_PASS).report(0);
    let first = read(&demo, WP_REVIEW);
    put(&demo, "docs/note", "Another change\n");
    commit(&demo);
    judged(&demo, 2, "stale_review");
    pass_review(&demo, "WP-002");
    commit(&demo);
    let current = demo.check(&WITH_PASS).report(0);
    assert_ne!(initial["tree_sha"], current["tree_sha"]);
    assert_eq!(first, read(&demo, WP_REVIEW));
    demo.scratch
        .git(&demo.scratch.0, &["clone", "-q", "demo", "copy"]);
    let dir = demo.scratch.0.join("copy");
    super::write(&dir.join("out/pass.xml"), &junit(""));
    let args = [&super::CHECK[..], &WITH_PASS].concat();
    demo.scratch.keelume(&dir, &args, &[]).report(0);
}

#[test]
fn p21a_review_checks_the_requested_commit_and_the_visible_work_tree() {
    let demo = planned("p21-scope");
    let old = read(&demo, WP_REVIEW);
    let file = demo.dir.join("src/a.rs");
    put(&demo, ".keelume-local.toml", "ignore = [\"src\"]\n");
    put(&demo, "src/new", "untracked");
    judged(&demo, 2, "stale_review");
    fs::remove_file(demo.dir.join("src/new")).unwrap();
    fs::rename(&file, demo.dir.join("src/b.rs")).unwrap();
    judged(&demo, 2, "stale_review");
    fs::remove_file(demo.dir.join("src/b.rs")).unwrap();
    judged(&demo, 2, "stale_review");
    put(&demo, "src/a.rs", "pub fn a() {}\n");
    fs::remove_file(demo.dir.join(".keelume-local.toml")).unwrap();
    assert_eq!(bob(&demo, &[]).code, 0);
    assert_eq!(read(&demo, WP_REVIEW), old);
    judged(&demo, 2, "stale_review");
    commit(&demo);
    bob(&demo, &["--candidate", "WORKTREE"]).config_error();
    bob(&demo, &["--candidate", "nosuch"]).config_error();
    assert_eq!(bob(&demo, &["--candidate", "B"]).code, 0);
    assert_eq!(read(&demo, WP_REVIEW), old);
    judged(&demo, 2, "stale_review");
    pass_review(&demo, "WP-001");
    demo.check(&WITH_PASS).report(0);
    commit(&demo);
    // Stage the mode directly so the commit also exercises hosts without an executable bit.
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    git(&["update-index", "--chmod=+x", "src/a.rs"]);
    git(&["commit", "-q", "-m", "Change mode"]);
    let args = [&WITH_PASS[..], &["--head", "HEAD"]].concat();
    expect(&demo.check(&args).report(2), "stale_review");
}

#[test]
fn p21b_a_candidate_link_cannot_replace_a_valid_review() {
    let demo = setup(
        "p21-link",
        edit(WP, "[\"src\"]", "[\"src\", \"alias/sub\"]"),
    );
    let original = fs::read(demo.dir.join(WP_REVIEW)).unwrap();
    // Stage the link in Git so this also exercises a host with core.symlinks=false.
    put(&demo, "out/target", "src");
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let oid = git(&["hash-object", "-w", "out/target"]);
    let link = format!("120000,{},alias", oid.trim());
    git(&["update-index", "--add", "--cacheinfo", &link]);
    git(&["commit", "-qm", "Link the parent of a work path"]);
    git(&["tag", "bad"]);
    git(&["update-index", "--force-remove", "alias"]);
    git(&["commit", "-qm", "Restore the original product"]);
    demo.check(&["--run"]).report(0);
    let reason = demo.check(&["--head", "bad"]).config_error();
    assert!(reason.contains("WP-001.toml") && reason.contains("allowed_paths"));
    assert_eq!(bob(&demo, &["--candidate", "bad"]).config_error(), reason);
    assert_eq!(fs::read(demo.dir.join(WP_REVIEW)).unwrap(), original);
    demo.check(&[]).report(0);
    assert_eq!(bob(&demo, &["--candidate", "B"]).code, 0);
    demo.check(&[]).report(0);
}

#[test]
fn p21a_a_changed_verification_digest_expires_the_owners_review() {
    let demo = planned("p21-verification");
    put(
        &demo,
        PLAN,
        &PLAN_TEXT.replace("unit:demo::deny", "unit:deny"),
    );
    decide(&demo, "amend", "PLAN-001", &[]);
    pass_review(&demo, "PLAN-001");
    judged(&demo, 2, "stale_review");
    pass_review(&demo, "WP-001");
    demo.check(&WITH_PASS).report(0);
}

#[path = "findings.rs"]
mod findings;
