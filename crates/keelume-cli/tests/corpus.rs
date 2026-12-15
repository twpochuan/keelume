//! Slices 1 through 4 pairs of `docs/CORPUS.md`, run against the compiled binary in fresh Git
//! checkouts of the `demo` fixture under the system temp directory.

#[path = "corpus/attempts.rs"]
mod attempts;
#[path = "corpus/coverage.rs"]
mod coverage;
#[path = "corpus/decisions.rs"]
mod decisions;
#[path = "corpus/extras.rs"]
mod extras;
#[path = "corpus/planned.rs"]
mod planned;
#[path = "corpus/review.rs"]
mod review;
#[path = "corpus/selection.rs"]
mod selection;
#[path = "corpus/work.rs"]
mod work;

#[path = "corpus/cases.rs"]
mod cases;
#[path = "corpus/checks.rs"]
mod checks;
#[path = "corpus/children.rs"]
mod children;
#[path = "corpus/configuration.rs"]
mod configuration;
#[path = "corpus/evidence.rs"]
mod evidence;
#[path = "corpus/evidence_map.rs"]
mod evidence_map;
#[path = "corpus/execution.rs"]
mod execution;
#[path = "corpus/fixture.rs"]
mod fixture;
#[path = "corpus/git_cases.rs"]
mod git_cases;
#[path = "corpus/guard.rs"]
mod guard;
#[path = "corpus/help.rs"]
mod help;
#[path = "corpus/index_outputs.rs"]
mod index_outputs;
#[path = "corpus/junit.rs"]
mod junit;
#[path = "corpus/receipt_comparison.rs"]
mod receipt_comparison;
#[path = "corpus/receipts.rs"]
mod receipts;
#[path = "corpus/report_sources.rs"]
mod report_sources;
#[path = "corpus/reports.rs"]
mod reports;
#[path = "corpus/schema.rs"]
mod schema;
#[path = "corpus/status.rs"]
mod status;
#[path = "corpus/waivers.rs"]
mod waivers;
#[path = "corpus/withdrawals.rs"]
mod withdrawals;
#[path = "corpus/worktree.rs"]
mod worktree;

use fixture::{
    AS_OF, CHECK, DEC3, DEMO_BOUND, Demo, INV, Run, decision, demo_files, emit, init_text, put,
    status, write,
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, env, fs, path::Path, path::PathBuf};

/// Each `code subject` of a report's findings or notices.
fn codes(report: &Value, list: &str) -> Vec<String> {
    let items = report[list].as_array().expect("a list");
    let text = |item: &Value| format!("{} {}", item["code"], item["subject"]).replace('"', "");
    items.iter().map(text).collect()
}

/// The record `status` prints for the head side's `id`.
fn record(demo: &Demo, id: &str) -> Value {
    let view = status(demo, &["--format", "json"]).report(0);
    view["records"]
        .as_array()
        .expect("a list")
        .iter()
        .find(|r| r["id"] == id)
        .expect("status lists it")
        .clone()
}

fn printed(demo: &Demo, id: &str) -> String {
    record(demo, id)["digest"].as_str().unwrap().to_owned()
}

/// Renew the waiver with the digest that `status` prints for binding decisions. Keep the
/// original decision intact and return the same digest for the amend.
fn renew(demo: &Demo, text: &str, revision: u32) -> String {
    put(demo, INV, text);
    let inv = record(demo, "INV-001");
    let digest = inv["bound_digest"].as_str().unwrap();
    let revision = format!("target_revision = {revision}");
    let waiver = decision("DEC-0003", "2027-01-02", "2027-01-31")
        .replace("target_revision = 1", &revision)
        .replace(DEMO_BOUND, digest);
    put(demo, DEC3, &waiver);
    put(demo, INV, &text.replace("DEC-0001", "DEC-0003"));
    digest.to_owned()
}

/// Every file under `dir`, sorted by path.
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let (mut files, mut dirs) = (Vec::new(), vec![dir.to_owned()]);
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).expect("the directory is readable") {
            let entry = entry.expect("the entry is readable");
            match entry.file_type().expect("the entry has a type").is_dir() {
                true => dirs.push(entry.path()),
                false => files.push(entry.path()),
            }
        }
    }
    files.sort();
    files
}

/// Every file under a Git directory, and the bytes of its index at `index`.
fn snapshot(git_dir: &Path, index: &str) -> (Vec<PathBuf>, Vec<u8>) {
    let bytes = fs::read(git_dir.join(index)).expect("the index is readable");
    (files_under(git_dir), bytes)
}

/// "with `pass`" in the corpus.
const WITH_PASS: [&str; 2] = ["--evidence", "unit=out/pass.xml"];
/// The SHA-256 of `out/pass.xml` and `out/fail.xml`, computed apart from Keelume.
const PASS_SHA256: &str = "da2f803118ead1b802ea8210035b0e191761054c823feefc251d6f693930edef";
const FAIL_SHA256: &str = "e606184ef9a903b2244b86295abbbf3286cb729350627595b014e97d2c3357c2";
/// A stored receipt. Keelume reads its name without recomputing it from the content.
const STORED: &str = ".keelume/evidence/EV-0123456789ab.json";
/// The SHA-256 of the compact JSON of `[checks.unit]`, computed apart from Keelume:
/// {"command":["python3","emit.py"],"format":"junit","output":"out/unit.xml"}
const UNIT_DIGEST: &str = "3d45f090e8cb4311e399b60f4d717c8346919f4c9a9fdeb604e80f78160fbb2f";

/// A receipt of `unit` holding the cases of `out/pass.xml` in the work tree `tree`, produced at
/// `commit` on this host.
fn receipt(tree: &str, commit: &str) -> Value {
    json!({
        "schema_version": 1,
        "id": "EV-0123456789ab",
        "check_id": "unit",
        "check_digest": UNIT_DIGEST,
        "tree_sha": tree,
        "execution_env": {"os": env::consts::OS, "arch": env::consts::ARCH},
        "raw_sha256": PASS_SHA256,
        "commit_sha": commit,
        "counts": {"passed": 2, "failed": 0, "skipped": 0},
        "results": [
            {"id": "demo::ok", "outcome": "pass"},
            {"id": "demo::deny", "outcome": "pass"}
        ]
    })
}

/// The fixture's `tree_sha`, as a judgment without evidence reports it, and its `HEAD` commit.
fn head(demo: &Demo) -> (String, String) {
    let report = demo.check(&[]).report(2);
    let commit = demo.scratch.git(&demo.dir, &["rev-parse", "HEAD"]);
    (
        report["tree_sha"].as_str().unwrap().to_owned(),
        commit.trim().to_owned(),
    )
}

/// Each obligation of a report as its verdict and `missing` gaps, each `code id`.
fn gaps(report: &Value) -> Vec<(String, Vec<String>)> {
    let obligations = report["obligations"].as_array().expect("a list");
    let gap = |gap: &Value| format!("{} {}", gap["code"], gap["id"]).replace('"', "");
    let judged = |obligation: &Value| {
        let missing = obligation["missing"].as_array().expect("a list");
        let verdict = obligation["verdict"]
            .as_str()
            .expect("a verdict")
            .to_owned();
        (verdict, missing.iter().map(gap).collect())
    };
    obligations.iter().map(judged).collect()
}

/// An obligation's verdict with its gaps, for comparison with `gaps`.
fn owed(verdict: &str, missing: &[&str]) -> (String, Vec<String>) {
    let missing = missing.iter().map(|gap| gap.to_string()).collect();
    (verdict.to_owned(), missing)
}

/// Why `--run` refuses a head, which names no ref.
const UNCLEAN: &str = "--run needs the work tree or a clean checked-out HEAD";

/// `check --base B --format json --as-of 2027-01-15 --run` with more arguments.
fn with_run(demo: &Demo, more: &[&str]) -> Run {
    demo.check(&[&AS_OF[..], &["--run"], more].concat())
}

/// The execution details of a single requested check on the demo fixture.
fn unit_run(outcome: &str) -> Value {
    json!({"run": "attempted", "auto_receipts_enabled": true,
        "checks": [{"check_id": "unit", "outcome": outcome}]})
}

/// Takes what `emit.py` noted of its runs, one line each, which leaves none noted.
fn taken(demo: &Demo) -> String {
    let path = demo.dir.join("out/runs");
    let noted = fs::read_to_string(&path).unwrap_or_default();
    let _ = fs::remove_file(&path);
    // Python writes text with CRLF line endings on Windows.
    noted.replace("\r\n", "\n")
}

/// Rewrites `emit.py` on disk to run `body` once it noted its run.
fn reemit(demo: &Demo, body: &str) {
    write(&demo.dir.join("emit.py"), &emit(body));
}

/// A file of a report directory.
fn reported(dir: &Path, name: &str) -> String {
    fs::read_to_string(dir.join(name)).expect("the report directory holds the file")
}

/// Why a report file or a receipt is not written (GEN-02).
const UNWRITTEN: &str = "a report file or a receipt cannot be written";

/// The names of the files in the `evidence/` directory of the root at `root`, sorted, none
/// without that directory.
fn receipts(root: &Path) -> Vec<String> {
    let entries = fs::read_dir(root.join("evidence")).into_iter().flatten();
    let mut names: Vec<String> = entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

// Keep these three tests at the crate root. The dogfood fixture names them by their full IDs.
#[test]
fn p07_an_external_root_in_another_work_tree_is_trusted() {
    let demo = Demo::new("p07", false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
    });
    let scratch = &demo.scratch;
    let governance = scratch.repo("governance");
    let mut root_files = BTreeMap::new();
    for (path, text) in demo_files(true) {
        if let Some(path) = path.strip_prefix(".keelume/") {
            root_files.insert(path, text);
        }
    }
    scratch.commit(&governance.join("root"), &root_files, "root");
    let root = governance.join("root");
    let by_flag = [
        &CHECK[..],
        &AS_OF,
        &["--governance-dir", root.to_str().unwrap()],
    ]
    .concat();
    let report = scratch.keelume(&demo.dir, &by_flag, &[]).report(0);
    assert_eq!(report["trust_tier"], "external-governance-dir");
    assert_eq!(report["governance_changes"], json!([]));
    assert_eq!(report["verdict"], "PASS");
    let status = [
        &["status", "--format", "json"][..],
        &AS_OF,
        &["--governance-dir", root.to_str().unwrap()],
    ]
    .concat();
    let view = scratch.keelume(&demo.dir, &status, &[]).report(0);
    assert_eq!(view["policy_digest"], report["policy_digest"]);
    let by_variable = [&CHECK[..], &AS_OF].concat();
    let environment = [("KEELUME_DIR", root.as_path())];
    let same = scratch
        .keelume(&demo.dir, &by_variable, &environment)
        .report(0);
    assert_eq!(same, report);

    // The base side is the root repository's own `HEAD`, so an uncommitted edit is a change.
    let inv = root.join("invariants/INV-001.toml");
    let text = fs::read_to_string(&inv).expect("the root holds INV-001");
    write(
        &inv,
        &text.replace("Planned maintenance", "Planned upgrade"),
    );
    let edited = scratch.keelume(&demo.dir, &by_flag, &[]).report(0);
    let modified = json!([{"id": "INV-001", "change": "modified"}]);
    assert_eq!(edited["governance_changes"], modified);

    // `init` creates a named root in another work tree.
    let created = governance.join("new/root");
    let args = ["init", "--governance-dir", created.to_str().unwrap()];
    assert_eq!(scratch.keelume(&demo.dir, &args, &[]).code, 0);
    let text = fs::read_to_string(created.join("keelume.toml")).expect("init wrote it");
    assert_eq!(text, init_text());

    // N: an invalid INV-001 there, or the root outside Git.
    write(
        &root.join("invariants/INV-001.toml"),
        "schema_version = 1\nid = \"INV-001\"\n",
    );
    let reason = scratch
        .keelume(&demo.dir, &by_variable, &environment)
        .config_error();
    assert!(reason.starts_with("invariants/INV-001.toml: "), "{reason}");
    let loose = scratch.0.join("loose");
    for (path, text) in &root_files {
        write(&loose.join(path), text);
    }
    let environment = [("KEELUME_DIR", loose.as_path())];
    scratch
        .keelume(&demo.dir, &by_variable, &environment)
        .config_error();
}

#[test]
fn p10_a_work_tree_head_holds_the_index_edits_and_unignored_files() {
    let demo = Demo::new("p10", true, |_| {});
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let at_h = demo
        .check(&[&AS_OF[..], &["--head", "HEAD"]].concat())
        .report(0);
    let index_path = demo.dir.join(".git/index");
    let index = fs::read(&index_path).expect("the checkout has an index");
    let local = demo.dir.join(".keelume-local.toml");
    write(&local, "ignore = [\"tmp\"]\n");
    write(
        &demo.dir.join("src/a.rs"),
        "pub fn a() -> u32 {\n    3\n}\n",
    );
    let edited = demo.check(&AS_OF).report(0);
    assert_ne!(edited["tree_sha"], at_h["tree_sha"]);
    write(&demo.dir.join("tmp/x"), "scratch\n");
    assert_eq!(demo.check(&AS_OF).report(0), edited);
    assert_eq!(fs::read(&index_path).unwrap(), index, "the index is kept");
    fs::remove_file(&local).expect("the local file is on disk");
    let unignored = demo.check(&AS_OF).report(0);
    assert_ne!(unignored["tree_sha"], edited["tree_sha"]);
    write(&local, "ignore = [\"tmp\"]\n");

    // N: `ignore` never hides a staged file, nor its unstaged edits.
    git(&["add", "tmp/x"]);
    let staged = demo.check(&AS_OF).report(0);
    assert_eq!(staged["tree_sha"], unignored["tree_sha"]);
    write(&demo.dir.join("tmp/x"), "edited\n");
    let unstaged = demo.check(&AS_OF).report(0);
    assert_ne!(unstaged["tree_sha"], staged["tree_sha"]);
    git(&["rm", "-q", "-f", "--cached", "tmp/x"]);

    // N: assume-unchanged, skip-worktree and unmerged entries hide the work tree, governance
    // files included, which still stay out of the tree.
    for path in ["src/a.rs", ".keelume/keelume.toml"] {
        for flag in ["assume-unchanged", "skip-worktree"] {
            git(&["update-index", &format!("--{flag}"), path]);
            let report = demo.check(&AS_OF).report(2);
            let found = [format!("hidden_index_entry {path}")];
            assert_eq!(codes(&report, "findings"), found, "{flag}");
            if path.starts_with(".keelume/") {
                assert_eq!(report["tree_sha"], edited["tree_sha"], "{flag}");
            }
            git(&["update-index", &format!("--no-{flag}"), path]);
        }
    }
    git(&["checkout", "-q", "--", "src/a.rs"]);
    git(&["checkout", "-q", "-b", "side"]);
    let waived = &demo_files(true)[INV];
    write(&demo.dir.join("src/a.rs"), "pub fn a() {}\n");
    write(&demo.dir.join(INV), &waived.replace("Planned", "Side"));
    git(&["commit", "-q", "-am", "side"]);
    git(&["checkout", "-q", "-"]);
    write(&demo.dir.join("src/a.rs"), "pub fn b() {}\n");
    write(&demo.dir.join(INV), &waived.replace("Planned", "Main"));
    git(&["commit", "-q", "-am", "main"]);
    let mut merge = demo.scratch.command("git", &demo.dir);
    let merged = merge
        .args(["merge", "-q", "side"])
        .output()
        .expect("git starts");
    assert!(!merged.status.success(), "the merge conflicts");
    // The record is resolved on disk, but the index still holds its unmerged entries.
    write(&demo.dir.join(INV), waived);
    let index = fs::read(&index_path).expect("the checkout has an index");
    let report = demo.check(&AS_OF).report(2);
    let found = [
        "hidden_index_entry .keelume/invariants/INV-001.toml",
        "hidden_index_entry src/a.rs",
    ];
    assert_eq!(codes(&report, "findings"), found);
    assert_eq!(fs::read(&index_path).unwrap(), index, "the index is kept");

    demo.check(&["--base", "nosuch"]).config_error();
}

#[test]
fn a_judgment_writes_no_git_object() {
    let demo = Demo::new("no-objects", true, |_| {});
    let git_dir = demo.dir.join(".git");
    let before = snapshot(&git_dir, "index");
    // A head commit's tree without the root is new to the repository.
    let at_head = [&AS_OF[..], &["--head", "HEAD"]].concat();
    assert_eq!(demo.check(&at_head).report(0)["verdict"], "PASS");
    assert_eq!(snapshot(&git_dir, "index"), before, "check --head HEAD");
    // So are the contents of an edited tracked file and of an untracked one, on a passing run
    // and on an exit 3.
    write(
        &demo.dir.join("src/a.rs"),
        "pub fn a() -> u32 {\n    3\n}\n",
    );
    write(&demo.dir.join("src/new.rs"), "pub fn b() {}\n");
    assert_eq!(demo.check(&AS_OF).report(0)["verdict"], "PASS");
    assert_eq!(snapshot(&git_dir, "index"), before, "check");
    assert_eq!(
        status(&demo, &["--format", "json"]).report(0)["pending"],
        json!([])
    );
    assert_eq!(snapshot(&git_dir, "index"), before, "status");
    let faulty = demo_files(true)[INV].replace("revision = 1\n", "revision = 1\nowner = \"x\"\n");
    write(&demo.dir.join(INV), &faulty);
    demo.check(&AS_OF).config_error();
    status(&demo, &[]).config_error();
    assert_eq!(snapshot(&git_dir, "index"), before, "an exit 3");
}
