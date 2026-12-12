//! P18: local ignores still respect work package paths as indexed by Git.

use super::fixture::{COPY, Demo, INV, edit, emit, put};
use super::planned::{WP, second_wp, setup};
use super::{codes, receipts};
use serde_json::Value;
use std::fs;

fn query(demo: &Demo, args: &[&str], exit: i32) -> Value {
    let index = demo.dir.join(".git/index");
    let before = fs::read(&index).unwrap();
    let result = demo.keelume(&[args, &["--format", "json"]].concat());
    assert_eq!(fs::read(index).unwrap(), before);
    result.report(exit)
}

#[test]
fn p18_a_new_module_cannot_give_the_original_tree_a_passing_receipt() {
    let demo = setup("p18-module", |files| {
        files.remove(INV);
        files.insert("src/lib/existing", "tracked\n".into());
        edit(WP, "[\"src\"]", "[\"src/lib\"]")(files);
        let test = "from pathlib import Path\nif not Path('src/lib/new.py').is_file():\n    sys.argv.append('fail')\n";
        files.insert("emit.py", emit(&format!("{test}{COPY}")));
    });
    let run = ["check", "--run"];
    let root = demo.dir.join(".keelume");
    let broken = query(&demo, &run, 1);
    let failed = receipts(&root);
    assert_eq!(failed.len(), 1);
    assert_eq!(broken["counts"]["failed"], 1);

    // Git remembers src/lib on a case-insensitive volume, even after a directory rename.
    let src = demo.dir.join("src");
    let rename = |from: &str, to: &str| {
        fs::rename(src.join(from), src.join("temporary")).unwrap();
        fs::rename(src.join("temporary"), src.join(to)).unwrap();
    };
    let alias = fs::metadata(src.join("Lib/existing")).is_ok();
    if alias {
        rename("lib", "Lib");
    }
    put(&demo, "src/lib/new.py", "value = 42\n");
    let visible = query(&demo, &run, 2);
    assert_ne!(visible["tree_sha"], broken["tree_sha"]);
    put(&demo, ".keelume-local.toml", "ignore = [\"src\"]\n");
    let ignored = query(&demo, &run, 2);
    assert_eq!(ignored["tree_sha"], visible["tree_sha"]);
    assert_eq!(ignored["counts"]["passed"], 2);
    assert_eq!(codes(&ignored, "findings"), ["stale_review WP-001/review"]);
    assert_eq!(receipts(&root), failed);
    assert!(query(&demo, &["check"], 2)["counts"].is_null());

    demo.scratch.git(&demo.dir, &["add", "src"]);
    let staged = query(&demo, &run, 2);
    assert_eq!(staged["tree_sha"], visible["tree_sha"]);
    assert_eq!(codes(&staged, "findings"), ["stale_review WP-001/review"]);
    assert_eq!(receipts(&root), failed);
    demo.scratch.git(&demo.dir, &["restore", "--staged", "src"]);
    fs::remove_file(src.join("lib/new.py")).unwrap();
    fs::remove_file(demo.dir.join(".keelume-local.toml")).unwrap();
    if alias {
        rename("Lib", "lib");
    }
    let reused = query(&demo, &["check"], 1);
    assert_eq!(reused["tree_sha"], broken["tree_sha"]);
    assert_eq!(reused["counts"]["failed"], 1);
    let compact = query(&demo, &["status", "--compact"], 0);
    assert_eq!(compact["pending_count"], 1);
    assert_eq!(query(&demo, &run, 1)["counts"], reused["counts"]);
}

#[test]
fn p18_only_exact_indexed_components_can_override_an_ignore() {
    let demo = setup("p18-siblings", |files| {
        second_wp(files);
        files.insert("src/lib/existing", "tracked\n".into());
        edit(WP, "[\"src\"]", "[\"src/lib\"]")(files);
        files
            .get_mut(".gitignore")
            .unwrap()
            .push_str("src/lib/cache\n");
    });
    super::planned::pass_review(&demo, "WP-002");
    let run = ["check", "--run"];
    let before = query(&demo, &run, 0);
    put(
        &demo,
        ".keelume-local.toml",
        "ignore = [\"src\", \"docs\"]\n",
    );
    put(&demo, "src/lib/cache", "ignored by Git");
    put(&demo, "src/lib-old/new", "different component");
    if fs::metadata(demo.dir.join("src/Lib/existing")).is_err() {
        put(&demo, "src/Lib/new", "different case");
    }
    let kept = query(&demo, &["check"], 0);
    assert_eq!(kept["tree_sha"], before["tree_sha"]);
    demo.scratch.git(&demo.dir, &["add", "src/lib-old/new"]);
    let staged = query(&demo, &["check"], 2);
    assert_ne!(staged["tree_sha"], before["tree_sha"]);
    assert_eq!(codes(&staged, "findings"), ["out_of_scope src/lib-old/new"]);
}
