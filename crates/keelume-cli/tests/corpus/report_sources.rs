//! P11 and P11d: report publication preserves existing staging entries and evidence.

use super::fixture::{
    AS_OF, CHECK, COPY, Demo, INV, PROJECT, Run, edit, emit, junit, link, put, write,
};
use super::{
    PASS_SHA256, UNWRITTEN, WITH_PASS, head, receipt, receipts, reported, taken, with_run,
};
#[cfg(unix)]
use std::os::unix::fs::symlink as link_file;
#[cfg(windows)]
use std::os::windows::fs::symlink_file as link_file;
use std::{fs, process::Stdio};

const CLASH: &str = "a report would replace evidence or a check output";
const JSON: &str = "keelume-report.json";
const MD: &str = "keelume-report.md";

#[test]
fn p11d_reports_can_replace_distinct_entries_beside_the_source() {
    let demo = Demo::new("report-neighbors", false, |_| {});
    let out = demo.dir.join("out");
    let original = out.join("pass.xml");
    fs::hard_link(&original, out.join(JSON)).unwrap();
    link_file(&original, out.join(MD)).unwrap();

    for _ in 0..2 {
        let run = demo.check(&[WITH_PASS, ["--report-dir", "out"]].concat());
        run.report(0);
        assert_eq!(reported(&out, JSON), run.stdout);
        assert!(reported(&out, MD).contains("- verdict: PASS"));
        assert_eq!(reported(&out, "pass.xml"), junit(""));
    }
}

#[test]
fn p11d_protects_the_input_link_and_its_target_but_allows_separate_links() {
    let demo = Demo::new("report-links", false, |_| {});
    let out = demo.dir.join("out");
    let check = |name: &str| {
        demo.check(&[
            "--evidence",
            &format!("unit=out/{name}"),
            "--report-dir",
            "out",
        ])
    };
    let xml = out.join(JSON);
    write(&xml, &junit(""));
    link_file(&xml, out.join("alias.xml")).unwrap();
    assert_eq!(check("alias.xml").config_error(), CLASH);
    assert_eq!(reported(&out, JSON), junit(""));

    let source = "KEELUME-REPORT.MD";
    let original = out.join("pass.xml");
    link_file(&original, out.join(source)).unwrap();
    let same_entry = fs::symlink_metadata(out.join(MD)).is_ok_and(|m| m.is_symlink());
    if !same_entry {
        link_file(&original, out.join(MD)).unwrap();
    }
    assert_eq!(check(MD).config_error(), CLASH);
    let trailing = format!("{MD}/");
    if fs::read(out.join(&trailing)).is_ok() {
        assert_eq!(check(&trailing).config_error(), CLASH);
        assert!(fs::symlink_metadata(out.join(MD)).unwrap().is_symlink());
        assert_eq!(reported(&out, JSON), junit(""));
    }
    if same_entry {
        assert_eq!(check(source).config_error(), CLASH);
    } else {
        check(source).report(0);
    }
    assert!(fs::symlink_metadata(out.join(source)).unwrap().is_symlink());
    assert_eq!(reported(&out, source), junit(""));
}

#[test]
fn p11d_even_a_duplicate_input_is_protected_before_running() {
    let demo = Demo::new("report-import", false, |_| {});
    let out = demo.dir.join("out");
    write(&out.join(JSON), "previous judgment");
    write(&out.join(MD), &junit(""));
    let args = [
        &CHECK[..],
        &[
            "--evidence",
            "unit=../out/pass.xml",
            "--evidence",
            "unit=../out/keelume-report.md",
        ],
        &["--run", "--report-dir", "../out"],
    ]
    .concat();
    let run = demo.scratch.keelume(&demo.dir.join("src"), &args, &[]);
    assert_eq!(run.config_error(), CLASH);
    assert_eq!(reported(&out, MD), junit(""));
    assert_eq!(reported(&out, JSON), "previous judgment");
    assert_eq!(taken(&demo), "");
    assert!(!fs::exists(demo.dir.join(".git/keelume")).unwrap());
    assert!(receipts(&demo.dir.join(".keelume")).is_empty());
}

#[test]
fn p11d_protects_the_supplied_map() {
    let demo = Demo::new("report-map", false, |_| {});
    let (_, commit) = head(&demo);
    let map = serde_json::json!({
        "schema_version": 1, "commit_sha": commit,
        "inputs": [{"check_id": "unit", "raw_sha256": PASS_SHA256}]
    })
    .to_string();
    let path = "out/keelume-report.json";
    put(&demo, path, &map);
    let check = |dir| {
        demo.check(
            &[
                ["--head", "HEAD"],
                ["--evidence-map", path],
                WITH_PASS,
                ["--report-dir", dir],
            ]
            .concat(),
        )
    };
    check("out/other").report(0);
    assert_eq!(check("out").config_error(), CLASH);
    assert_eq!(reported(&demo.dir.join("out"), JSON), map);
}

#[test]
fn p11d_protects_an_explicit_receipt_without_a_policy() {
    let path = "out/keelume-report.json";
    let bare = Demo::new("report-bare", false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
    });
    let ev = receipt(&"0".repeat(40), &"0".repeat(40)).to_string();
    put(&bare, path, &ev);
    let run = bare.check(&[
        "--allow-unconfigured",
        "--evidence",
        "receipt=out/keelume-report.json",
        "--report-dir",
        "out",
    ]);
    assert_eq!(run.config_error(), CLASH);
    assert_eq!(reported(&bare.dir.join("out"), JSON), ev);
}

#[test]
fn p11d_protects_unscheduled_outputs_even_when_execution_is_blocked() {
    let demo = Demo::new("report-blocked", false, |files| {
        files.get_mut(PROJECT).unwrap().push_str(
            "\n[checks.other]\ncommand = [\"other\"]\nformat = \"junit\"\noutput = \"src/keelume-report.md\"\n",
        );
        files.insert("src/keelume-report.md", "accepted".into());
    });
    put(&demo, "src/keelume-report.md", "local edit");
    let save = ["--report-dir", "src"];
    assert_eq!(demo.check(&save).config_error(), CLASH);
    fs::remove_file(demo.dir.join(INV)).unwrap();
    assert_eq!(
        with_run(&demo, &[]).report(2)["execution"]["run"],
        "blocked"
    );
    assert_eq!(with_run(&demo, &save).config_error(), CLASH);
    assert_eq!(reported(&demo.dir.join("src"), MD), "local edit");
    assert!(!fs::exists(demo.dir.join("src").join(JSON)).unwrap());
    assert_eq!(taken(&demo), "");

    let active = Demo::new(
        "report-absent",
        false,
        edit(PROJECT, "out/unit.xml", "out/keelume-report.json"),
    );
    assert_eq!(
        with_run(&active, &["--report-dir", "out"]).config_error(),
        CLASH
    );
    assert_eq!(taken(&active), "");

    let output = active.dir.join("out").join(JSON);
    link_file("missing.xml", &output).unwrap();
    let pinned =
        |dir| active.check(&[["--head", "HEAD"], WITH_PASS, ["--report-dir", dir]].concat());
    pinned("out/other").report(0);
    assert_eq!(pinned("out").config_error(), CLASH);
    assert!(fs::symlink_metadata(&output).unwrap().is_symlink());

    fs::remove_file(&output).unwrap();
    link_file(JSON, &output).unwrap();
    assert_eq!(pinned("out/other").config_error(), super::UNWRITTEN);
}

#[test]
fn p11d_rechecks_the_initial_and_current_sources_before_publication() {
    for destination in ["old", "new", "archive"] {
        let demo = Demo::new("report-rotation", false, |files| {
            let rotate = format!(
                r#"
import os
os.unlink("out/latest")
os.symlink("new", "out/latest", target_is_directory=True)
if "{destination}" == "archive":
    os.rename("out/old", "out/archive")
    os.symlink("archive", "out/old", target_is_directory=True)
os.symlink("{destination}", "out/reports", target_is_directory=True)
"#
            );
            files.insert("emit.py", emit(&format!("{COPY}{rotate}")));
        });
        let out = demo.dir.join("out");
        for folder in ["old", "new"] {
            write(&out.join(folder).join(JSON), &junit(""));
        }
        link("old", &out.join("latest"));
        let run = with_run(
            &demo,
            &[
                "--evidence",
                "unit=out/latest/keelume-report.json",
                "--report-dir",
                "out/reports",
            ],
        );
        assert_eq!(run.config_error(), CLASH);
        assert_eq!(taken(&demo), "emit.py\n");
        for folder in ["old", "new", "reports"] {
            assert_eq!(reported(&out.join(folder), JSON), junit(""));
        }
        assert!(!fs::exists(out.join("reports").join(MD)).unwrap());
        assert!(receipts(&demo.dir.join(".keelume")).is_empty());
    }
}

fn stage_reports(test: &str, occupied: Option<&str>, json_directory: bool) {
    let demo = Demo::new(test, false, |_| {});
    let root = demo.dir.join(".keelume");
    let reports = demo.dir.join("out/r");
    write(&reports.join(JSON), "previous JSON");
    write(&reports.join(MD), "previous Markdown");

    // A clean run takes this lock before publishing its reports and receipt.
    // Hold it until the staging entries for the child's process ID are in place.
    let lock = fs::File::create_new(root.join(".keelume.lock")).unwrap();
    lock.lock().unwrap();
    let save = ["--report-dir", "out/r"];
    let child = demo
        .scratch
        .command(env!("CARGO_BIN_EXE_keelume"), &demo.dir)
        .args([&CHECK[..], &AS_OF, &["--run"], &save].concat())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let staging = |name: &str| reports.join(format!("{name}.{}.tmp", child.id()));
    let first = staging(JSON);
    if json_directory {
        fs::create_dir(&first).unwrap();
    }
    let occupied = occupied.map(staging);
    if let Some(path) = &occupied {
        write(path, "keep this file");
    }
    drop(lock);

    let output = child.wait_with_output().unwrap();
    let mut run = Run {
        code: output.status.code().unwrap(),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    };
    if let Some(path) = occupied {
        assert_eq!(run.config_error(), UNWRITTEN);
        assert_eq!(taken(&demo), "emit.py\n");
        assert!(receipts(&root).is_empty());
        assert_eq!(reported(&reports, JSON), "previous JSON");
        assert_eq!(reported(&reports, MD), "previous Markdown");
        assert_eq!(fs::read_to_string(&path).unwrap(), "keep this file");
        if json_directory {
            fs::remove_dir(first).unwrap();
        }
        fs::remove_file(path).unwrap();
        // In particular, a Markdown collision must leave no JSON staging file.
        assert_eq!(fs::read_dir(&reports).unwrap().count(), 2);
        run = with_run(&demo, &save);
    }
    assert_eq!(run.report(0)["verdict"], "PASS");
    assert_eq!(taken(&demo), "emit.py\n");
    assert_eq!(receipts(&root).len(), 1);
    assert_eq!(reported(&reports, JSON), run.stdout);
    assert!(reported(&reports, MD).contains("- verdict: PASS"));
}

#[test]
fn p11_staging_replaces_both_reports_when_free() {
    stage_reports("stage-free", None, false);
}

#[test]
fn p11_staging_preserves_an_existing_json_file() {
    stage_reports("stage-json", Some(JSON), false);
}

#[test]
fn p11_staging_preserves_an_existing_markdown_file() {
    stage_reports("stage-md", Some(MD), false);
}

#[test]
fn p11_staging_preserves_a_directory_and_an_unreached_file() {
    stage_reports("stage-dir", Some(MD), true);
}
