//! P03 and P08: initialization, record validation and governance paths.

use super::codes;
use super::fixture::{
    AS_OF, CHECK, DEC, DEC2, DEMO_BOUND, DEMO_MINIMUM, Demo, INV, LINK_FAULT, PROJECT, demo_files,
    edit, fault, init_text, link, ruling, unlink, write,
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs};

#[test]
fn records_need_named_fields_even_inside_tables_or_arrays() {
    let check =
        r#"{ command = ["python3", "emit.py"], format = "junit", output = "out/unit.xml" }"#;
    let exception = concat!(
        r#"{ id = "EXC-001", scope = "window", decision = "DEC-0001", "#,
        r#"reason = "Planned maintenance", valid_from = "2027-01-02", expires_on = "2027-01-31" }"#
    );
    let rebind = r#"{ from = "old", to = "new" }"#;
    let demo = Demo::new("tables", true, |files| {
        let project = files.get_mut(PROJECT).unwrap();
        project.truncate(project.find("[checks.unit]").unwrap());
        project.push_str(&format!("[checks]\nunit = {check}\n"));
        let inv = files.get_mut(INV).unwrap();
        inv.truncate(inv.find("[[exceptions]]").unwrap());
        let at = inv.find("[surface_checks]").unwrap();
        inv.insert_str(at, &format!("exceptions = [{exception}]\n"));
        let historical = ruling("DEC-0002", "rebind", "ISS-001", Some(1), DEMO_BOUND);
        files.insert(DEC2, format!("{historical}rebinds = [{rebind}]\n"));
    });
    assert_eq!(super::with_run(&demo, &[]).report(0)["verdict"], "PASS");
    for (path, field, malformed) in [
        (
            PROJECT,
            check,
            r#"[["python3","emit.py"],"junit","out/unit.xml",["ok"],10]"#,
        ),
        (
            INV,
            exception,
            r#"["EXC-001","window","DEC-0001","Planned maintenance","2027-01-02","2027-01-31"]"#,
        ),
        (DEC2, rebind, r#"["old","new"]"#),
        (PROJECT, r#""junit""#, "{ junit = [] }"),
        (INV, r#""active""#, "{ active = {} }"),
        (DEC, r#""exception""#, "{ exception = {} }"),
    ] {
        let file = demo.dir.join(path);
        let original = fs::read_to_string(&file).unwrap();
        assert!(original.contains(field));
        write(&file, &original.replace(field, malformed));
        let reason = demo
            .check(&["--run", "--as-of", "2027-02-01"])
            .config_error();
        assert_eq!(
            reason,
            format!(
                "{}: invalid TOML record",
                path.trim_start_matches(".keelume/")
            )
        );
        assert_eq!(super::taken(&demo), "");
        assert!(super::receipts(&demo.dir.join(".keelume")).is_empty());
        write(&file, &original);
    }
}

#[test]
fn p03_init_writes_only_keelume_toml_and_an_unconfigured_check_needs_a_flag() {
    let demo = Demo::new("p03", false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
    });
    assert!(!demo.check(&[]).config_error().is_empty());
    let observed = demo.check(&["--allow-unconfigured"]).report(0);
    assert_eq!(observed["verdict"], "OBSERVED");
    assert_eq!(observed["policy_digest"], Value::Null);
    assert_eq!(observed["trust_tier"], "advisory-in-repo");
    for list in ["governance_changes", "obligations", "findings", "notices"] {
        assert_eq!(observed[list], json!([]), "{list}");
    }
    for dir in [".keelume", ".Keelume/evidence"] {
        demo.check(&["--allow-unconfigured", "--report-dir", dir])
            .config_error();
        assert!(fs::metadata(demo.dir.join(dir)).is_err());
    }
    // A file named `.keelume` is no root either.
    write(&demo.dir.join(".keelume"), "x\n");
    assert_eq!(demo.check(&["--allow-unconfigured"]).report(0), observed);
    fs::remove_file(demo.dir.join(".keelume")).unwrap();

    let init = demo.keelume(&["init", "--in-repo"]);
    assert_eq!((init.code, init.stderr.as_str()), (0, ""));
    let root = demo.dir.join(".keelume");
    let entries: Vec<_> = fs::read_dir(&root)
        .expect("init created the root")
        .collect();
    assert_eq!(entries.len(), 1);
    let written = fs::read_to_string(root.join("keelume.toml")).expect("init wrote the file");
    assert_eq!(written, init_text());
    let status = demo.scratch.git(&demo.dir, &["status", "--porcelain"]);
    assert_eq!(status, "?? .keelume/\n");
    // A head commit without the root is unconfigured, whatever the disk holds.
    let at_head = [&CHECK[..], &["--head", "HEAD"]].concat();
    demo.keelume(&at_head).config_error();
    let unconfigured = [&at_head[..], &["--allow-unconfigured"]].concat();
    assert_eq!(demo.keelume(&unconfigured).report(0)["verdict"], "OBSERVED");
    assert_eq!(demo.keelume(&["init", "--in-repo"]).code, 0);
    assert_eq!(
        fs::read_to_string(root.join("keelume.toml")).unwrap(),
        init_text()
    );
    write(
        &root.join("keelume.toml"),
        &init_text().replace("project", "demo"),
    );
    assert_eq!(demo.keelume(&["init"]).code, 0);
    let kept = fs::read_to_string(root.join("keelume.toml")).unwrap();
    assert_eq!(kept, init_text().replace("project", "demo"));

    for flags in [vec![], vec!["--allow-unconfigured"]] {
        let report = demo.check(&flags).report(2);
        assert_eq!(codes(&report, "findings"), ["no_active_commitments demo"]);
        let change = json!([{"id": "demo", "change": "added"}]);
        assert_eq!(report["governance_changes"], change);
    }

    // N: outside Git, a named root inside the product work tree, a missing `KEELUME_DIR`.
    let outside = demo.scratch.0.join("outside");
    fs::create_dir_all(&outside).unwrap();
    for args in [&["check"][..], &["init", "--in-repo"]] {
        demo.scratch.keelume(&outside, args, &[]).config_error();
    }
    for (command, root) in [("check", "src"), ("init", "src/gov")] {
        let reason = demo
            .keelume(&[command, "--governance-dir", root])
            .config_error();
        assert!(reason.contains("inside the product work tree"), "{reason}");
    }
    let src: Vec<_> = fs::read_dir(demo.dir.join("src"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        src,
        ["a.rs"],
        "init created nothing inside the product work tree"
    );
    let missing = demo.scratch.0.join("missing");
    let environment = [("KEELUME_DIR", missing.as_path())];
    demo.scratch
        .keelume(&demo.dir, &CHECK, &environment)
        .config_error();

    // A root in a Git repository nested in the product work tree is inside it too.
    let nested = demo.scratch.repo("demo/gov");
    for command in ["init", "check"] {
        let run = demo.keelume(&[command, "--governance-dir", "gov"]);
        let reason = run.config_error();
        assert!(reason.contains("inside the product work tree"), "{reason}");
    }
    let names: Vec<_> = fs::read_dir(&nested)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, [".git"], "init wrote nothing there");

    // N: `.keelume/` only in `B` is no unconfigured checkout, whether the head lost it on disk
    // or in a commit, flag or not (CHECK-02).
    let demo = Demo::new("p03-base", false, |_| {});
    fs::remove_dir_all(demo.dir.join(".keelume")).expect("the root is on disk");
    for flags in [&[][..], &["--allow-unconfigured"]] {
        let reason = demo.check(flags).config_error();
        assert_eq!(reason, "the head side has no governance root", "{flags:?}");
    }
    demo.scratch
        .git(&demo.dir, &["commit", "-q", "-am", "H deletes the root"]);
    for head in ["WORKTREE", "HEAD"] {
        for flags in [&[][..], &["--allow-unconfigured"]] {
            let args = [&["--head", head][..], flags].concat();
            let reason = demo.check(&args).config_error();
            assert_eq!(reason, "the head side has no governance root", "{args:?}");
        }
    }
}

#[test]
fn p08_faulty_records_are_configuration_errors_naming_the_file() {
    let control = Demo::new("p08", true, |_| {});
    let local = control.dir.join(".keelume-local.toml");
    write(&local, "ignore = [\"tmp\"]\n");
    assert_eq!(control.check(&AS_OF).report(0)["verdict"], "PASS");
    // The local file holds only `ignore`, whose paths obey STORE-02. A head commit ignores it.
    for text in [
        "ignore = [\"../tmp\"]\n",
        "ignore = [\"tmp\\\\x\"]\n",
        "ignore = [\"c:tmp\"]\n",
        "ignore = \"tmp\"\n",
        "schema_version = 1\nignore = []\n",
    ] {
        write(&local, text);
        let reason = control.check(&AS_OF).config_error();
        assert!(
            reason.starts_with(".keelume-local.toml: "),
            "{text}: {reason}"
        );
        let at_head = [&AS_OF[..], &["--head", "HEAD"]].concat();
        assert_eq!(control.check(&at_head).report(0)["verdict"], "PASS");
    }

    let surfaces = "api = [\"unit:demo::ok\"]\nworker = [\"unit:demo::deny\"]\n";
    let cases = [
        (
            "schema",
            INV,
            "schema_version = 1\n",
            "schema_version = 2\nextra = 1\n",
        ),
        (
            "unknown",
            INV,
            "revision = 1\n",
            "revision = 1\nowner = \"x\"\n",
        ),
        ("id", INV, "id = \"INV-001\"", "id = \"INV-002\""),
        ("surface", INV, "api = ", "\"a.b\" = "),
        ("empty-list", INV, "[\"unit:demo::deny\"]", "[]"),
        ("no-surface", INV, surfaces, ""),
        ("too-new", PROJECT, DEMO_MINIMUM, "99.0.0"),
        (
            "malformed",
            INV,
            "revision = 1\n",
            "revision = 1\nrevision = 2\n",
        ),
        ("missing", INV, "revision = 1\n", ""),
        ("undeclared", INV, "unit:demo::ok", "lint:demo::ok"),
        (
            "timeout",
            PROJECT,
            "junit\"\n",
            "junit\"\ntimeout_seconds = 3601\n",
        ),
        ("date", INV, "2027-01-31", "2027-02-30"),
        ("duplicate", INV, "id = \"EXC-001\"", "id = \"INV-001\""),
        // Even a key with a newline and an escape stays out of diagnostics.
        (
            "line-break",
            INV,
            "revision = 1\n",
            "revision = 1\n\"a\\nb\\u001b\" = 1\n",
        ),
        ("parent", PROJECT, "out/unit.xml", "../o.xml"),
        ("dot-git", PROJECT, "out/unit.xml", "out/.GIT/o.xml"),
        ("backslash", PROJECT, "out/unit.xml", "out\\\\unit.xml"),
        ("absolute", PROJECT, "\"out/unit.xml\"", "\"/o.xml\""),
        ("drive", PROJECT, "out/unit.xml", "C:/o.xml"),
        ("command", PROJECT, "[\"python3\", \"emit.py\"]", "[]"),
        ("default", PROJECT, "default = [\"review\"]", "default = []"),
        ("no-default", PROJECT, "default = [\"review\"]\n", ""),
        // The decision is judged by its path before INV-001's exception finds no `DEC-0001`.
        ("misnamed", DEC, "id = \"DEC-0001\"", "id = \"DEC-1\""),
    ];
    for (name, path, from, to) in cases {
        let file = path.strip_prefix(".keelume/").expect("a record");
        let reason = fault(&format!("p08-{name}"), edit(path, from, to), file);
        if name == "schema" {
            assert_eq!(reason, format!("{file}: unsupported_schema_version"));
        } else if name == "drive" {
            let what = "a governance path is not forward-slash and workspace-relative, or has \
                        a ':' or an empty, '.', '..', '.git' or '.keelume' part";
            assert_eq!(reason, format!("{file}: {what}"));
        }
    }

    // A decision file not named `DEC-NNNN`, an INV file named `INV-001.old` and a file over
    // 4 MiB.
    let renamed = |files: &mut BTreeMap<&str, String>| {
        let text = files.remove(DEC).unwrap().replace("DEC-0001", "DEC-1");
        files.insert(".keelume/decisions/DEC-1.toml", text);
        let inv = files.get_mut(INV).unwrap();
        *inv = inv.replace("DEC-0001", "DEC-1");
    };
    fault("p08-renamed", renamed, "decisions/DEC-1.toml");
    let dotted = |files: &mut BTreeMap<&str, String>| {
        let text = files.remove(INV).unwrap();
        files.insert(".keelume/invariants/INV-001.old.toml", text);
    };
    fault("p08-dotted", dotted, "invariants/INV-001.old.toml");
    let padding = format!("# {}\n", "x".repeat(4 * 1024 * 1024));
    let large = |files: &mut BTreeMap<&str, String>| {
        files.get_mut(DEC).unwrap().push_str(&padding);
    };
    fault("p08-large", large, "decisions/DEC-0001.toml");
    // Over 4 MiB on disk only: a record, then the local file.
    let demo = Demo::new("p08-large-disk", true, |_| {});
    let dec = demo.dir.join(DEC);
    write(&dec, &(demo_files(true)[DEC].clone() + &padding));
    let reason = demo.check(&AS_OF).config_error();
    assert_eq!(reason, "decisions/DEC-0001.toml: the file is over 4 MiB");
    write(&dec, &demo_files(true)[DEC]);
    let local = format!("ignore = [\"tmp\"]\n{padding}");
    write(&demo.dir.join(".keelume-local.toml"), &local);
    let reason = demo.check(&AS_OF).config_error();
    assert_eq!(reason, ".keelume-local.toml: the file is over 4 MiB");

    // Both sides are validated: a fault committed in `B` counts though the work tree fixes it.
    let faulty = edit(INV, "revision = 1\n", "revision = 1\nowner = \"x\"\n");
    let demo = Demo::new("p08-base", true, faulty);
    write(&demo.dir.join(INV), &demo_files(true)[INV]);
    demo.check(&AS_OF).config_error();

    // `H` adding a product path with a protected component, in any case or after NFC.
    for (name, path) in [
        ("p08-case", "src/.Keelume/x"),
        ("p08-kelvin", "src/.\u{212A}eelume/x"),
    ] {
        let demo = Demo::new(name, true, |_| {});
        let added = BTreeMap::from([(path, "x\n".to_owned())]);
        demo.scratch
            .commit(&demo.dir, &added, "H adds a protected path");
        let report = demo.check(&AS_OF).report(1);
        assert_eq!(
            codes(&report, "findings"),
            [format!("protected_path {path}")]
        );
    }
}

#[test]
fn p08_a_governance_path_may_not_leave_the_work_tree_through_a_link() {
    let demo = Demo::new("p08-link", true, |_| {});
    // The link takes the place of the fixture's outputs.
    fs::remove_dir_all(demo.dir.join("out")).expect("the outputs can be removed");
    let outside = demo.scratch.0.join("outside");
    fs::create_dir_all(&outside).expect("the scratch directory is writable");
    // A link to a directory out of the work tree, then one whose target does not exist yet.
    for target in [outside.clone(), outside.join("missing")] {
        link(&target, &demo.dir.join("out"));
        let reason = demo.check(&AS_OF).config_error();
        assert_eq!(reason, LINK_FAULT, "{target:?}");
        // A head commit is judged by the links of its own tree, whatever the disk holds.
        let at_head = [&AS_OF[..], &["--head", "HEAD"]].concat();
        assert_eq!(demo.check(&at_head).report(0)["verdict"], "PASS");
        unlink(&demo.dir.join("out"));
        link(&target, &demo.dir.join("tmp"));
        write(
            &demo.dir.join(".keelume-local.toml"),
            "ignore = [\"tmp\"]\n",
        );
        let reason = demo.check(&AS_OF).config_error();
        assert_eq!(reason, IGNORE_FAULT, "{target:?}");
        unlink(&demo.dir.join("tmp"));
    }
}

const IGNORE_FAULT: &str = ".keelume-local.toml: a governance path follows a symbolic link that does not \
    resolve in the work tree outside .git and .keelume";

/// Commits symbolic links on top of `HEAD`, each `(path, target)`, in the index alone, so that
/// a host whose checkouts make no links commits them too, and returns that commit. `HEAD` and
/// the index then go back, and the disk never holds the links. The index keeps names that
/// differ only in letter case apart, as a commit made on Linux does.
fn commit_links(demo: &Demo, links: &[(&str, &str)]) -> String {
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args).trim().to_owned();
    let text = demo.scratch.0.join("target");
    for (path, target) in links {
        fs::write(&text, target).expect("the scratch directory is writable");
        let blob = git(&["hash-object", "-w", text.to_str().unwrap()]);
        let entry = format!("120000,{blob},{path}");
        let exact = ["-c", "core.ignorecase=false", "update-index", "--add"];
        git(&[&exact[..], &["--cacheinfo", &entry]].concat());
    }
    git(&["commit", "-q", "-m", "links"]);
    let commit = git(&["rev-parse", "HEAD"]);
    git(&["reset", "-q", "HEAD~"]);
    commit
}

#[test]
fn p08_a_head_commit_is_judged_by_the_links_of_its_own_tree() {
    let demo = Demo::new("p08-commit-links", true, |_| {});
    let at = |commit: &str| demo.check(&[&AS_OF[..], &["--head", commit]].concat());
    // Check components, not text prefixes. The link target is irrelevant.
    let unrelated = commit_links(&demo, &[("ou", "src"), ("out/test", "src")]);
    assert_eq!(at(&unrelated).report(0)["verdict"], "PASS");
    for path in ["out", "OUT", "out/unit.xml"] {
        let commit = commit_links(&demo, &[(path, "src")]);
        assert_eq!(at(&commit).config_error(), LINK_FAULT, "{path}");
    }
    // macOS also meets a link in another normalization: here `e` with a combining accent in
    // the output path, and the one scalar in the link.
    let decomposed = |files: &mut BTreeMap<&str, String>| {
        let project = files[PROJECT].replace("out/unit.xml", "cafe\u{301}/unit.xml");
        files.insert(PROJECT, project);
    };
    let demo = Demo::new("p08-commit-links-nfc", true, decomposed);
    let commit = commit_links(&demo, &[("caf\u{e9}", ".git")]);
    let reason = demo.check(&[&AS_OF[..], &["--head", &commit]].concat());
    assert_eq!(reason.config_error(), LINK_FAULT);
}

#[test]
fn p08_an_output_or_ignore_path_through_a_link_into_git_or_the_root_is_refused() {
    let demo = Demo::new("p08-git-link", true, |_| {});
    fs::remove_dir_all(demo.dir.join("out")).expect("the outputs can be removed");
    let local = demo.dir.join(".keelume-local.toml");
    for target in [".git", ".keelume", "src/../.git"] {
        // `output = "out/unit.xml"`.
        link(target, &demo.dir.join("out"));
        let reason = demo.check(&AS_OF).config_error();
        assert_eq!(reason, LINK_FAULT, "{target}");
        unlink(&demo.dir.join("out"));
        // The link itself, and a path through it.
        link(target, &demo.dir.join("tmp"));
        for ignore in ["tmp", "tmp/x"] {
            write(&local, &format!("ignore = [\"{ignore}\"]\n"));
            let reason = demo.check(&AS_OF).config_error();
            assert_eq!(reason, IGNORE_FAULT, "{target} {ignore}");
        }
        unlink(&demo.dir.join("tmp"));
        fs::remove_file(&local).expect("the local file is on disk");
    }
}
