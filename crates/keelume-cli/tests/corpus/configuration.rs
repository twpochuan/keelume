//! Invalid policy is never equivalent to an absent policy.
use super::fixture::*;
use std::{fs, io::ErrorKind};

#[test]
fn legacy_or_mixed_policy_is_never_an_empty_baseline() {
    let repo = Repo::new();
    repo.write(PROJECT, "schema_version = 1\nid = 'demo'\n");
    repo.commit("Legacy project");
    for args in [
        &["impact", "--base", "HEAD", "--head", "B"][..],
        &["check", "--base", "HEAD", "--head", "B", PASS[0], PASS[1]],
    ] {
        let out = repo.run(3, args);
        let message = String::from_utf8(out.stderr).unwrap();
        assert!(
            message.contains("base:") && message.contains("schema 2"),
            "{message}"
        );
    }
    repo.write(PROJECT, CONFIG);
    let obsolete = ".keelume/plans/keelume-secret-canary.toml";
    repo.write(obsolete, "");
    repo.commit("Mixed policy");
    repo.run(3, &IMPACT);
    repo.run(3, &[CHECK.as_slice(), &PASS].concat());
    repo.git(&["rm", "-q", obsolete, PROJECT]);
    repo.commit("Orphaned invariant");
    repo.run(3, &IMPACT);
    repo.write(PROJECT, &CONFIG.replace("demo", "different"));
    repo.commit("Different project");
    repo.run(3, &IMPACT);
    repo.run(3, &[CHECK.as_slice(), &PASS].concat());
    let out = repo
        .command()
        .env("KEELUME_DIR", "keelume-secret-canary")
        .args(IMPACT)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    let diagnostic = String::from_utf8(out.stderr).unwrap();
    assert!(diagnostic.contains("KEELUME_DIR") && !diagnostic.contains("canary"));
}

#[test]
fn records_need_named_fields_even_inside_tables_or_arrays() {
    let repo = Repo::new();
    // Keep the referenced check and its format valid when testing additional IDs.
    repo.write(PROJECT, &format!("{CONFIG}extra = 'junit'\n"));
    repo.commit("Declare an unused check");
    repo.run(0, &IMPACT);
    for (path, text) in [
        (PROJECT, CONFIG.replace("\"junit\"", "{junit = {}}")),
        (PROJECT, CONFIG.replace("\"junit\"", "\"other\"")),
        (PROJECT, format!("{CONFIG}receipt = 'junit'\n")),
        (PROJECT, format!("{CONFIG}'bad name' = 'junit'\n")),
        (PROJECT, CONFIG.replace("demo", "")),
        (PROJECT, CONFIG.replace("id =", "extra = 2\nid =")),
        (
            INV,
            "statement='Test'\nverify.api=['unit', [['demo','ok']], true]".into(),
        ),
        (
            INV,
            "statement='Test'\nverify.api={check='unit',all=true,typo=true}".into(),
        ),
        (INV, "statement='Test'\nverify={}".into()),
        (
            INV,
            "statement='  '\nverify.api={check='unit',all=true}".into(),
        ),
        (INV, PROMISE.replace("unit", "absent")),
        (INV, PROMISE.replace("api", "'bad name'")),
    ] {
        repo.write(PROJECT, CONFIG);
        repo.write(INV, PROMISE);
        repo.write(path, &text);
        repo.commit("Malformed record");
        repo.run(3, &IMPACT);
    }
}

#[test]
fn exact_case_declarations_and_whole_checks_are_mutually_exclusive() {
    let repo = Repo::new();
    let preamble = PROMISE.split_once("cases").unwrap().0;
    for fields in [
        "all=false",
        "cases=[]",
        "cases=[['demo','ok']]\nall=true",
        "cases=[['demo','ok']]\nall=false",
        "cases=['demo::ok']",
        "cases=[['demo']]",
        "cases=[['demo','ok','extra']]",
        "cases=[['demo','']]",
        "cases=[['demo','ok'],['demo','ok']]",
        "cases=[[\"demo\",\"key\\nname\"]]",
    ] {
        repo.write(INV, &format!("{preamble}{fields}\n"));
        repo.commit("Invalid verification");
        repo.run(3, &IMPACT);
    }
    repo.write(INV, &format!("{preamble}cases=[['','ok']]\n"));
    repo.commit("JUnit names need no class");
    repo.run(0, &IMPACT);
    for format in ["go-test", "cratelens-v2"] {
        repo.write(PROJECT, &CONFIG.replace("junit", format));
        repo.commit("Unsupported case identity");
        repo.run(3, &IMPACT);
    }
    repo.write(INV, PROMISE);
    repo.commit("Even named cases cannot identify a CrateLens verdict");
    repo.run(3, &IMPACT);
}

#[test]
fn invalid_records_locate_the_side_and_line_without_quoting_private_text() {
    let repo = Repo::new();
    repo.git(&["config", "core.autocrlf", "false"]);
    for (path, text, line) in [
        (PROJECT, CONFIG.replace("\"demo\"", "42"), 2),
        (
            PROJECT,
            CONFIG.replace("id =", "keelume-secret-canary = 3\nid ="),
            2,
        ),
        (
            INV,
            PROMISE.replace("check =", "keelume-secret-canary = 3\ncheck ="),
            3,
        ),
        (INV, PROMISE.replace("check =", "check = ] #"), 3),
    ] {
        repo.write(INV, PROMISE);
        repo.write(PROJECT, CONFIG);
        let id = if path == PROJECT {
            "keelume.toml"
        } else {
            "INV-001"
        };
        for ending in ["\n", "\r\n"] {
            repo.write(path, &text.replace('\n', ending));
            repo.commit("Invalid field");
            for (side, args) in [
                ("head", &CHECK[..]),
                ("base", &["impact", "--base", "HEAD", "--head", "B"]),
            ] {
                let out = repo.run(3, args);
                let message = String::from_utf8(out.stderr).unwrap();
                assert!(
                    message.trim_end().ends_with(&format!(
                        "{side}: {id}: invalid TOML record near line {line}"
                    )),
                    "{message}"
                );
            }
        }
    }
    repo.write(INV, PROMISE);
    repo.write(PROJECT, "schema_version = 2\nchecks.unit = 'junit'\n");
    repo.commit("Missing the project ID");
    let missing = repo.run(3, &IMPACT);
    assert_eq!(
        missing.stderr,
        b"keelume: head: keelume.toml: invalid TOML record\n"
    );
    repo.write(PROJECT, CONFIG);
    fs::write(repo.path.join(INV), [0xff, 0xfe]).unwrap();
    repo.commit("Bad encoding");
    repo.run(3, &IMPACT);
}

#[test]
fn native_and_policy_limits_accept_the_last_byte_only() {
    let repo = Repo::new();
    // Store the exact byte sequence even when the host checks out text with CRLF.
    repo.git(&["config", "core.autocrlf", "false"]);
    let mib = 1024 * 1024;
    let mut policy = format!("{PROMISE}#");
    policy.push_str(&"p".repeat(4 * mib - policy.len()));
    repo.write(INV, &policy);
    repo.commit("Largest permitted policy");
    let mut report = junit("");
    report.push_str(&" ".repeat(16 * mib - report.len()));
    repo.write("out/pass.xml", &report);
    repo.check(0, &PASS);
    repo.write("out/pass.xml", &(report + " "));
    let out = repo.run(3, &[CHECK.as_slice(), &PASS].concat());
    assert!(String::from_utf8(out.stderr).unwrap().contains("16 MiB"));
    repo.write(INV, &(policy + "p"));
    repo.commit("One extra policy byte");
    let out = repo.run(3, &IMPACT);
    assert!(String::from_utf8(out.stderr).unwrap().contains("4 MiB"));
}

#[test]
fn local_edits_original_reports_and_the_index_are_left_alone() {
    let repo = Repo::new();
    repo.write(INV, "a staged edit");
    repo.git(&["add", INV]);
    repo.write(INV, "an unstaged edit");
    repo.write(".keelume/evidence/EV-local.toml", "a local receipt");
    repo.write("out/keelume.json", &junit(""));
    let read = |file: &str| fs::read(repo.path.join(file)).unwrap();
    let before = read(".git/index");
    let objects = repo.git(&["count-objects", "-v"]);
    let args = ["--evidence", "unit=out/keelume.json"];
    let good = repo.check(0, &args);
    assert_eq!(
        good["comparison"]["base_sha"],
        good["comparison"]["head_sha"]
    );
    repo.write("out/failure.xml", &junit("<failure/>"));
    repo.check(1, &["--evidence", "unit=out/failure.xml"]);
    repo.run(0, &IMPACT);
    repo.check(2, &[]);
    repo.run(
        3,
        &[
            CHECK.as_slice(),
            &["--evidence", "unit=out/keelume-path-canary"],
        ]
        .concat(),
    );
    assert_eq!(read(".git/index"), before);
    assert_eq!(repo.git(&["count-objects", "-v"]), objects);
    assert_eq!(read(INV), b"an unstaged edit");
    assert_eq!(read("out/keelume.json"), junit("").as_bytes());
    assert_eq!(
        fs::read(repo.path.join("keelume.json")).unwrap_err().kind(),
        ErrorKind::NotFound
    );
}

#[test]
fn help_examples_compare_the_previous_commit_and_require_the_named_cases() {
    let repo = Repo::new();
    repo.write(".gitignore", "out/\ntests.xml\n");
    let reduced = PROMISE.replace(", [\"demo\", \"deny\"]", "");
    repo.write(INV, &reduced);
    let early = repo.commit("Initially require only the positive case");
    repo.write(INV, PROMISE);
    let accepted = repo.commit("Accept both cases");
    repo.git(&["tag", "accepted"]);
    repo.write("readme.txt", "A product edit outside the policy.\n");
    let candidate = repo.commit("Update the documentation");
    repo.git(&["branch", "candidate"]);
    // Neither the default head nor its parent is the accepted base.
    repo.write("readme.txt", "Unrelated later work.\n");
    let other = repo.commit("Move HEAD past the tested commit");
    let example = |command: &str, code| {
        let page = String::from_utf8(repo.run(0, &[command, "--help"]).stdout).unwrap();
        let line = page
            .lines()
            .find_map(|l| l.strip_prefix("Example: keelume "))
            .unwrap();
        let args: Vec<_> = line.split_whitespace().collect();
        assert_eq!(args.first(), Some(&command));
        String::from_utf8(repo.run(code, &args).stdout).unwrap()
    };
    let impact = example("impact", 0);
    assert!(impact.contains(&format!("{accepted} -> {candidate}")));
    for (command, code) in [("impact", 0), ("check", 2)] {
        let default = repo.run(code, &[command, "--base", "B"]);
        let explicit = repo.run(
            code,
            &[command, "--base", "B", "--head", "HEAD", "--format", "text"],
        );
        assert_eq!(default.stdout, explicit.stdout);
        assert!(!default.stdout.starts_with(b"{"));
    }
    repo.write("tests.xml", &junit(""));
    let pass: serde_json::Value = serde_json::from_str(&example("check", 0)).unwrap();
    assert_eq!(pass["verdict"], "PASS");
    assert_eq!(pass["comparison"]["base_sha"], accepted);
    assert_eq!(pass["comparison"]["head_sha"], candidate);
    repo.write("tests.xml", &junit("").replace("deny", "some-other-test"));
    let gap: serde_json::Value = serde_json::from_str(&example("check", 2)).unwrap();
    assert_eq!(gap["requirements"][0]["gaps"][0], "missing_required_id");

    // Same passing subset, but the requirement itself has now disappeared.
    repo.git(&["checkout", "-q", "candidate"]);
    repo.write(INV, &reduced);
    let dropped = repo.commit("Remove the negative case");
    repo.git(&["checkout", "-q", "--detach", &other]);
    assert!(example("impact", 0).contains("Review required"));
    let loss: serde_json::Value = serde_json::from_str(&example("check", 2)).unwrap();
    assert_eq!(loss["evidence_verdict"], "PASS");
    assert_eq!(loss["impact"]["removed"][0]["case"][1], "deny");
    let premature = repo.json(
        0,
        &[
            "check",
            "--base",
            &early,
            "--head",
            &dropped,
            "--evidence",
            "unit=tests.xml",
            "--format",
            "json",
        ],
    );
    assert_eq!(premature["comparison"]["base_configured"], true);
    assert_eq!(premature["impact"]["needs_review"], false);
}

#[test]
fn evidence_arguments_split_only_at_the_first_equals_sign() {
    let repo = Repo::new();
    repo.write(PROJECT, &CONFIG.replace("unit =", "-unit ="));
    repo.write(INV, &PROMISE.replace("unit", "-unit"));
    repo.commit("Use a leading hyphen in the declared check");
    repo.write("out/copy=1.xml", &junit(""));
    let report = repo.json(
        0,
        &[
            "check",
            "--base",
            "HEAD",
            "--format",
            "json",
            "--evidence",
            "-unit=out/pass.xml",
            "--evidence",
            "-unit=out/copy=1.xml",
        ],
    );
    assert_eq!(report["inputs"].as_array().unwrap().len(), 1);
    assert_eq!(report["inputs"][0]["check_id"], "-unit");
    repo.run(3, &["check", "--base", "HEAD", "--evidence", "-unit=out"]);
}
