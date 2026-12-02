mod support;

use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};

use serde_json::json;

#[test]
fn owned_dual_root_release_and_dirty_hold() {
    let (mut fixture, canonical, implementation) = support::dual_root_git_checkout();
    let root = fixture.path().to_owned();
    let mut cli = Command::new(support::keelume_binary())
        .args(["--json", "--project-root"])
        .arg(&canonical)
        .arg("--implementation-root")
        .arg(&implementation)
        .args(["init", "project", "--request", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let request = json!({"protocol":"keelume/1","schema_version":2,"operation_epoch":null,"generation_id":null,
        "project":{"schema_version":1,"id":"FIXTURE","name":"Fixture ownership"},
        "markdown_body":"# Fixture ownership","actor_reference":"fixture-owner",
        "operation_id":support::digest(42),"provenance":[]});
    cli.stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&request).unwrap())
        .unwrap();
    let out = cli.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    fixture.prepared(&canonical, &implementation);
    // Both paths were created by this witness, separately from the manifest.
    let home = fixture.install_home();
    let config = home.join("hooks.json");
    fs::write(&config, br#"{"hooks":{}}"#).unwrap();
    fixture.acknowledge_uninstall();
    let sentinel = canonical.join(".keelume/local-notes");
    fs::write(&sentinel, b"unrelated ignored notes").unwrap();
    let extra = home.join("personal notes");
    fs::write(&extra, b"unrelated account notes").unwrap();
    assert!(!fixture.finish());
    assert_eq!(fs::read(&extra).unwrap(), b"unrelated account notes");
    assert_eq!(fs::read(&sentinel).unwrap(), b"unrelated ignored notes");
    fs::remove_file(extra).unwrap();
    fs::remove_file(sentinel).unwrap();
    let reader = fixture.reader().unwrap();
    assert!(!fixture.finish());
    assert!(canonical.join(".keelume/project.md").is_file());
    drop(reader);
    assert!(fixture.finish());
    assert!(!root.exists());
}

#[test]
fn interrupted_fixture_close_reenters_on_ordinary_allocation() {
    use std::os::unix::fs::PermissionsExt;
    const STAGE: &str = "KEELUME_TEST_FIXTURE_CLOSE_STAGE";
    let destination = support::GitFixture::destination();
    if let Ok(stage) = std::env::var(STAGE) {
        let (mut fixture, canonical, implementation) = support::dual_root_git_checkout();
        fixture.prepared(&canonical, &implementation);
        if stage == "interrupt" {
            fs::write(
                destination.join("original"),
                fixture.path().as_os_str().as_encoded_bytes(),
            )
            .unwrap();
            fixture
                .retire_after_first(|path| {
                    assert!(path.starts_with(fixture.path()) && !path.exists());
                    fs::write(
                        destination.join("first-removed"),
                        path.as_os_str().as_encoded_bytes(),
                    )
                    .unwrap();
                    // Abrupt process loss drops no Rust guard or cleanup callback.
                    std::process::exit(73);
                })
                .unwrap();
            panic!("child did not interrupt retirement");
        }
        assert_eq!(stage, "ordinary");
        assert!(fixture.finish());
        return;
    }

    let sandbox = tempfile::Builder::new()
        .prefix("fixture-close-witness-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(&destination)
        .unwrap()
        .keep();
    let child = |stage, code| {
        let result = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "interrupted_fixture_close_reenters_on_ordinary_allocation",
                "--nocapture",
            ])
            .env("KEELUME_GIT_FIXTURE_DIRECTORY", &sandbox)
            .env(STAGE, stage)
            .output()
            .unwrap();
        assert_eq!(
            result.status.code(),
            Some(code),
            "{} {}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    };
    child("interrupt", 73);
    let original = std::path::PathBuf::from(fs::read_to_string(sandbox.join("original")).unwrap());
    let removed =
        std::path::PathBuf::from(fs::read_to_string(sandbox.join("first-removed")).unwrap());
    assert!(original.is_dir() && removed.starts_with(&original) && !removed.exists());
    let generation = original.parent().unwrap();
    let ticket = sandbox.join(format!(
        "{}.fixture-close-v1",
        generation.file_name().unwrap().to_str().unwrap()
    ));
    let copy = sandbox.join("approved-dual-root-foreign.fixture-close-v1");
    let ticket_bytes = fs::read(&ticket).unwrap();
    fs::write(&copy, &ticket_bytes).unwrap();
    let changed = original.join("unrelated work");
    fs::write(&changed, b"foreign after close began").unwrap();
    let foreign = sandbox.join("caller-owned-notes");
    fs::write(&foreign, b"foreign in explicit destination").unwrap();
    child("ordinary", 0);
    assert_eq!(fs::read(&changed).unwrap(), b"foreign after close began");
    assert!(generation.join("owner.json").is_file());
    fs::remove_file(&changed).unwrap();
    child("ordinary", 0);
    assert!(!generation.exists() && !ticket.exists());
    assert_eq!(fs::read(&copy).unwrap(), ticket_bytes);
    fs::remove_file(copy).unwrap();
    assert_eq!(
        fs::read(&foreign).unwrap(),
        b"foreign in explicit destination"
    );
    for name in ["original", "first-removed", "caller-owned-notes"] {
        fs::remove_file(sandbox.join(name)).unwrap();
    }
    fs::remove_dir(sandbox).unwrap();
}
