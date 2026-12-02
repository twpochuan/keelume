use crate::test_support::planning;
use keelume_engine::EvidenceErrorCodeV1;
use std::fs;

#[test]
fn persisted_git_observations_are_local_but_every_entry_is_checked() {
    use crate::evidence::git_input::PersistedInputs;
    use keelume_engine::evidence::{EvidenceCompiler, EvidenceStatsV1};
    use keelume_model::{GitCommitId, RepoRelativePath};
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    planning::git(root, &["init", "-q"]);
    planning::git(root, &["config", "user.email", "fixture@example.test"]);
    planning::git(root, &["config", "user.name", "Evidence fixture"]);
    for name in ["a", "b"] {
        fs::write(root.join(name), b"same blob").unwrap();
    }
    planning::git(root, &["add", "a", "b"]);
    planning::git(root, &["commit", "-qm", "first"]);
    let first = planning::head(root);
    let object = planning::git_text(root, &["rev-parse", "HEAD:a"]);
    let entry = |path: &str, mode, object: &str, bytes: &[u8]| {
        EvidenceCompiler::observed_blob(
            RepoRelativePath::new(path).unwrap(),
            mode,
            object.to_owned(),
            bytes,
        )
        .unwrap()
    };
    let a = entry("a", 0o100644, &object, b"same blob");
    let b = entry("b", 0o100644, &object, b"same blob");
    let mut inputs = PersistedInputs::new(root);
    let mut stats = EvidenceStatsV1::default();
    inputs
        .validate_persisted(&first, &[a.clone(), b.clone(), a.clone()], &mut stats)
        .unwrap();
    inputs.validate_persisted(&first, &[b], &mut stats).unwrap();
    assert_eq!(
        (
            stats.git_paths_resolved,
            stats.git_blobs_hashed,
            stats.input_bytes_hashed
        ),
        (2, 1, 9)
    );
    // A shared observation is not a cached validity decision. These late entries
    // must each fail before the following missing path can issue more Git work.
    let missing = entry("missing", 0o100644, &object, b"same blob");
    for bad in [
        entry("a", 0o100644, &object, b"wrong digest"),
        entry("a", 0o100755, &object, b"same blob"),
        entry("a", 0o100644, &"0".repeat(40), b"same blob"),
    ] {
        let error = inputs
            .validate_persisted(&first, &[bad, missing.clone()], &mut stats)
            .unwrap_err();
        assert_eq!(error.domain.code, EvidenceErrorCodeV1::InvalidEvent);
        assert!(error.cause.is_none());
        assert_eq!((stats.git_paths_resolved, stats.git_blobs_hashed), (2, 1));
    }
    fs::write(root.join("a"), b"new blob").unwrap();
    planning::git(root, &["add", "a"]);
    planning::git(root, &["commit", "-qm", "second"]);
    let second = planning::head(root);
    let next_object = planning::git_text(root, &["rev-parse", "HEAD:a"]);
    let changed = entry("a", 0o100644, &next_object, b"new blob");
    inputs
        .validate_persisted(&second, &[changed], &mut stats)
        .unwrap();
    inputs
        .validate_persisted(&first, std::slice::from_ref(&a), &mut stats)
        .unwrap();
    assert_eq!(
        (
            stats.git_paths_resolved,
            stats.git_blobs_hashed,
            stats.input_bytes_hashed
        ),
        (3, 2, 17)
    );
    // Neither another acquisition nor another repository inherits observations.
    let mut fresh = EvidenceStatsV1::default();
    PersistedInputs::new(root)
        .validate_persisted(&first, std::slice::from_ref(&a), &mut fresh)
        .unwrap();
    assert_eq!((fresh.git_paths_resolved, fresh.git_blobs_hashed), (1, 1));
    let other = tempfile::tempdir().unwrap();
    planning::git(other.path(), &["init", "-q"]);
    let error = PersistedInputs::new(other.path())
        .validate_persisted(
            &first,
            std::slice::from_ref(&a),
            &mut EvidenceStatsV1::default(),
        )
        .unwrap_err();
    assert_eq!(error.domain.code, EvidenceErrorCodeV1::InvalidEvent);
    assert_eq!(error.cause.unwrap().code(), "command_failed");
    // Missing commit retains the existing process-error provenance.
    let error = inputs
        .validate_persisted(&GitCommitId::new("0".repeat(40)).unwrap(), &[a], &mut stats)
        .unwrap_err();
    assert_eq!(error.domain.code, EvidenceErrorCodeV1::InvalidEvent);
    assert_eq!(error.cause.unwrap().code(), "command_failed");
}
