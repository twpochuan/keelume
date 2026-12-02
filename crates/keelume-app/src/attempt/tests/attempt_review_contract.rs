use crate::error::AppError;
use crate::test_support::planning;

use std::fs;

use keelume_engine::{AttemptErrorCodeV1, AttemptObjectKeyV1};
use keelume_model::AttemptId;

#[test]
fn ancestry_acquisition_distinguishes_missing_history_from_nonancestor() {
    use super::git_probe::ensure_ancestor;
    use crate::error::AppErrorSource;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    planning::init_repo(root);
    let base = planning::head(root);
    let middle = planning::commit_file(root, "tracked.txt", b"middle\n");
    let head = planning::commit_file(root, "tracked.txt", b"head\n");
    let attempt = AttemptId::new("ANCESTRY").unwrap();

    ensure_ancestor(root, &base, &head, &attempt).unwrap();
    let nonancestor = ensure_ancestor(root, &head, &base, &attempt).unwrap_err();
    assert_eq!(nonancestor.domain.code, AttemptErrorCodeV1::StaleBase);
    assert_eq!(
        nonancestor.domain.object,
        Some(AttemptObjectKeyV1::Workspace(Some(attempt.clone())))
    );
    assert!(nonancestor.cause.is_none());

    // Keep both query endpoints; remove only the commit connecting them.
    // Fixed graph roles force an incomplete walk, independent of OID sorting.
    let oid = middle.as_str();
    fs::remove_file(root.join(".git/objects").join(&oid[..2]).join(&oid[2..])).unwrap();
    for commit in [&base, &head] {
        assert_eq!(
            planning::git_text(root, &["cat-file", "-t", commit.as_str()]),
            "commit"
        );
    }
    let failure: AppError = ensure_ancestor(root, &base, &head, &attempt)
        .unwrap_err()
        .into();
    let cause = failure
        .cause()
        .expect("missing intermediate history must retain its Git diagnostic");
    assert_eq!(cause.source_kind(), AppErrorSource::Git);
    assert_eq!(cause.code(), "command_failed");
    assert!(
        cause.object()["exit_code"]
            .as_i64()
            .is_some_and(|code| code != 0)
    );
    assert!(cause.detail().contains(oid), "{failure}");
    assert_eq!(cause.stage(), Some("attempt_git_command"));
}
