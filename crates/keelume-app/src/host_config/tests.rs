use serde_json::json;
use std::fs;

#[test]
fn pinned_method_original_survives_replacement_and_reports_a_missing_source() {
    use crate::test_support::planning::{commit_file, init_repo};

    let temp = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(temp.path()).unwrap();
    let repository = home.join("method-source");
    init_repo(&repository);
    let named = "Review-◇ * method.md";
    let original = "first fixed original\n";
    let first = commit_file(&repository, named, original.as_bytes());
    let request = json!({
        "protocol": "keelume/1", "schema_version": 2, "view": "assessment_method_original",
        "method": {"kind":"git", "repository":repository, "commit":first, "version":"one", "files":[named]}
    });
    let read = || {
        crate::project::config_show_request(None, &serde_json::to_vec(&request).unwrap())
            .unwrap()
            .as_json()
            .clone()
    };

    commit_file(&repository, named, b"replacement original\n");
    fs::write(repository.join(named), b"unselected worktree text\n").unwrap();
    let pinned = read();
    assert_eq!(pinned["status"], "original");
    assert_eq!(pinned["documents"][0]["text"], original);
    assert_eq!(pinned["choice"], request["method"]);

    fs::rename(&repository, home.join("parked-method-original")).unwrap();
    let absent = read();
    assert_eq!(absent["status"], "unavailable");
    assert_eq!(absent["choice"], request["method"]);
    assert!(absent.get("documents").is_none());
}
