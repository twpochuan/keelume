use super::*;
use std::fs;

#[test]
fn historical_method_requires_original_pins_before_inspecting_the_installation() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("keelume");
    fs::write(&path, b"unrelated executable").unwrap();
    let error = read_packaged_method(&path, None).err().unwrap();
    assert_eq!(error.code(), "invalid_request");
    let error = read_packaged_method(&path, Some(("exe", "method", "operations")))
        .err().unwrap();
    assert_eq!(error.code(), "installation_conflict");
    assert_eq!(fs::read(&path).unwrap(), b"unrelated executable");
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
}
