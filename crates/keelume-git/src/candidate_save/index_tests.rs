use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

use keelume_model::candidate_save::{SaveIndexChangeV1, SaveObjectFormatV1, SaveTreeEntryV1};

use super::SaveIndexImageV1;
use crate::candidate_save::{error::SaveGitError, hash::checksum};

fn git(root: &Path, args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
        ])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for name in [
        "GIT_DIR",
        "GIT_COMMON_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    ] {
        command.env_remove(name);
    }
    let mut child = command.spawn().unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn fixture(format: SaveObjectFormatV1) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let object_format = match format {
        SaveObjectFormatV1::Sha1 => "--object-format=sha1",
        SaveObjectFormatV1::Sha256 => "--object-format=sha256",
    };
    git(
        dir.path(),
        &["init", "-q", "-b", "main", object_format],
        b"",
    );
    fs::create_dir(dir.path().join("shared-prefix")).unwrap();
    fs::write(dir.path().join("shared-prefix/a-saved"), b"saved before\n").unwrap();
    fs::write(
        dir.path().join("shared-prefix/b-unrelated"),
        b"unrelated staged\n",
    )
    .unwrap();
    git(dir.path(), &["add", "--", "shared-prefix"], b"");
    dir
}

fn image(root: &Path, format: SaveObjectFormatV1) -> SaveIndexImageV1 {
    SaveIndexImageV1::from_bytes(format, &fs::read(root.join(".git/index")).unwrap()).unwrap()
}

fn rechecksum(format: SaveObjectFormatV1, raw: &mut Vec<u8>) {
    raw.truncate(raw.len() - format.oid_bytes());
    raw.extend(checksum(format, raw));
}

#[test]
fn git_v2_v3_v4_and_sha256_decode_and_validate_actual_postimages() {
    // Three supported representations plus one real 32-byte repository, not
    // a version/platform Cartesian product or a hand-encoded positive fixture.
    for (format, version) in [
        (SaveObjectFormatV1::Sha1, 2),
        (SaveObjectFormatV1::Sha1, 3),
        (SaveObjectFormatV1::Sha1, 4),
        (SaveObjectFormatV1::Sha256, 4),
    ] {
        let dir = fixture(format);
        let root = dir.path();
        if version >= 3 {
            git(
                root,
                &[
                    "update-index",
                    "--skip-worktree",
                    "--",
                    "shared-prefix/b-unrelated",
                ],
                b"",
            );
            git(
                root,
                &[
                    "update-index",
                    "--assume-unchanged",
                    "--",
                    "shared-prefix/b-unrelated",
                ],
                b"",
            );
            fs::write(root.join("intent-only"), b"intent\n").unwrap();
            git(root, &["add", "-N", "--", "intent-only"], b"");
        }
        git(
            root,
            &["update-index", &format!("--index-version={version}")],
            b"",
        );
        let before = image(root, format);
        assert_eq!(before.version(), version);
        assert_eq!(before.projection().object_format, format);
        assert!(
            before
                .projection()
                .entries
                .iter()
                .all(|entry| entry.object_id.len() == format.oid_bytes())
        );
        let delta = vec![SaveIndexChangeV1 {
            path: b"shared-prefix/a-saved".to_vec(),
            after: None,
        }];
        let zero = "0".repeat(format.oid_bytes() * 2);
        git(
            root,
            &["update-index", "-z", "--index-info"],
            format!("0 {zero}\tshared-prefix/a-saved\0").as_bytes(),
        );
        let after = image(root, format);
        before.check_postimage(&after, &delta).unwrap();
        if version >= 3 {
            let unrelated = after
                .projection()
                .entries
                .iter()
                .find(|entry| entry.path == b"shared-prefix/b-unrelated")
                .unwrap();
            assert!(unrelated.assume_valid && unrelated.skip_worktree);
            assert!(
                after
                    .projection()
                    .entries
                    .iter()
                    .any(|entry| entry.intent_to_add)
            );
        }
        let mut corrupt = before.raw_bytes().to_vec();
        corrupt[20] ^= 1;
        assert!(matches!(
            SaveIndexImageV1::from_bytes(format, &corrupt),
            Err(SaveGitError::InvalidIndex(_))
        ));
    }
}

#[test]
fn stat_is_not_semantic_but_git_must_preserve_unaffected_decoded_fields() {
    let format = SaveObjectFormatV1::Sha1;
    let dir = fixture(format);
    let before = image(dir.path(), format);
    let mut refreshed = before.raw_bytes().to_vec();
    // ctime differs: a valid semantic comparator must tolerate it when the
    // next operation acquires the now-current index under its own lock.
    refreshed[15] ^= 1;
    rechecksum(format, &mut refreshed);
    let after = SaveIndexImageV1::from_bytes(format, &refreshed).unwrap();
    assert_eq!(before.projection(), after.projection());
    assert_ne!(before.raw_bytes(), after.raw_bytes());
    // The same change is not allowed as an unexplained side effect of applying
    // an empty delta to a particular locked copy.
    assert!(matches!(
        before.check_postimage(&after, &[]),
        Err(SaveGitError::IndexChanged(_))
    ));
}

#[test]
fn resolve_undo_survives_a_saved_path_update() {
    let format = SaveObjectFormatV1::Sha1;
    let dir = fixture(format);
    let root = dir.path();
    let before_conflict = image(root, format);
    let left = &before_conflict.projection().entries[0].object_id;
    let right = &before_conflict.projection().entries[1].object_id;
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let rows = format!(
        "0 {}\tshared-prefix/a-saved\n100644 {} 1\tshared-prefix/a-saved\n100644 {} 2\tshared-prefix/a-saved\n100644 {} 3\tshared-prefix/a-saved\n",
        "0".repeat(40),
        hex(left),
        hex(left),
        hex(right)
    );
    git(root, &["update-index", "--index-info"], rows.as_bytes());
    let unmerged = fs::read(root.join(".git/index")).unwrap();
    assert!(matches!(
        SaveIndexImageV1::from_bytes(format, &unmerged),
        Err(SaveGitError::UnsupportedIndex(_))
    ));
    git(root, &["add", "--", "shared-prefix/a-saved"], b"");
    let before = image(root, format);
    assert!(!before.projection().resolve_undo.is_empty());
    let delta = vec![SaveIndexChangeV1 {
        path: b"shared-prefix/a-saved".to_vec(),
        after: Some(SaveTreeEntryV1 {
            mode: 0o100755,
            object_id: right.clone(),
        }),
    }];
    git(
        root,
        &["update-index", "--index-info"],
        format!("100755 {}\tshared-prefix/a-saved\n", hex(right)).as_bytes(),
    );
    let after = image(root, format);
    before.check_postimage(&after, &delta).unwrap();
    assert_eq!(
        before.projection().resolve_undo,
        after.projection().resolve_undo
    );
}

#[test]
fn unknown_flags_extensions_and_malformed_originals_refuse() {
    let format = SaveObjectFormatV1::Sha1;
    let dir = fixture(format);
    let good = image(dir.path(), format);
    let mut count = good.raw_bytes().to_vec();
    count[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    rechecksum(format, &mut count);
    assert!(SaveIndexImageV1::from_bytes(format, &count).is_err());
    for signature in [b"ZZZZ", b"link", b"sdir"] {
        let mut raw = good.raw_bytes()[..good.raw_bytes().len() - 20].to_vec();
        raw.extend(signature);
        raw.extend(0u32.to_be_bytes());
        raw.extend(checksum(format, &raw));
        assert!(matches!(
            SaveIndexImageV1::from_bytes(format, &raw),
            Err(SaveGitError::UnsupportedIndex(_))
        ));
    }
    git(
        dir.path(),
        &[
            "update-index",
            "--skip-worktree",
            "--",
            "shared-prefix/a-saved",
        ],
        b"",
    );
    let flags = image(dir.path(), format);
    assert!(matches!(
        flags.project_delta(&[SaveIndexChangeV1 {
            path: b"shared-prefix/a-saved".to_vec(),
            after: None
        }]),
        Err(SaveGitError::UnsupportedIndex(_))
    ));
    let mut unknown = flags.raw_bytes().to_vec();
    // First entry has an extended word at header + stat + SHA-1 + flags.
    unknown[75] |= 1;
    rechecksum(format, &mut unknown);
    assert!(matches!(
        SaveIndexImageV1::from_bytes(format, &unknown),
        Err(SaveGitError::UnsupportedIndex(_))
    ));
    for cut in [0, 11, 31, good.raw_bytes().len() - 1] {
        assert!(SaveIndexImageV1::from_bytes(format, &good.raw_bytes()[..cut]).is_err());
    }
}
