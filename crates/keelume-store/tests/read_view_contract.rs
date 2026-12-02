mod common;

use keelume_store::{Store, StoreErrorCode, StoreRoot};

#[test]
fn canonical_content_requires_complete_same_authority_prefix_and_referenced_exact_bytes() {
    use keelume_model::{CanonicalAuthorityContentV1 as Content, RepoRelativePath};
    let temp = tempfile::tempdir().unwrap();
    let root = StoreRoot::new(temp.path().to_owned());
    let (store, mut lease) = Store::initialize(
        root.clone(),
        common::project_draft("canonical", "# Canonical\n"),
    )
    .unwrap();
    let artifact = store
        .publish_and_append(
            &mut lease,
            common::project_draft("canonical", "# Canonical\n"),
            common::event_number(1, "project"),
        )
        .unwrap()
        .0
        .artifact_ref()
        .clone();
    let first = std::fs::read(temp.path().join(".keelume/events.jsonl")).unwrap();
    store
        .append_event(&mut lease, common::event_number(2, "next"))
        .unwrap();
    let orphan = store
        .publish_artifact(&mut lease, common::survey_draft(1))
        .unwrap()
        .artifact_ref()
        .clone();
    drop(lease);
    let (reader, acquired) = Store::open_read(root).unwrap();
    let ledger = RepoRelativePath::new(".keelume/events.jsonl").unwrap();
    let current = std::fs::read(temp.path().join(ledger.as_str())).unwrap();
    let first_fact = acquired.canonical_content(&ledger, &first).unwrap();
    assert!(matches!(&first_fact, Content::LedgerPrefix { prefix }
        if prefix.sequence == 1 && prefix.byte_length == first.len() as u64));
    assert_eq!(
        acquired.canonical_content(&ledger, &current),
        acquired.canonical_live_content(&ledger)
    );
    let source = acquired.canonical_source().unwrap();
    assert_eq!(source.head.sequence, 2);
    // Store retains the checked acquisition's spelling; Git/Application own
    // physical root equivalence (including macOS /var and /private/var).
    assert_eq!(
        source.canonical_root.as_str(),
        acquired.prefix().canonical_root().to_str().unwrap()
    );
    assert!(
        acquired
            .canonical_content(&ledger, &first[..first.len() - 1])
            .is_none()
    );
    let mut rewritten = first.clone();
    rewritten[0] = b' ';
    assert!(acquired.canonical_content(&ledger, &rewritten).is_none());
    let mut extra = current.clone();
    extra.extend_from_slice(b"{}\n");
    assert!(acquired.canonical_content(&ledger, &extra).is_none());
    let path = RepoRelativePath::new(&artifact.path).unwrap();
    let original = std::fs::read(temp.path().join(path.as_str())).unwrap();
    assert_eq!(
        acquired.canonical_content(&path, &original),
        acquired.canonical_live_content(&path)
    );
    assert!(matches!(
        acquired.canonical_content(&path, &original),
        Some(Content::ImmutableArtifact { .. })
    ));
    let mut altered = original.clone();
    altered.push(b'\n');
    assert!(acquired.canonical_content(&path, &altered).is_none());
    for nonmember in [
        &orphan.path,
        ".keelume/.gitignore",
        "other/.keelume/events.jsonl",
    ] {
        let path = RepoRelativePath::new(nonmember).unwrap();
        assert!(acquired.canonical_content(&path, &original).is_none());
        assert!(acquired.canonical_live_content(&path).is_none());
    }
    // Non-Project metadata drift returns false without invalidating the
    // complete Project identity. Owned facts remain immutable in either case.
    let orphan_path = temp.path().join(&orphan.path);
    let mut changed_orphan = std::fs::read(&orphan_path).unwrap();
    changed_orphan.push(b'\n');
    std::fs::write(&orphan_path, changed_orphan).unwrap();
    assert!(!reader.read_is_current(&acquired).unwrap());

    // Project drift invalidates this Store binding, not just its source cut.
    std::fs::write(temp.path().join(&artifact.path), &altered).unwrap();
    assert_eq!(
        reader.read_is_current(&acquired).unwrap_err().code,
        StoreErrorCode::ReadSourceChanged
    );
    assert_eq!(
        acquired.canonical_content(&ledger, &first),
        Some(first_fact)
    );
    assert!(acquired.canonical_content(&path, &original).is_some());
}

#[test]
fn owned_cache_facts_are_exact_root_bound_and_read_only() {
    use keelume_model::{OwnedDerivedCacheMemberV1 as M, RepoRelativePath};
    let temp = tempfile::tempdir().unwrap();
    let canonical = std::fs::canonicalize(temp.path()).unwrap();
    let (store, _lease) = Store::initialize(
        StoreRoot::new(temp.path().to_owned()),
        common::initial_project(),
    )
    .unwrap();
    let mut members = vec![
        M::Index,
        M::CurrentCheckpoint,
        M::CurrentDelta,
        M::CurrentManifest,
        M::HistoryManifest,
        M::OperationsManifest,
    ];
    for bucket in 0..=255 {
        members.extend([
            M::HistoryBucket(bucket),
            M::HistorySummaryBucket(bucket),
            M::HistoryArtifactBucket(bucket),
            M::OperationsBucket(bucket),
            M::OperationsSummaryBucket(bucket),
            M::OperationsArtifactBucket(bucket),
        ]);
    }
    let paths: Vec<_> = members
        .iter()
        .map(|m| RepoRelativePath::new(m.canonical_relative_path()).unwrap())
        .collect();
    let project_bytes = std::fs::metadata(canonical.join(".keelume/project.md"))
        .unwrap()
        .len();
    let probe =
        keelume_store::fsops::StoreIoProbe::start(&canonical.join(".keelume/.runtime")).unwrap();
    let observed = store
        .owned_cache_observations(&canonical, &canonical, &paths)
        .unwrap();
    assert_eq!(observed.len(), members.len());
    for (path, member) in paths.iter().zip(members) {
        assert_eq!(observed[path].member, member);
        assert_eq!(
            observed[path].locator.as_str(),
            canonical.join(path.as_str()).to_str().unwrap()
        );
    }
    let work = probe.snapshot();
    assert!(work.metadata_calls > 0 && work.directory_reads > 0);
    assert_eq!(
        work,
        keelume_store::fsops::StoreIoWork {
            // Shallow layout checks are observed separately from content I/O;
            // this witness establishes no cache reads/writes, not a cost quota.
            metadata_calls: work.metadata_calls,
            directory_reads: work.directory_reads,
            directory_entries: work.directory_entries,
            completed_reads: 2,
            completed_read_bytes: project_bytes * 2,
            ..Default::default()
        },
        "before/after Project bytes plus measured layout work; no cache payload/range reads or writes"
    );
    drop(probe);
    // Layout facts can describe an absent slot; they do not prove physical
    // safety, integrity, or the producer of bytes later placed there.
    assert!(
        !canonical
            .join(M::CurrentCheckpoint.canonical_relative_path())
            .exists()
    );
    let unknown: Vec<_> = [
        ".keelume/events.jsonl",
        ".keelume/.runtime/writer.lock",
        ".keelume/.runtime/codex/lease.json",
        ".keelume/.runtime/current-v1/manifest.json.tmp",
        ".keelume/.runtime/history-v1/FF.jsonl",
        ".keelume/.runtime/history-v1/100.jsonl",
        ".keelume/.runtime/history-v1/summary-00.jsonl/extra",
        ".keelume/.runtime/operations-v2/FF.jsonl",
        ".keelume/.runtime/operations-v2/f.jsonl",
        ".keelume/.runtime/operations-v2/100.jsonl",
        ".keelume/.runtime/operations-v2/+f.jsonl",
        ".keelume/.runtime/operations-v2/0g.jsonl",
        ".keelume/.runtime/operations-v2/summary-FF.jsonl",
        ".keelume/.runtime/operations-v2/artifact-00.jsonl.tmp",
        ".keelume/.runtime/operations-v2/summary-00.jsonl/extra",
        ".keelume/.runtime/operations-v2/nested/00.jsonl",
        ".keelume/.runtime/operations-v2/manifest.json.lock",
        ".keelume/.runtime/operations-v2/Manifest.json",
        ".keelume/.runtime/operations-v2/barrier.json",
        ".keelume/.runtime/operations-v2/bundle.json",
        ".keelume/.runtime/operations-v2/staging/00.jsonl",
        ".keelume/current-v2/pointer.json",
        ".keelume/current-v2/base-1-candidate.json",
        ".runtime/index.json",
    ]
    .into_iter()
    .map(|p| RepoRelativePath::new(p).unwrap())
    .collect();
    assert!(
        store
            .owned_cache_observations(&canonical, &canonical, &unknown)
            .unwrap()
            .is_empty()
    );
    let foreign = tempfile::tempdir().unwrap();
    let (other, _other_lease) = Store::initialize(
        StoreRoot::new(foreign.path().to_owned()),
        common::initial_project(),
    )
    .unwrap();
    assert!(
        store
            .owned_cache_observations(&canonical, foreign.path(), &paths)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store
            .owned_cache_observations(other.root().as_path(), &canonical, &paths)
            .unwrap_err()
            .code,
        StoreErrorCode::ReadSourceChanged
    );
    // A root alias is the same authority, not a different lexical spelling.
    let alias = foreign.path().join("canonical-alias");
    std::os::unix::fs::symlink(&canonical, &alias).unwrap();
    assert_eq!(
        store
            .owned_cache_observations(&alias, &alias, &paths)
            .unwrap()
            .len(),
        paths.len()
    );
    std::fs::rename(
        canonical.join(".keelume"),
        canonical.join("original-authority"),
    )
    .unwrap();
    std::fs::create_dir(canonical.join(".keelume")).unwrap();
    assert_eq!(
        store
            .owned_cache_observations(&canonical, &canonical, &paths)
            .unwrap_err()
            .code,
        StoreErrorCode::ReadSourceChanged
    );
}

#[test]
fn owned_read_is_immutable_exact_and_cache_independent() {
    let temp = tempfile::tempdir().unwrap();
    let root = StoreRoot::new(temp.path().to_owned());
    let (writer, mut lease) =
        Store::initialize(root.clone(), common::project_draft("read", "# Read\n")).unwrap();
    let reference = writer
        .publish_and_append(
            &mut lease,
            common::project_draft("read", "# Read\n"),
            common::event_number(1, "project"),
        )
        .unwrap()
        .0
        .artifact_ref()
        .clone();
    let mut repeated = common::event_number(2, "again");
    repeated.artifacts.push(reference.clone());
    writer.append_event(&mut lease, repeated).unwrap();
    let orphan = writer
        .publish_artifact(&mut lease, common::survey_draft(1))
        .unwrap()
        .artifact_ref()
        .clone();
    drop(lease);
    let cache = temp.path().join(".keelume/.runtime/index.json");
    for bad_cache in [None, Some(b"corrupt cache".as_slice())] {
        match bad_cache {
            Some(bytes) => std::fs::write(&cache, bytes).unwrap(),
            None => std::fs::remove_file(&cache).unwrap(),
        }
        let (reader, acquired) = Store::open_read(root.clone()).unwrap();
        assert_eq!(acquired.snapshot().last_sequence, 2);
        assert_eq!(acquired.snapshot().orphan_artifacts, vec![orphan.clone()]);
        assert_eq!(acquired.artifact(&reference).unwrap().reference, reference);
        assert_eq!(
            acquired.artifact(&orphan).unwrap_err().code,
            StoreErrorCode::MissingOrCorruptArtifact
        );
        let mut wrong = reference.clone();
        wrong.raw_digest =
            keelume_model::Sha256Digest::new(format!("sha256:{}", "0".repeat(64))).unwrap();
        assert!(acquired.artifact(&wrong).is_err());
        assert!(reader.read_is_current(&acquired).unwrap());
        match bad_cache {
            Some(bytes) => assert_eq!(std::fs::read(&cache).unwrap(), bytes),
            None => assert!(!cache.exists()),
        }
    }
    let (reader, acquired) = Store::open_read(root.clone()).unwrap();
    let mut lease = writer.acquire_writer().unwrap();
    let mut suffix = common::event_number(3, "suffix");
    suffix.artifacts.push(orphan.clone());
    writer.append_event(&mut lease, suffix).unwrap();
    drop(lease);
    assert!(!reader.read_is_current(&acquired).unwrap());
    let fresh = reader.acquire_read().unwrap();
    assert!(fresh.contains_prefix(acquired.prefix()));
    assert_eq!(acquired.snapshot().last_sequence, 2);
    assert_eq!(fresh.snapshot().last_sequence, 3);
    // A deleted ordinary referenced declaration must still reach the original
    // event error and offset, independently of the earlier Project guard.
    let survey_path = temp.path().join(&orphan.path);
    let survey_bytes = std::fs::read(&survey_path).unwrap();
    std::fs::remove_file(&survey_path).unwrap();
    assert_eq!(fresh.artifact(&orphan).unwrap().markdown_body, "# Survey\n");
    let before_refusal = common::tree_manifest(temp.path());
    let error = reader.acquire_read().unwrap_err();
    assert_eq!(error.code, StoreErrorCode::MissingOrCorruptArtifact);
    assert_eq!(error.offset, Some(acquired.prefix().byte_boundary()));
    assert_eq!(common::tree_manifest(temp.path()), before_refusal);
    std::fs::write(survey_path, survey_bytes).unwrap();

    // Access acquired Project after its backing file disappears: no hidden I/O.
    std::fs::remove_file(temp.path().join(&reference.path)).unwrap();
    for _ in 0..4 {
        assert_eq!(
            acquired.artifact(&reference).unwrap().markdown_body,
            "# Read\n"
        );
    }
    assert_eq!(
        reader.acquire_read().unwrap_err().code,
        StoreErrorCode::ReadSourceChanged
    );
}

#[test]
fn orphan_corruption_and_partial_tail_keep_original_errors() {
    use std::io::Write;
    let temp = tempfile::tempdir().unwrap();
    let root = StoreRoot::new(temp.path().to_owned());
    let (store, mut lease) = Store::initialize(root.clone(), common::initial_project()).unwrap();
    let orphan = store
        .publish_artifact(&mut lease, common::survey_draft(1))
        .unwrap()
        .artifact_ref()
        .clone();
    drop(lease);
    let path = temp.path().join(&orphan.path);
    let original = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"bad orphan").unwrap();
    let old = Store::open(root.clone()).unwrap_err();
    let new = Store::open_read(root.clone()).unwrap_err();
    assert_eq!(
        (new.code, new.path, new.offset, new.detail),
        (old.code, old.path, old.offset, old.detail)
    );
    std::fs::write(&path, original).unwrap();
    std::fs::OpenOptions::new()
        .append(true)
        .open(temp.path().join(".keelume/events.jsonl"))
        .unwrap()
        .write_all(b"{")
        .unwrap();
    // Recovery diagnostics must still be able to open this partial ledger.
    let ordinary = Store::open(root.clone()).unwrap();
    let old = ordinary.replay_authority().unwrap_err();
    let new = Store::open_read(root).unwrap_err();
    assert_eq!(
        (new.code, new.path, new.offset, new.detail),
        (old.code, old.path, old.offset, old.detail)
    );
}
