mod common {

    use std::{
        fs,
        path::Path,
        process::{Command, Output},
    };

    use keelume_git::{ProjectLocator, WorkspaceRequest};
    use keelume_model::{GitCommitId, ProjectId};

    pub fn init_repo(root: &Path) {
        fs::create_dir_all(root).unwrap();
        git(root, &["init", "-q", "-b", "main"]);
        git(root, &["config", "user.name", "CPB Test"]);
        git(
            root,
            &["config", "user.email", "keelume-test@example.invalid"],
        );
        fs::write(root.join("tracked.txt"), b"initial\n").unwrap();
        commit_all(root, "initial");
    }

    pub fn commit_all(root: &Path, message: &str) -> GitCommitId {
        git(root, &["add", "-A"]);
        git(root, &["commit", "-q", "-m", message]);
        head(root)
    }

    pub fn head(root: &Path) -> GitCommitId {
        GitCommitId::new(git_text(root, &["rev-parse", "HEAD"])).unwrap()
    }

    pub fn request(canonical: &Path, implementation: &Path, base: GitCommitId) -> WorkspaceRequest {
        WorkspaceRequest {
            locator: ProjectLocator {
                project_id: ProjectId::new("CPBN").unwrap(),
                canonical_root: canonical.to_owned(),
            },
            implementation_root: implementation.to_owned(),
            base_commit: base,
        }
    }

    pub fn git(root: &Path, arguments: &[&str]) {
        let output = git_output(root, arguments);
        assert!(
            output.status.success(),
            "git {arguments:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    pub fn git_text(root: &Path, arguments: &[&str]) -> String {
        let output = git_output(root, arguments);
        assert!(
            output.status.success(),
            "git {arguments:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .unwrap()
            .trim_end()
            .to_owned()
    }

    pub fn git_output(root: &Path, arguments: &[&str]) -> Output {
        Command::new("git")
            .arg("-C")
            .arg(root)
            .args(arguments)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("LC_ALL", "C")
            .output()
            .unwrap()
    }
}

use std::{fs, os::unix::fs::symlink};

use keelume_engine::attempt::path_policy::AttemptPathPolicyV1 as PathPolicy;
use keelume_git::{GitAuthorityErrorCode, RevalidationMode, WorkspaceAuthority};
use keelume_model::RepoRelativePath;
use keelume_model::path::{IgnoredPolicy, PathClass, PathIntent, PathRule};

#[test]
fn material_delivery_path_authority_keeps_scope_and_write_boundaries() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("materials");
    common::init_repo(&root);
    fs::write(
        root.join(".gitignore"),
        b"/.keelume/materials/drafts/forced.md\n",
    )
    .unwrap();
    common::commit_all(&root, "fixture ignore selection");
    let names = [
        ".keelume/materials/drafts/note.md",
        ".keelume/materials/work/current.md",
        ".keelume/materials/reports/report-1.md",
        ".keelume/materials/preferences.toml",
        ".keelume/materials/evidence/controlled/result.json",
    ];
    for name in names {
        let target = root.join(name);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(target, b"material source\n").unwrap();
    }
    let authority =
        WorkspaceAuthority::bind(common::request(&root, &root, common::head(&root))).unwrap();
    let universe = authority
        .scan_path_universe(RevalidationMode::PinnedHead)
        .unwrap();
    let allowed = PathPolicy {
        allowed: names.iter().map(|name| PathRule::Exact(rp(name))).collect(),
        protected: vec![],
        ignored: IgnoredPolicy::Deny,
    };
    for name in names {
        let (class, observation) = super::path_io::observe_delivery_path(
            &authority,
            &universe,
            rp(name),
            PathIntent::ModifyExisting,
            &allowed,
        )
        .unwrap();
        assert_eq!(class, PathClass::Untracked);
        assert_eq!(observation.path, rp(name));
        assert_code(
            &authority,
            &universe,
            name,
            PathIntent::ModifyExisting,
            &allowed,
            GitAuthorityErrorCode::ProtectedPath,
        );
    }
    let outside = super::path_io::observe_delivery_path(
        &authority,
        &universe,
        rp(".keelume/materials/work/other.md"),
        PathIntent::CreateOrReplace,
        &allowed,
    )
    .unwrap_err();
    assert_eq!(outside.code, GitAuthorityErrorCode::OutsideAllowedScope);
    let broad = PathPolicy {
        allowed: vec![PathRule::Tree(rp(".keelume"))],
        protected: vec![],
        ignored: IgnoredPolicy::Deny,
    };
    for name in [
        ".keelume/events.jsonl",
        ".keelume/materials/operations/text-1/owner.json",
        ".keelume/materials/operations/text-1/result",
        ".keelume/materials/unknown/file",
        ".keelume/materials/drafts/.gitignore",
        ".keelume/materials/work/.git/config",
    ] {
        assert_eq!(
            super::path_io::observe_delivery_path(
                &authority,
                &universe,
                rp(name),
                PathIntent::CreateOrReplace,
                &broad,
            )
            .unwrap_err()
            .code,
            GitAuthorityErrorCode::ProtectedPath
        );
    }

    let reserved = rp(".keelume/materials/drafts/.GITIGNORE");
    let case = keelume_git::observe_reserved_name_case(authority.implementation_root(), &reserved)
        .unwrap();
    let result = super::path_io::observe_delivery_path(
        &authority,
        &universe,
        reserved.clone(),
        PathIntent::CreateOrReplace,
        &broad,
    );
    if case.fact() == keelume_model::materials::MaterialReservedNameCaseV1::Sensitive {
        assert_eq!(result.unwrap().0, PathClass::Prospective);
    } else {
        assert_eq!(
            result.unwrap_err().code,
            GitAuthorityErrorCode::ProtectedPath
        );
    }
    assert!(!root.join(reserved.as_str()).exists());
    let protected = PathPolicy {
        allowed: broad.allowed.clone(),
        protected: vec![PathRule::Tree(rp(".keelume/materials/work"))],
        ignored: IgnoredPolicy::Deny,
    };
    assert_eq!(
        super::path_io::observe_delivery_path(
            &authority,
            &universe,
            rp(names[1]),
            PathIntent::ModifyExisting,
            &protected,
        )
        .unwrap_err()
        .code,
        GitAuthorityErrorCode::ProtectedPath
    );

    let forced = ".keelume/materials/drafts/forced.md";
    fs::write(root.join(forced), b"force-added source\n").unwrap();
    let ignored = authority
        .scan_path_universe(RevalidationMode::PinnedHead)
        .unwrap();
    assert_eq!(
        super::path_io::observe_delivery_path(
            &authority,
            &ignored,
            rp(forced),
            PathIntent::ModifyExisting,
            &broad,
        )
        .unwrap_err()
        .code,
        GitAuthorityErrorCode::IgnoredPath
    );
    common::git(&root, &["add", "-f", "--", forced]);
    let tracked = authority
        .scan_path_universe(RevalidationMode::PinnedHead)
        .unwrap();
    assert_eq!(
        super::path_io::observe_delivery_path(
            &authority,
            &tracked,
            rp(forced),
            PathIntent::ModifyExisting,
            &broad,
        )
        .unwrap()
        .0,
        PathClass::Tracked
    );

    // One physical witness distinguishes a real reserved-name alias from a
    // prospective Unicode name. Admission is observed after both names vanish.
    use std::os::unix::fs::MetadataExt;
    let exact_control = root.join(".keelume/materials/drafts/.gitattributes");
    let unicode_control = rp(".keelume/materials/drafts/.gitattributeſ");
    fs::write(&exact_control, b"").unwrap();
    let original = fs::symlink_metadata(&exact_control).unwrap();
    let control_alias = fs::symlink_metadata(root.join(unicode_control.as_str()))
        .ok()
        .is_some_and(|value| value.dev() == original.dev() && value.ino() == original.ino());
    fs::remove_file(&exact_control).unwrap();
    assert!(!exact_control.exists());
    assert!(!root.join(unicode_control.as_str()).exists());
    let prospective_case =
        keelume_git::observe_reserved_name_case(authority.implementation_root(), &unicode_control)
            .unwrap();
    let engine_allowed = keelume_engine::materials::require_non_git_control_path(
        &unicode_control,
        prospective_case.fact(),
    )
    .is_ok();
    let delivery_allowed = super::path_io::observe_delivery_path(
        &authority,
        &tracked,
        unicode_control,
        PathIntent::CreateOrReplace,
        &broad,
    )
    .is_ok();
    let ordinary = rp(".keelume/materials/drafts/.note-◇");
    assert_eq!(
        super::path_io::observe_delivery_path(
            &authority,
            &tracked,
            ordinary.clone(),
            PathIntent::CreateOrReplace,
            &broad,
        )
        .unwrap()
        .0,
        PathClass::Prospective
    );
    assert!(!root.join(ordinary.as_str()).exists());
    eprintln!(
        "reserved Unicode witness existing_alias={control_alias} prospective_fact={:?} engine_allowed={engine_allowed} delivery_allowed={delivery_allowed}",
        prospective_case.fact()
    );
    assert!(
        !control_alias || (!engine_allowed && !delivery_allowed),
        "same-inode reserved Unicode name remained prospectively admissible after removal; fact={:?} engine_allowed={engine_allowed} delivery_allowed={delivery_allowed}",
        prospective_case.fact(),
    );
}

#[test]
fn path_authority_contract() {
    let temp = tempfile::tempdir().unwrap();
    let child = temp.path().join("child");
    common::init_repo(&child);
    let root = temp.path().join("repo");
    common::init_repo(&root);
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/lib.rs"), b"pub fn value() {}\n").unwrap();
    fs::write(root.join("deleted.txt"), b"delete after commit\n").unwrap();
    fs::write(root.join("tracked.tmp"), b"tracked despite ignore\n").unwrap();
    fs::write(
        root.join(".gitignore"),
        b".DS_Store\n*.ignored\n*.tmp\nbuild/\n",
    )
    .unwrap();
    common::git(&root, &["add", ".gitignore", "src/lib.rs", "deleted.txt"]);
    common::git(&root, &["add", "-f", "tracked.tmp"]);
    common::git(
        &root,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            child.to_str().unwrap(),
            "vendor/sub",
        ],
    );
    common::commit_all(&root, "path fixture");

    fs::remove_file(root.join("deleted.txt")).unwrap();
    fs::write(root.join("src/new.rs"), b"untracked\n").unwrap();
    fs::write(root.join(".DS_Store"), b"metadata\n").unwrap();
    fs::write(root.join("secret.ignored"), b"ignored\n").unwrap();
    fs::write(root.join("drift.bin"), b"becomes ignored later\n").unwrap();

    let authority =
        WorkspaceAuthority::bind(common::request(&root, &root, common::head(&root))).unwrap();
    let universe = authority
        .scan_path_universe(RevalidationMode::PinnedHead)
        .unwrap();
    assert!(universe.tracked().contains_key(&rp("src/lib.rs")));
    assert!(universe.tracked().contains_key(&rp("deleted.txt")));
    assert!(universe.tracked().contains_key(&rp("tracked.tmp")));
    assert!(universe.untracked().contains(&rp("src/new.rs")));
    assert!(universe.untracked().contains(&rp("drift.bin")));
    assert!(universe.ignored().contains(&rp(".DS_Store")));
    assert!(universe.ignored().contains(&rp("secret.ignored")));
    assert!(universe.gitlinks().contains(&rp("vendor/sub")));

    let deny = broad_policy(IgnoredPolicy::Deny);
    assert_eq!(
        super::path_io::authorize_path(
            &authority,
            &universe,
            rp("src/lib.rs"),
            PathIntent::ModifyExisting,
            &deny,
        )
        .unwrap(),
        PathClass::Tracked
    );
    assert_eq!(
        super::path_io::authorize_path(
            &authority,
            &universe,
            rp("tracked.tmp"),
            PathIntent::ModifyExisting,
            &deny,
        )
        .unwrap(),
        PathClass::Tracked,
        "tracked paths must not be reclassified by check-ignore --no-index"
    );
    assert_eq!(
        super::path_io::authorize_path(
            &authority,
            &universe,
            rp("src/new.rs"),
            PathIntent::ModifyExisting,
            &deny,
        )
        .unwrap(),
        PathClass::Untracked
    );
    assert_code(
        &authority,
        &universe,
        ".DS_Store",
        PathIntent::ModifyExisting,
        &deny,
        GitAuthorityErrorCode::IgnoredPath,
    );
    let allow = broad_policy(IgnoredPolicy::Allow);
    assert_eq!(
        super::path_io::authorize_path(
            &authority,
            &universe,
            rp(".DS_Store"),
            PathIntent::ModifyExisting,
            &allow,
        )
        .unwrap(),
        PathClass::Ignored
    );
    assert_eq!(
        super::path_io::authorize_path(
            &authority,
            &universe,
            rp("src/generated.rs"),
            PathIntent::CreateOrReplace,
            &deny,
        )
        .unwrap(),
        PathClass::Prospective
    );
    assert_eq!(
        super::path_io::authorize_path(
            &authority,
            &universe,
            rp("deleted.txt"),
            PathIntent::CreateOrReplace,
            &deny,
        )
        .unwrap(),
        PathClass::Tracked
    );
    assert_code(
        &authority,
        &universe,
        "deleted.txt",
        PathIntent::ModifyExisting,
        &deny,
        GitAuthorityErrorCode::UnknownPath,
    );

    assert_code(
        &authority,
        &universe,
        ".git/config",
        PathIntent::ModifyExisting,
        &deny,
        GitAuthorityErrorCode::ProtectedPath,
    );
    assert_code(
        &authority,
        &universe,
        ".keelume/project.md",
        PathIntent::CreateOrReplace,
        &deny,
        GitAuthorityErrorCode::ProtectedPath,
    );
    let narrow = PathPolicy {
        allowed: vec![PathRule::Tree(rp("src"))],
        protected: vec![],
        ignored: IgnoredPolicy::Deny,
    };
    assert_code(
        &authority,
        &universe,
        "src-old/file.rs",
        PathIntent::CreateOrReplace,
        &narrow,
        GitAuthorityErrorCode::OutsideAllowedScope,
    );
    let caller_protected = PathPolicy {
        allowed: vec![PathRule::Tree(rp("secrets"))],
        protected: vec![PathRule::Tree(rp("secrets"))],
        ignored: IgnoredPolicy::Deny,
    };
    assert_code(
        &authority,
        &universe,
        "secrets/key.txt",
        PathIntent::CreateOrReplace,
        &caller_protected,
        GitAuthorityErrorCode::ProtectedPath,
    );

    assert_code(
        &authority,
        &universe,
        "build/output.bin",
        PathIntent::CreateOrReplace,
        &deny,
        GitAuthorityErrorCode::IgnoredPath,
    );
    assert_eq!(
        super::path_io::authorize_path(
            &authority,
            &universe,
            rp("build/output.bin"),
            PathIntent::CreateOrReplace,
            &allow,
        )
        .unwrap(),
        PathClass::Prospective
    );

    let mut ignore = fs::read_to_string(root.join(".gitignore")).unwrap();
    ignore.push_str("*.bin\n");
    fs::write(root.join(".gitignore"), ignore).unwrap();
    assert_code(
        &authority,
        &universe,
        "drift.bin",
        PathIntent::ModifyExisting,
        &deny,
        GitAuthorityErrorCode::PathUniverseStale,
    );
    let ignored_rescan = authority
        .scan_path_universe(RevalidationMode::PinnedHead)
        .unwrap();
    assert!(ignored_rescan.ignored().contains(&rp("drift.bin")));
    assert_code(
        &authority,
        &ignored_rescan,
        "drift.bin",
        PathIntent::ModifyExisting,
        &deny,
        GitAuthorityErrorCode::IgnoredPath,
    );

    fs::write(root.join("staged.txt"), b"staged\n").unwrap();
    common::git(&root, &["add", "staged.txt"]);
    assert_code(
        &authority,
        &ignored_rescan,
        "src/lib.rs",
        PathIntent::ModifyExisting,
        &deny,
        GitAuthorityErrorCode::PathUniverseStale,
    );
    let final_universe = authority
        .scan_path_universe(RevalidationMode::PinnedHead)
        .unwrap();
    assert!(final_universe.tracked().contains_key(&rp("staged.txt")));

    fs::create_dir(root.join("CaseDir")).unwrap();
    assert_code(
        &authority,
        &final_universe,
        "casedir/new.txt",
        PathIntent::CreateOrReplace,
        &deny,
        GitAuthorityErrorCode::CaseCollision,
    );
    fs::create_dir(root.join("empty-dir")).unwrap();
    assert_code(
        &authority,
        &final_universe,
        "empty-dir",
        PathIntent::ModifyExisting,
        &deny,
        GitAuthorityErrorCode::UnknownPath,
    );
    symlink("src", root.join("link")).unwrap();
    assert_code(
        &authority,
        &final_universe,
        "link/lib.rs",
        PathIntent::ModifyExisting,
        &deny,
        GitAuthorityErrorCode::SymlinkBoundary,
    );
    let nested = root.join("nested");
    common::init_repo(&nested);
    assert_code(
        &authority,
        &final_universe,
        "nested/tracked.txt",
        PathIntent::ModifyExisting,
        &deny,
        GitAuthorityErrorCode::NestedRepositoryBoundary,
    );
    assert_code(
        &authority,
        &final_universe,
        "vendor/sub/tracked.txt",
        PathIntent::ModifyExisting,
        &deny,
        GitAuthorityErrorCode::GitlinkBoundary,
    );
}

fn rp(value: &str) -> RepoRelativePath {
    RepoRelativePath::new(value).unwrap()
}

fn broad_policy(ignored: IgnoredPolicy) -> PathPolicy {
    PathPolicy {
        allowed: [
            "src", "src-old", ".git", ".keelume", "build", "vendor", "nested", "link", "casedir",
            "secrets",
        ]
        .into_iter()
        .map(|path| PathRule::Tree(rp(path)))
        .chain(
            [
                "tracked.txt",
                "tracked.tmp",
                "deleted.txt",
                ".DS_Store",
                "secret.ignored",
                "drift.bin",
                "empty-dir",
            ]
            .into_iter()
            .map(|path| PathRule::Exact(rp(path))),
        )
        .collect(),
        protected: vec![],
        ignored,
    }
}

fn assert_code(
    authority: &WorkspaceAuthority,
    universe: &keelume_git::PathUniverse,
    path: &str,
    intent: PathIntent,
    policy: &PathPolicy,
    expected: GitAuthorityErrorCode,
) {
    assert_eq!(
        super::path_io::authorize_path(&authority, universe, rp(path), intent, policy)
            .unwrap_err()
            .code,
        expected,
        "unexpected authority result for {path}"
    );
}

#[test]
fn ordinary_git_base_does_not_borrow_a_missing_index_owner_chunk_from_live() {
    use super::git_probe::observe_current_canonical_content;
    use crate::test_support::planning as git;
    use keelume_engine::attempt::workspace::{
        AttemptCanonicalDispositionV1 as D, classify_canonical_path,
    };
    use keelume_git::{ProjectLocator, WorkspaceRequest};
    use keelume_model::CanonicalSegmentedContentV1 as C;
    let root = tempfile::tempdir().unwrap();
    git::git(root.path(), &["init", "-q"]);
    git::git(root.path(), &["config", "user.name", "CPB Test"]);
    git::git(
        root.path(),
        &["config", "user.email", "keelume-test@example.invalid"],
    );
    git::git(
        root.path(),
        &["commit", "--allow-empty", "-q", "-m", "initial"],
    );
    let roots = crate::OpenRequest {
        canonical_root: root.path().to_owned(),
        implementation_root: root.path().to_owned(),
    };
    let request = crate::project_bootstrap::BootstrapRequest::from_json(
        &serde_json::to_vec(&serde_json::json!({
            "protocol": keelume_model::NG_PROTOCOL,
            "schema_version": 2,
            "generation_id": null,
            "operation_epoch": null,
            "operation_id": format!("sha256:{:064x}", 1),
            "project": {"schema_version":1,"id":"P","name":"Stage-local base"},
            "actor_reference": "stage-reader",
            "markdown_body": "# Stage-local base\n",
            "provenance": [],
        }))
        .unwrap(),
    )
    .unwrap();
    crate::project_bootstrap::initialize(roots, request).unwrap();
    let (store, view) = crate::read_view::acquisition::open_current_source(root.path()).unwrap();
    // Bootstrap seals its anchor segment. Two synthetic physical rows preserve
    // those real owners; a stage-only descriptor will use the first row as a
    // middle anchor. This tests wire/classification, not public materialization
    // or admission/replay of a new owner action.
    let initial = fs::read(
        root.path()
            .join(".keelume/segments-v1/00000000000000000000.jsonl"),
    )
    .unwrap();
    let original = keelume_store::current_state::RetainedCurrentEventReadV1::from_bytes(
        store.generation_id(),
        view.source.profile(),
        initial.strip_suffix(b"\n").unwrap(),
    )
    .unwrap();
    let event = original.event().clone();
    let mut body_reader = store.read_content_v1(original.body_reference()).unwrap();
    let mut body = Vec::new();
    while let Some(chunk) = body_reader.next_chunk().unwrap() {
        body.extend_from_slice(chunk.unverified_bytes());
    }
    body_reader.finish().unwrap();
    let (_, mut payload) = original.resolve_body(&body).unwrap();
    let genesis_deltas = payload.deltas.clone();
    payload.before_roots =
        keelume_model::current::BeforeRoots::Initialized(payload.after_roots.clone());
    payload.route = keelume_model::ValidatedText::new("physical_anchor_fixture").unwrap();
    // This physical row does not claim an Attempt/Planning/WorkPackage transition or
    // carry the originals required by those real owner routes.
    payload
        .deltas
        .retain(|delta| delta.owner == keelume_model::current::profile::CurrentOwner::Bootstrap);
    // Exercise the actual two-owner advancement boundary before Store can
    // reject malformed physical rows. The successful physical-stage path below
    // still uses the original Store/Git/classifier observations and expectations.
    {
        use keelume_model::current::profile::CurrentOwner;
        let owners = view.initialized().unwrap();
        let binding = keelume_store::current_state::CurrentWireBindingV1::new(
            store.generation_id().clone(),
            owners.bootstrap.project().id.clone(),
            view.source.profile().clone(),
        )
        .unwrap();
        let advance = |candidate: &keelume_model::current::CurrentEventPayload| {
            super::git_probe::observe_current_git_stage_original_context_for_test(
                &binding,
                store.project_artifact(),
                owners,
                &event,
                candidate,
            )
        };
        assert!(
            advance(&payload).unwrap(),
            "physical-only row retains both cached roots"
        );
        for owner in [CurrentOwner::Planning, CurrentOwner::WorkPackage] {
            let mut unknown_local = payload.clone();
            unknown_local.deltas.push(
                genesis_deltas
                    .iter()
                    .find(|delta| delta.owner == owner)
                    .unwrap()
                    .clone(),
            );
            assert_eq!(
                advance(&unknown_local).unwrap_err().code(),
                "generation_baseline_not_saved",
                "unknown route with {owner:?} delta must enter strict context admission",
            );

            let mut drifted = payload.clone();
            drifted
                .after_roots
                .iter_mut()
                .find(|row| row.owner == owner)
                .unwrap()
                .root = git::digest_bytes(format!("drifted cached {owner:?} root").as_bytes());
            assert_eq!(
                advance(&drifted).unwrap_err().code(),
                "generation_baseline_not_saved",
                "physical-only row must preserve cached {owner:?} root",
            );
            let mut missing = payload.clone();
            missing.after_roots.retain(|row| row.owner != owner);
            assert_eq!(
                advance(&missing).unwrap_err().code(),
                "generation_baseline_not_saved",
                "physical-only row must carry cached {owner:?} root",
            );
        }
        for route in ["plan_save_draft", "work_package_save_draft"] {
            let mut missing_local = payload.clone();
            missing_local.route = keelume_model::ValidatedText::new(route).unwrap();
            missing_local.deltas.clear();
            assert_eq!(
                advance(&missing_local).unwrap_err().code(),
                "generation_baseline_not_saved",
                "known {route} must not become a no-op when its required local delta is absent",
            );
        }
    }
    let mut lease = store
        .acquire_current_writer_v2(view.source.profile())
        .unwrap();
    let mut source = view.source.clone();
    let mut middle = None;
    for number in [2, 3] {
        let operation_id = git::digest_bytes(format!("physical row {number}").as_bytes());
        payload.operation_address =
            keelume_model::event::OperationAddress::Public(keelume_model::event::OperationKey {
                generation_id: store.generation_id().clone(),
                operation_epoch: keelume_model::OperationEpoch::INITIAL,
                operation_id: operation_id.clone(),
            });
        payload.request_fingerprint = operation_id.clone();
        let ordinal = source.active_segment_ordinal();
        let segment_path = root
            .path()
            .join(format!(".keelume/segments-v1/{ordinal:020}.jsonl"));
        let offset = fs::metadata(&segment_path).unwrap().len();
        let outcome = store
            .append_current_v2(
                &mut lease,
                &source,
                keelume_store::ledger::EventDraft {
                    protocol: keelume_model::NG_PROTOCOL.into(),
                    generation_id: store.generation_id().clone(),
                    operation_id,
                    actor: event.actor.clone(),
                    action: payload.route.clone(),
                    subjects: vec![],
                    artifacts: vec![],
                    payload: payload.to_payload().unwrap(),
                },
                None,
            )
            .unwrap();
        let (_, fresh, locator) = outcome.into_parts();
        assert!(fresh);
        locator.unwrap();
        source = store.acquire_current_v2(view.source.profile()).unwrap();
        if number == 2 {
            let segment_bytes = fs::read(&segment_path).unwrap();
            let row = &segment_bytes[offset as usize..];
            let reference = keelume_model::canonical::ContentRefV1::new(
                git::digest_bytes(row),
                row.len() as u64,
            )
            .unwrap();
            store
                .publish_content_v1(&lease, &reference, &mut &row[..])
                .unwrap();
            middle = Some((
                source.cut().clone(),
                ordinal,
                offset,
                segment_bytes.len() as u64,
                reference,
            ));
        }
    }
    drop(lease);
    git::git(
        root.path(),
        &[
            "add",
            "-f",
            "--",
            ".keelume/project.md",
            ".keelume/current-v3",
            ".keelume/content-v1",
            ".keelume/segments-v1",
        ],
    );
    git::git(
        root.path(),
        &["commit", "-q", "-m", "Save complete ordinary base"],
    );
    let base = git::head(root.path());
    let authority = WorkspaceAuthority::bind(WorkspaceRequest {
        locator: ProjectLocator {
            project_id: keelume_model::ProjectId::new("P").unwrap(),
            canonical_root: root.path().to_owned(),
        },
        implementation_root: root.path().to_owned(),
        base_commit: base.clone(),
    })
    .unwrap();
    let binding = keelume_store::current_state::CurrentWireBindingV1::new(
        store.generation_id().clone(),
        keelume_model::ProjectId::new("P").unwrap(),
        view.source.profile().clone(),
    )
    .unwrap();
    let pointer = keelume_store::Store::decode_current_pointer_bytes_v3(
        &binding,
        &std::fs::read(root.path().join(".keelume/current-v3/pointer.json")).unwrap(),
    )
    .unwrap();
    let coordinate = pointer.current.coordinate;
    let descriptor = keelume_store::Store::decode_current_base_descriptor_v3(
        &binding,
        &coordinate,
        &std::fs::read(root.path().join(coordinate.path.as_str())).unwrap(),
    )
    .unwrap();
    let keelume_store::current_state::DecodedCurrentBaseDescriptorV3::Ordinary(descriptor) =
        descriptor
    else {
        panic!("bootstrap must publish its real ordinary base");
    };
    let chunk =
        keelume_store::Store::content_chunk_relative_path_v1(&descriptor.owner_references[0], 0)
            .unwrap();
    // Only the index receives this supported same-segment ordinary descriptor.
    // The base/HEAD/live versions remain the actual bootstrap publication.
    let encode_control = |body: &serde_json::Value| {
        let digest = git::digest_bytes(&keelume_model::canonicalize_json_value_v1(body).unwrap());
        keelume_model::canonicalize_json_value_v1(&serde_json::json!({"body":body,"digest":digest}))
            .unwrap()
    };
    let (cut, ordinal, offset, boundary, anchor_reference) = middle.unwrap();
    let mut middle_base: serde_json::Value =
        serde_json::from_slice(&fs::read(root.path().join(coordinate.path.as_str())).unwrap())
            .unwrap();
    let mut middle_base = middle_base["body"].take();
    middle_base["anchor"] = serde_json::json!({
        "sequence":cut.last_sequence, "event_digest":cut.last_digest,
        "byte_offset":cut.byte_boundary - (boundary - offset),
        "byte_boundary":cut.byte_boundary,
        "range":{"ordinal":ordinal,"byte_offset":offset,"byte_boundary":boundary}
    });
    middle_base["resume_at"] = serde_json::json!({"ordinal":ordinal,"byte_boundary":boundary});
    middle_base["anchor_event"] = serde_json::json!(anchor_reference);
    let middle_bytes = encode_control(&middle_base);
    let middle_digest = git::digest_bytes(&middle_bytes);
    let middle_path = RepoRelativePath::new(format!(
        ".keelume/current-v3/base-{}-{}.json",
        cut.last_sequence,
        &middle_digest.as_str()[7..]
    ))
    .unwrap();
    let pointer_path = RepoRelativePath::new(".keelume/current-v3/pointer.json").unwrap();
    let mut middle_pointer: serde_json::Value =
        serde_json::from_slice(&fs::read(root.path().join(pointer_path.as_str())).unwrap())
            .unwrap();
    let mut middle_pointer = middle_pointer["body"].take();
    middle_pointer["current"] = serde_json::json!({
        "path":middle_path,"digest":middle_digest,"anchor":middle_base["anchor"],
        "resume_at":middle_base["resume_at"]
    });
    let middle_pointer_bytes = encode_control(&middle_pointer);
    let original_coordinate = coordinate.clone();
    let coordinate =
        keelume_store::Store::decode_current_pointer_bytes_v3(&binding, &middle_pointer_bytes)
            .unwrap()
            .current
            .coordinate;
    let put_index = |path: &RepoRelativePath, bytes: &[u8]| {
        use std::io::Write;
        let mut original = tempfile::NamedTempFile::new().unwrap();
        original.write_all(bytes).unwrap();
        let oid = git::git_text(
            root.path(),
            &["hash-object", "-w", original.path().to_str().unwrap()],
        );
        git::git(
            root.path(),
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                "100644",
                oid.trim(),
                path.as_str(),
            ],
        );
    };
    put_index(&coordinate.path, &middle_bytes);
    put_index(&pointer_path, &middle_pointer_bytes);
    let observe_candidates = |candidates: &[RepoRelativePath]| {
        let universe = authority
            .scan_path_universe(RevalidationMode::PinnedHead)
            .unwrap();
        observe_current_canonical_content(
            &store,
            &source,
            view.initialized().unwrap(),
            &authority,
            &universe,
            &base,
            candidates,
        )
    };
    let observe = || observe_candidates(&[]).unwrap();
    let complete = observe();
    let anchor_path = RepoRelativePath::new(format!(
        ".keelume/segments-v1/{:020}.jsonl",
        coordinate.anchor_range.ordinal
    ))
    .unwrap();
    let Some(keelume_engine::attempt::workspace::AttemptCanonicalContentV2::Segmented(
        C::SegmentPrefix { prefix },
    )) = complete.paths[&anchor_path]
        .index
        .as_ref()
        .unwrap()
        .content
        .as_ref()
    else {
        panic!("qualified actual segment required");
    };
    assert!(coordinate.cut.sequence < prefix.through.sequence);
    let pointer_path = RepoRelativePath::new(".keelume/current-v3/pointer.json").unwrap();
    assert!(
        complete.paths[&pointer_path]
            .index
            .as_ref()
            .unwrap()
            .content
            .is_some()
    );
    assert!(matches!(
        complete.paths[&coordinate.path]
            .index
            .as_ref()
            .unwrap()
            .content
            .as_ref(),
        Some(
            keelume_engine::attempt::workspace::AttemptCanonicalContentV2::Segmented(
                C::CurrentBase { .. }
            )
        )
    ));
    // The middle descriptor has canonical membership only in the index.
    // Its raw Git presence is not an independently qualified source.
    let middle = &complete.paths[&coordinate.path];
    assert!(middle.base.is_none());
    assert!(middle.head.is_none());
    assert!(middle.live.is_none());

    // A complete ordinary base can outlive every pointer slot. This exact
    // candidate is still checked against the index's own owner contents and
    // retained anchor; the other three stages cannot lend it membership.
    // This remains a physical-stage witness, not a public rotation or Submit.
    let saved_pointer = fs::read(root.path().join(pointer_path.as_str())).unwrap();
    put_index(&pointer_path, &saved_pointer);
    let selected = std::slice::from_ref(&coordinate.path);
    let without_pointer = observe_candidates(selected).unwrap();
    assert_eq!(
        without_pointer.paths[&coordinate.path].index, complete.paths[&coordinate.path].index,
        "candidate path must recover the same fully qualified stage member"
    );
    assert!(without_pointer.paths[&coordinate.path].base.is_none());
    assert!(without_pointer.paths[&coordinate.path].head.is_none());
    assert!(without_pointer.paths[&coordinate.path].live.is_none());

    // A base-looking filename is only a discovery hint. Corrupt bytes at the
    // exact selected path must fail before any canonical facts can escape.
    put_index(&coordinate.path, b"not an ordinary base descriptor\n");
    assert!(observe_candidates(selected).is_err());
    put_index(&coordinate.path, &middle_bytes);
    assert_eq!(
        observe_candidates(selected).unwrap().paths[&coordinate.path].index,
        complete.paths[&coordinate.path].index,
    );
    put_index(&pointer_path, &middle_pointer_bytes);
    git::git(
        root.path(),
        &["update-index", "--force-remove", "--", chunk.as_str()],
    );
    assert!(root.path().join(chunk.as_str()).is_file());
    let missing = observe();
    let pointer_path = RepoRelativePath::new(".keelume/current-v3/pointer.json").unwrap();
    // No qualified stage remains for the index-only descriptor, so the
    // sparse facts omit it. Missing facts cannot exclude a delivery path.
    assert!(!missing.paths.contains_key(&coordinate.path));
    assert_eq!(
        classify_canonical_path(
            &missing.source,
            authority.binding(),
            &coordinate.path,
            missing.paths.get(&coordinate.path),
        ),
        D::MissingFacts
    );
    for path in [&original_coordinate.path, &pointer_path] {
        assert!(
            missing.paths[path]
                .index
                .as_ref()
                .unwrap()
                .content
                .is_none()
        );
        assert_eq!(missing.paths[path].base, complete.paths[path].base);
        assert_eq!(missing.paths[path].head, complete.paths[path].head);
        assert_eq!(missing.paths[path].live, complete.paths[path].live);
    }
    assert!(missing.paths[&chunk].index.is_none());

    git::git(root.path(), &["add", "-f", "--", chunk.as_str()]);
    let mut base_wire = middle_base;
    for field in ["byte_offset", "byte_boundary"] {
        base_wire["anchor"][field] =
            serde_json::json!(base_wire["anchor"][field].as_u64().unwrap() + 1);
    }
    let base_bytes = encode_control(&base_wire);
    let digest = git::digest_bytes(&base_bytes);
    let forged_path = RepoRelativePath::new(format!(
        ".keelume/current-v3/base-{}-{}.json",
        coordinate.cut.sequence,
        &digest.as_str()[7..]
    ))
    .unwrap();
    let mut pointer_wire = middle_pointer;
    pointer_wire["current"]["path"] = serde_json::json!(forged_path);
    pointer_wire["current"]["digest"] = serde_json::json!(digest);
    pointer_wire["current"]["anchor"] = base_wire["anchor"].clone();
    let pointer_bytes = encode_control(&pointer_wire);
    for (path, bytes) in [(&forged_path, base_bytes), (&pointer_path, pointer_bytes)] {
        put_index(path, &bytes);
    }
    let forged = observe();
    assert!(!forged.paths.contains_key(&forged_path));
    assert_eq!(
        classify_canonical_path(
            &forged.source,
            authority.binding(),
            &forged_path,
            forged.paths.get(&forged_path),
        ),
        D::MissingFacts
    );
    assert!(
        forged.paths[&pointer_path]
            .index
            .as_ref()
            .unwrap()
            .content
            .is_none()
    );
    for path in [&original_coordinate.path, &pointer_path] {
        assert_eq!(forged.paths[path].base, complete.paths[path].base);
        assert_eq!(forged.paths[path].head, complete.paths[path].head);
        assert_eq!(forged.paths[path].live, complete.paths[path].live);
    }
}
