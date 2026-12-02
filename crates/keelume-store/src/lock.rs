use std::{fs::File, os::fd::AsRawFd, path::Path};

use keelume_model::{GenerationId, artifact::ArtifactRef};

use crate::{
    error::{StoreError, StoreErrorCode},
    identity::{file_identity, path_identity},
};

pub use crate::identity::RootLockIdentity;

/// Nonblocking shared lock for one runtime decision snapshot.
/// Acquisition reads only authority-directory identity; it does not open a Store,
/// inspect the ledger, or create runtime files. Cooperative writers use this same
/// stable directory. The caller still validates the runtime data it reads.
#[derive(Debug)]
pub struct RuntimeReadGuard {
    directory: File,
}

impl RuntimeReadGuard {
    pub fn acquire(authority_dir: &Path) -> Result<Self, StoreError> {
        let expected = path_identity(authority_dir)?;
        let directory = crate::identity::open_directory_nofollow(authority_dir)?;
        Self::acquire_checked(directory, authority_dir, expected)
    }

    fn acquire_checked(
        directory: File,
        authority_dir: &Path,
        expected: RootLockIdentity,
    ) -> Result<Self, StoreError> {
        // SAFETY: flock operates on the valid owned directory descriptor.
        let result = unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            return if matches!(error.raw_os_error(), Some(code)
                if code == libc::EWOULDBLOCK || code == libc::EAGAIN)
            {
                Err(StoreError::at_path(
                    StoreErrorCode::WriterBusy,
                    authority_dir,
                    "a writer holds the authority directory lock",
                ))
            } else {
                Err(StoreError::io(authority_dir, error))
            };
        }
        // Own the lock before fallible checks, so every error path unlocks it.
        let guard = Self { directory };
        let locked = file_identity(&guard.directory)?;
        let current = path_identity(authority_dir).map_err(|_| {
            StoreError::at_path(
                StoreErrorCode::WriterLeaseMismatch,
                authority_dir,
                "authority path identity changed during runtime read acquisition",
            )
        })?;
        if locked != expected || current != expected {
            return Err(StoreError::at_path(
                StoreErrorCode::WriterLeaseMismatch,
                authority_dir,
                "runtime read descriptor and authority path identities do not match",
            ));
        }
        Ok(guard)
    }
}

impl Drop for RuntimeReadGuard {
    fn drop(&mut self) {
        // SAFETY: flock operates on the valid owned directory descriptor.
        unsafe {
            libc::flock(self.directory.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Non-cloneable capability proving an exclusive lock on one Store instance/root.
pub struct WriterLease {
    pub(crate) store_id: u64,
    pub(crate) identity: RootLockIdentity,
    pub(crate) directory: File,
    pub(crate) project: ArtifactRef,
    pub(crate) bootstrap_root_guard: Option<CanonicalRootGuard>,
}

impl std::fmt::Debug for WriterLease {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WriterLease")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

impl WriterLease {
    pub fn generation_id(&self) -> &GenerationId {
        &self.project.generation_id
    }

    pub fn identity(&self) -> RootLockIdentity {
        self.identity
    }

    /// Initial bootstrap retains this same guard through its caller-owned genesis.
    pub fn bootstrap_root_guard(&self) -> Option<&CanonicalRootGuard> {
        self.bootstrap_root_guard.as_ref()
    }
}

impl Drop for WriterLease {
    fn drop(&mut self) {
        // SAFETY: flock operates on the valid owned directory descriptor.
        unsafe {
            libc::flock(self.directory.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub(crate) fn acquire(
    directory: File,
    store_id: u64,
    expected: RootLockIdentity,
    project: ArtifactRef,
) -> Result<WriterLease, StoreError> {
    if file_identity(&directory)? != expected {
        return Err(StoreError::new(
            StoreErrorCode::WriterLeaseMismatch,
            "opened descriptor does not match the intended root before flock",
        ));
    }
    // SAFETY: flock operates on the valid owned directory descriptor.
    let result = unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result != 0 {
        let error = std::io::Error::last_os_error();
        let raw = error.raw_os_error();
        return if raw == Some(libc::EWOULDBLOCK) || raw == Some(libc::EAGAIN) {
            Err(StoreError::new(
                StoreErrorCode::WriterBusy,
                "another writer holds the authority directory lock",
            ))
        } else {
            Err(StoreError::new(StoreErrorCode::Io, error.to_string()))
        };
    }

    let locked = file_identity(&directory)?;
    if locked != expected {
        return Err(StoreError::new(
            StoreErrorCode::WriterLeaseMismatch,
            "locked descriptor identity does not match the store root",
        ));
    }
    Ok(WriterLease {
        store_id,
        identity: locked,
        directory,
        project,
        bootstrap_root_guard: None,
    })
}

/// Cooperative canonical-root lock for bootstrap and material publication.
#[derive(Debug)]
pub struct CanonicalRootGuard {
    inner: RootDirectoryGuard,
}
impl CanonicalRootGuard {
    pub fn acquire(
        root: &Path,
        expected: keelume_model::workspace::FileIdentity,
    ) -> Result<Self, StoreError> {
        Ok(Self {
            inner: RootDirectoryGuard::acquire(root, expected)?,
        })
    }
    pub fn identity(&self) -> keelume_model::workspace::FileIdentity {
        self.inner.identity()
    }
    pub fn root(&self) -> &Path {
        self.inner.root()
    }
    pub fn revalidate(&self) -> Result<(), StoreError> {
        self.inner.revalidate()
    }
    pub fn preferences_present(&self) -> Result<bool, StoreError> {
        self.revalidate()?;
        let present = crate::identity::preferences_present_at(self.root(), &self.inner.directory)?;
        self.revalidate()?;
        Ok(present)
    }
    pub fn managed_root(&self) -> Result<crate::ManagedRootObservationV1, StoreError> {
        self.revalidate()?;
        let result = crate::identity::observe_managed_root_at(self.root(), &self.inner.directory)?;
        self.revalidate()?;
        Ok(result)
    }
}

/// Cooperative workspace lock. Callers first retain the runtime read guard.
#[derive(Debug)]
pub struct ImplementationRootGuard {
    inner: RootDirectoryGuard,
}
impl ImplementationRootGuard {
    pub fn acquire(
        root: &Path,
        expected: keelume_model::workspace::FileIdentity,
    ) -> Result<Self, StoreError> {
        Ok(Self {
            inner: RootDirectoryGuard::acquire(root, expected)?,
        })
    }
    pub fn identity(&self) -> keelume_model::workspace::FileIdentity {
        self.inner.identity()
    }
    pub fn root(&self) -> &Path {
        self.inner.root()
    }
    pub fn revalidate(&self) -> Result<(), StoreError> {
        self.inner.revalidate()
    }
}

#[derive(Debug)]
struct RootDirectoryGuard {
    root: std::path::PathBuf,
    directory: File,
    identity: keelume_model::workspace::FileIdentity,
}

impl RootDirectoryGuard {
    pub fn acquire(
        root: &Path,
        expected: keelume_model::workspace::FileIdentity,
    ) -> Result<Self, StoreError> {
        let directory = crate::identity::open_directory_nofollow(root)?;
        let actual = file_identity(&directory)?;
        if (actual.st_dev, actual.st_ino) != (expected.device, expected.inode) {
            return Err(StoreError::at_path(
                StoreErrorCode::ReadSourceChanged,
                root,
                "repository root descriptor differs from the physical root facts",
            ));
        }
        // SAFETY: flock receives the valid owned repository directory descriptor.
        if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = std::io::Error::last_os_error();
            if matches!(error.raw_os_error(), Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN)
            {
                return Err(StoreError::at_path(
                    StoreErrorCode::WriterBusy,
                    root,
                    "another cooperating writer holds the repository root lock",
                ));
            }
            return Err(StoreError::io(root, error));
        }
        let guard = Self {
            root: root.to_owned(),
            directory,
            identity: expected,
        };
        guard.revalidate()?;
        Ok(guard)
    }

    pub fn identity(&self) -> keelume_model::workspace::FileIdentity {
        self.identity
    }
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn revalidate(&self) -> Result<(), StoreError> {
        let current = path_identity(&self.root)?;
        let held = file_identity(&self.directory)?;
        if current != held
            || (held.st_dev, held.st_ino) != (self.identity.device, self.identity.inode)
        {
            return Err(StoreError::at_path(
                StoreErrorCode::ReadSourceChanged,
                &self.root,
                "repository root path or descriptor identity changed",
            ));
        }
        Ok(())
    }
}

impl Drop for RootDirectoryGuard {
    fn drop(&mut self) {
        // SAFETY: this guard still owns its repository directory descriptor.
        unsafe {
            libc::flock(self.directory.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(test)]
mod tests {
    fn fixture_generation() -> keelume_model::GenerationId {
        keelume_model::GenerationId::new(format!("sha256:{}", "0".repeat(64))).unwrap()
    }

    use std::{
        collections::BTreeMap,
        fs::{self, OpenOptions},
        io::Write,
        path::Path,
        sync::{Arc, Mutex},
    };

    use keelume_model::{
        DeclaredRef, ModelSchemaVersion, Project, ProjectId, Sha256Digest, ValidatedText,
    };

    use crate::{
        Store, StoreRoot,
        artifact::ArtifactDraft,
        error::{StoreError, StoreErrorCode},
        fsops::{FileOps, NoClobber, StdFileOps},
        ledger::EventDraft,
    };
    use keelume_model::canonical::{CanonicalJson, CanonicalPayload};
    use keelume_model::declaration::DeclarationPayload;

    struct RecordingOps {
        inner: StdFileOps,
        mutations: Arc<Mutex<Vec<&'static str>>>,
    }

    impl RecordingOps {
        fn record(&self, name: &'static str) {
            self.mutations.lock().unwrap().push(name);
        }
    }

    impl FileOps for RecordingOps {
        fn sync_file(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<(), StoreError> {
            self.record("sync_file");
            self.inner.sync_file(scope, path)
        }
        fn create_dir(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<(), StoreError> {
            self.record("create_dir");
            self.inner.create_dir(scope, path)
        }

        fn sync_dir(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<(), StoreError> {
            self.record("sync_dir");
            self.inner.sync_dir(scope, path)
        }

        fn read(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<Vec<u8>, StoreError> {
            self.inner.read(scope, path)
        }

        fn write_no_clobber(
            &self,
            scope: &crate::fsops::IoScope,
            publish_dir: &Path,
            final_path: &Path,
            bytes: &[u8],
            bootstrap: bool,
        ) -> Result<NoClobber, StoreError> {
            self.record("write_no_clobber");
            self.inner
                .write_no_clobber(scope, publish_dir, final_path, bytes, bootstrap)
        }

        fn atomic_replace(
            &self,
            scope: &crate::fsops::IoScope,
            publish_dir: &Path,
            final_path: &Path,
            bytes: &[u8],
        ) -> Result<(), StoreError> {
            self.record("atomic_replace");
            self.inner
                .atomic_replace(scope, publish_dir, final_path, bytes)
        }

        fn append(
            &self,
            scope: &crate::fsops::IoScope,
            path: &Path,
            bytes: &[u8],
        ) -> Result<(), crate::error::AppendError> {
            self.record("append");
            self.inner.append(scope, path, bytes)
        }

        fn truncate(
            &self,
            scope: &crate::fsops::IoScope,
            path: &Path,
            length: u64,
        ) -> Result<(), StoreError> {
            self.record("truncate");
            self.inner.truncate(scope, path, length)
        }
    }

    #[test]
    fn runtime_read_guard_is_shared_identity_bound_and_ledger_independent() {
        use super::RuntimeReadGuard;
        use crate::identity::path_identity;
        use std::fs::File;

        let temp = tempfile::tempdir().unwrap();
        let root = StoreRoot::new(temp.path().to_owned());
        let (store, writer) = Store::initialize(root, project_draft("CPB fixture")).unwrap();
        let authority = temp.path().join(".keelume");
        assert_eq!(
            RuntimeReadGuard::acquire(&authority).unwrap_err().code,
            StoreErrorCode::WriterBusy
        );
        drop(writer);
        // No canonical load or runtime write is needed for the bounded read lock.
        let ledger_bytes = fs::read(authority.join("events.jsonl")).unwrap();
        fs::remove_file(authority.join("events.jsonl")).unwrap();
        let before = manifest(temp.path());
        let first = RuntimeReadGuard::acquire(&authority).unwrap();
        let second = RuntimeReadGuard::acquire(&authority).unwrap();
        assert_eq!(
            manifest(temp.path()),
            before,
            "read locks do not load or repair the ledger"
        );
        // Writer admission now validates actual authority before flock. Restore
        // the known ledger so the following assertions still isolate SH/EX locks.
        fs::write(authority.join("events.jsonl"), ledger_bytes).unwrap();
        let before = manifest(temp.path());
        assert_eq!(
            store.acquire_writer().unwrap_err().code,
            StoreErrorCode::WriterBusy
        );
        drop(first);
        assert_eq!(
            store.acquire_writer().unwrap_err().code,
            StoreErrorCode::WriterBusy
        );
        drop(second);
        let writer = store.acquire_writer().unwrap();
        drop(writer);
        assert_eq!(manifest(temp.path()), before);

        assert!(RuntimeReadGuard::acquire(&authority.join("missing")).is_err());
        assert!(RuntimeReadGuard::acquire(&authority.join(".gitignore")).is_err());
        let other = tempfile::tempdir().unwrap();
        let expected = path_identity(&authority).unwrap();
        let wrong_descriptor = File::open(other.path()).unwrap();
        assert_eq!(
            RuntimeReadGuard::acquire_checked(wrong_descriptor, &authority, expected)
                .unwrap_err()
                .code,
            StoreErrorCode::WriterLeaseMismatch
        );

        // Deterministically exercise path replacement between opening and checking.
        let opened = File::open(&authority).unwrap();
        let moved = temp.path().join(".keelume.old");
        fs::rename(&authority, &moved).unwrap();
        fs::create_dir(&authority).unwrap();
        assert_eq!(
            RuntimeReadGuard::acquire_checked(opened, &authority, expected)
                .unwrap_err()
                .code,
            StoreErrorCode::WriterLeaseMismatch
        );
        // The failure released the old inode's SH lock.
        let old_descriptor = File::open(&moved).unwrap();
        let old_writer = super::acquire(
            old_descriptor,
            0,
            expected,
            store.project_artifact().reference.clone(),
        )
        .unwrap();
        drop(old_writer);
    }

    #[test]
    fn lease_identity_precedes_all_writes() {
        let root_a = tempfile::tempdir().unwrap();
        let mutations = Arc::new(Mutex::new(Vec::new()));
        let (store_a, mut lease_a) = Store::initialize_with_ops(
            StoreRoot::new(root_a.path().to_owned()),
            project_draft("CPB A"),
            Box::new(RecordingOps {
                inner: StdFileOps,
                mutations: Arc::clone(&mutations),
            }),
        )
        .unwrap();

        mutations.lock().unwrap().clear();
        store_a
            .publish_artifact(&mut lease_a, project_draft("CPB A"))
            .unwrap();
        assert_nonempty_then_clear(&mutations, "publish_artifact");

        store_a
            .append_event(&mut lease_a, event('0', "append"))
            .unwrap();
        assert_nonempty_then_clear(&mutations, "append_event");

        store_a
            .publish_and_append(&mut lease_a, plan_draft(), event('1', "publish_and_append"))
            .unwrap();
        assert_nonempty_then_clear(&mutations, "publish_and_append");

        OpenOptions::new()
            .append(true)
            .open(root_a.path().join(".keelume/events.jsonl"))
            .unwrap()
            .write_all(b"{\"bad\"")
            .unwrap();
        let repair = store_a.plan_tail_repair().unwrap();
        store_a.apply_tail_repair(&mut lease_a, &repair).unwrap();
        assert_nonempty_then_clear(&mutations, "apply_tail_repair");

        let snapshot = store_a.replay_authority().unwrap();
        store_a.rebuild_cache(&mut lease_a, &snapshot).unwrap();
        assert_nonempty_then_clear(&mutations, "rebuild_cache");

        let root_b = tempfile::tempdir().unwrap();
        let (_store_b, mut lease_b) = Store::initialize(
            StoreRoot::new(root_b.path().to_owned()),
            project_draft("CPB B"),
        )
        .unwrap();
        let before_a = manifest(root_a.path());
        let before_b = manifest(root_b.path());
        assert_mismatch(store_a.publish_artifact(&mut lease_b, project_draft("cross")));
        assert_empty(&mutations, "cross-root publish_artifact");
        assert_append_mismatch(store_a.append_event(&mut lease_b, event('2', "cross")));
        assert_empty(&mutations, "cross-root append_event");
        assert_append_mismatch(store_a.publish_and_append(
            &mut lease_b,
            plan_draft(),
            event('3', "cross"),
        ));
        assert_empty(&mutations, "cross-root publish_and_append");
        assert_mismatch(store_a.apply_tail_repair(&mut lease_b, &repair));
        assert_empty(&mutations, "cross-root apply_tail_repair");
        assert_mismatch(store_a.rebuild_cache(&mut lease_b, &snapshot));
        assert_empty(&mutations, "cross-root rebuild_cache");
        assert_eq!(manifest(root_a.path()), before_a);
        assert_eq!(manifest(root_b.path()), before_b);

        let old = root_a.path().join(".keelume.old");
        fs::rename(root_a.path().join(".keelume"), &old).unwrap();
        fs::create_dir(root_a.path().join(".keelume")).unwrap();
        fs::write(root_a.path().join(".keelume/sentinel"), b"new inode\n").unwrap();
        let before_old = manifest(&old);
        let before_new = manifest(&root_a.path().join(".keelume"));
        assert_mismatch(store_a.publish_artifact(&mut lease_a, project_draft("stale")));
        assert_empty(&mutations, "stale publish_artifact");
        assert_append_mismatch(store_a.append_event(&mut lease_a, event('4', "stale")));
        assert_empty(&mutations, "stale append_event");
        assert_append_mismatch(store_a.publish_and_append(
            &mut lease_a,
            plan_draft(),
            event('5', "stale"),
        ));
        assert_empty(&mutations, "stale publish_and_append");
        assert_mismatch(store_a.apply_tail_repair(&mut lease_a, &repair));
        assert_empty(&mutations, "stale apply_tail_repair");
        assert_mismatch(store_a.rebuild_cache(&mut lease_a, &snapshot));
        assert_empty(&mutations, "stale rebuild_cache");
        assert_eq!(manifest(&old), before_old);
        assert_eq!(manifest(&root_a.path().join(".keelume")), before_new);
    }

    fn project_draft(name: &str) -> ArtifactDraft {
        ArtifactDraft {
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            generation_id: fixture_generation(),
            work_package_candidate_publication: None,
            plan_candidate_publication: None,
            project_init: Some(keelume_model::artifact::ProjectInitBinding {
                operation_id: keelume_model::Sha256Digest::new(format!(
                    "sha256:{}",
                    "1".repeat(64)
                ))
                .unwrap(),
                actor_reference: keelume_model::DeclaredRef::new("fixture/author").unwrap(),
                provenance: vec![],
            }),
            payload: DeclarationPayload::Project(Project {
                schema_version: ModelSchemaVersion::V1,
                id: ProjectId::new("CPBN").unwrap(),
                name: ValidatedText::new(name).unwrap(),
            }),
            semantic_json: CanonicalJson::new(br#"{"id":"CPBN"}"#.to_vec()).unwrap(),
            markdown_body: "# Project\n".to_owned(),
        }
    }

    fn plan_draft() -> ArtifactDraft {
        use keelume_model::{DeclarationState, PlanId, PlanRevision, Revision};
        ArtifactDraft {
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            generation_id: fixture_generation(),
            work_package_candidate_publication: None,
            plan_candidate_publication: None,
            project_init: None,
            payload: DeclarationPayload::Plan(PlanRevision {
                schema_version: ModelSchemaVersion::V1,
                id: PlanId::new("P1").unwrap(),
                project_id: ProjectId::new("CPBN").unwrap(),
                revision: Revision::new(1).unwrap(),
                state: DeclarationState::Draft,
                goal: ValidatedText::new("deliver").unwrap(),
                observable_success: vec![],
                non_goals: vec![],
                constraints: vec![],
                assumptions: vec![],
                unacceptable_failures: vec![],
                requirements: vec![],
                milestones: vec![],
                execution_dependencies: vec![],
                responsibility_contract: None,
                selected_frontier: vec![],
                sources: vec![],
            }),
            semantic_json: CanonicalJson::new(br#"{"id":"P1"}"#.to_vec()).unwrap(),
            markdown_body: "# Plan\n".to_owned(),
        }
    }

    fn event(digit: char, action: &str) -> EventDraft {
        EventDraft {
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            generation_id: fixture_generation(),
            operation_id: Sha256Digest::new(format!("sha256:{}", digit.to_string().repeat(64)))
                .unwrap(),
            actor: DeclaredRef::new("actor-1").unwrap(),
            action: ValidatedText::new(action).unwrap(),
            subjects: vec![],
            artifacts: vec![],
            payload: CanonicalPayload::new(br#"{"k":"v"}"#.to_vec()).unwrap(),
        }
    }

    fn assert_nonempty_then_clear(mutations: &Arc<Mutex<Vec<&'static str>>>, path: &str) {
        let mut calls = mutations.lock().unwrap();
        assert!(
            !calls.is_empty(),
            "valid {path} control recorded no mutation"
        );
        calls.clear();
    }

    fn assert_empty(mutations: &Arc<Mutex<Vec<&'static str>>>, path: &str) {
        assert!(
            mutations.lock().unwrap().is_empty(),
            "{path} mutated before rejecting the lease"
        );
    }

    fn assert_append_mismatch<T: std::fmt::Debug>(result: Result<T, crate::error::AppendError>) {
        let error = result.unwrap_err();
        assert_eq!(
            error.observation(),
            crate::error::AppendObservation::NotStarted
        );
        assert_eq!(error.stage(), crate::error::AppendStage::ValidateWriter);
        assert_eq!(
            error.store_error().code,
            StoreErrorCode::WriterLeaseMismatch
        );
    }

    fn assert_mismatch<T: std::fmt::Debug>(result: Result<T, StoreError>) {
        assert_eq!(
            result.unwrap_err().code,
            StoreErrorCode::WriterLeaseMismatch
        );
    }

    fn manifest(root: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
        let mut result = BTreeMap::new();
        let mut pending = vec![root.to_owned()];
        while let Some(path) = pending.pop() {
            let relative = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if path.is_dir() {
                result.insert(relative, None);
                for entry in fs::read_dir(&path).unwrap() {
                    pending.push(entry.unwrap().path());
                }
            } else {
                result.insert(relative, Some(fs::read(path).unwrap()));
            }
        }
        result
    }
}
