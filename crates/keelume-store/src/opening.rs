//! Store acquisition and initial replay/cache coordination.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::{
    artifact::{ArtifactDraft, decode_artifact, encode_artifact},
    error::{StoreError, StoreErrorCode},
    fsops::{FaultPoint, FileOps, IoScope, StdFileOps},
    lock::WriterLease,
    store::{Store, StoreRoot},
};

static STORE_SEQUENCE: AtomicU64 = AtomicU64::new(1);

impl Store {
    pub fn acquire_writer(&self) -> Result<WriterLease, StoreError> {
        self.validate_project_binding()?;
        crate::identity::validate_authority_tree(&self.root.authority_path())?;
        self.scan_authority()?;
        let directory = self.io_scope.lock_directory()?;
        let lease = crate::lock::acquire(
            directory,
            self.store_id,
            self.identity,
            self.project.reference.clone(),
        )?;
        // Full binding and real ledger/orphans are checked again under flock.
        // No runtime creation, file synchronization or cache publication occurs.
        self.validate_writer_lease(&lease)?;
        crate::identity::validate_authority_tree(&self.root.authority_path())?;
        self.scan_authority()?;
        Ok(lease)
    }

    /// Creates authority from an absent, empty or materials-only managed root.
    /// Existing canonical authority uses its original open or recovery route.
    pub fn initialize(
        root: StoreRoot,
        initial: ArtifactDraft,
    ) -> Result<(Self, WriterLease), StoreError> {
        Self::initialize_with_ops(root, initial, Box::<StdFileOps>::default())
    }

    pub(crate) fn initialize_with_ops(
        root: StoreRoot,
        initial: ArtifactDraft,
        ops: Box<dyn FileOps>,
    ) -> Result<(Self, WriterLease), StoreError> {
        let (mut store, lease) = Self::initialize_root_with_ops(root, initial, ops)?;
        let (scan, candidate) = store.scan_authority_with_stable_candidate()?;
        if let Some(candidate) = candidate {
            store.initialize_cache(
                &scan.snapshot,
                &scan.ledger_bytes,
                candidate.authority_file_stamps(),
            )?;
            store.replay_candidate = Some(candidate);
        }
        Ok((store, lease))
    }

    // Physical creation and binding only. Each provider qualifies its own
    // canonical state after this common bootstrap has completed.
    pub(crate) fn initialize_root_with_ops(
        root: StoreRoot,
        initial: ArtifactDraft,
        ops: Box<dyn FileOps>,
    ) -> Result<(Self, WriterLease), StoreError> {
        Self::initialize_root_with_layout(root, initial, ops, false)
    }

    pub(crate) fn initialize_root_with_layout(
        root: StoreRoot,
        initial: ArtifactDraft,
        ops: Box<dyn FileOps>,
        segmented: bool,
    ) -> Result<(Self, WriterLease), StoreError> {
        let encoded = encode_artifact(&initial)?;
        let project = decode_artifact(&encoded.reference.path, &encoded.bytes)?;
        if !matches!(
            &project.payload,
            keelume_model::declaration::DeclarationPayload::Project(_)
        ) || project.project_init.is_none()
        {
            return Err(StoreError::new(
                StoreErrorCode::ArtifactCorrupt,
                "new authority requires a complete Project with original initialization binding",
            ));
        }
        let root_identity = crate::identity::path_identity(root.as_path())?;
        let root_guard = crate::lock::CanonicalRootGuard::acquire(
            root.as_path(),
            keelume_model::workspace::FileIdentity {
                device: root_identity.st_dev,
                inode: root_identity.st_ino,
            },
        )?;
        let before = root_guard.managed_root()?;
        if before.legacy_root_present {
            return Err(StoreError::at_path(
                StoreErrorCode::AlreadyInitializedDifferently,
                root.as_path().join(".cpb"),
                "legacy authority requires its explicit handoff",
            ));
        }
        if !matches!(
            before.state,
            crate::ManagedRootStateV1::Absent
                | crate::ManagedRootStateV1::Empty
                | crate::ManagedRootStateV1::MaterialsOnly
        ) {
            return Err(StoreError::at_path(
                if before.state == crate::ManagedRootStateV1::CompleteAuthority {
                    StoreErrorCode::AlreadyInitializedDifferently
                } else {
                    StoreErrorCode::RecoveryRequired
                },
                root.authority_path(),
                "present authority requires its existing open or recovery route",
            ));
        }
        let authority = root.authority_path();
        let io_scope = IoScope::open_project(root.as_path())?;
        if before.state == crate::ManagedRootStateV1::Absent {
            ops.fault(FaultPoint::BeforeAuthorityRootCreate)?;
            ops.create_dir(&io_scope, &authority)?;
        }
        let io_scope = io_scope.bind_authority()?;
        let identity = io_scope.authority_identity()?;
        if before.managed_identity.is_some_and(|before| {
            (before.device, before.inode) != (identity.st_dev, identity.st_ino)
        }) {
            return Err(StoreError::at_path(
                StoreErrorCode::ReadSourceChanged,
                &authority,
                "materials-only initialization root identity changed",
            ));
        }
        ops.fault(FaultPoint::AfterAuthorityRootCreate)?;
        let expected_layout = if before.state == crate::ManagedRootStateV1::MaterialsOnly {
            crate::ManagedRootStateV1::MaterialsOnly
        } else {
            io_scope.require_empty_authority()?;
            crate::ManagedRootStateV1::Empty
        };
        require_bootstrap_layout(
            &root_guard,
            identity,
            expected_layout,
            before.materials_identity,
        )?;
        let directory = io_scope.lock_directory()?;
        let store_id = STORE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let mut lease =
            crate::lock::acquire(directory, store_id, identity, project.reference.clone())?;
        require_bootstrap_layout(
            &root_guard,
            identity,
            expected_layout,
            before.materials_identity,
        )?;
        // Keep the pregenesis lock through the caller's original genesis append.
        lease.bootstrap_root_guard = Some(root_guard);
        let store = Self {
            root,
            identity,
            store_id,
            ops,
            io_scope,
            replay_candidate: None,
            project,
        };
        store.validate_writer_root(&lease)?;
        store.ops.sync_dir(&store.io_scope, store.root.as_path())?;
        store.ops.fault(FaultPoint::AfterProjectRootSync)?;
        store.ensure_bootstrap(&mut lease)?;
        if segmented {
            store.initialize_segments_v1(&lease)?;
        } else {
            let events = authority.join("events.jsonl");
            if !events.exists() {
                store.ensure_bootstrap_file(&authority.join(".runtime/publish"), &events, b"")?;
            } else if !events.is_file() {
                return Err(StoreError::at_path(
                    StoreErrorCode::AlreadyInitializedDifferently,
                    &events,
                    "events.jsonl is not a regular file",
                ));
            }
        }
        store.ensure_bootstrap_file(
            &authority.join(".runtime/publish"),
            &authority.join("project.md"),
            &encoded.bytes,
        )?;
        store.validate_writer_lease(&lease)?;
        let final_layout = lease
            .bootstrap_root_guard
            .as_ref()
            .expect("bootstrap retains its root guard")
            .managed_root()?;
        if final_layout.materials_identity != before.materials_identity {
            return Err(StoreError::at_path(
                StoreErrorCode::ReadSourceChanged,
                authority.join("materials"),
                "materials root changed during bootstrap",
            ));
        }
        Ok((store, lease))
    }

    pub fn open(root: StoreRoot) -> Result<Self, StoreError> {
        Self::open_with_scan(root, false).map(|(store, _)| store)
    }

    pub(crate) fn open_with_scan(
        root: StoreRoot,
        retain_artifacts: bool,
    ) -> Result<(Self, crate::replay::ReadScanSeed), StoreError> {
        Self::open_with_scan_ops(root, retain_artifacts, Box::<StdFileOps>::default())
    }

    pub(crate) fn open_with_scan_ops(
        root: StoreRoot,
        retain_artifacts: bool,
        ops: Box<dyn FileOps>,
    ) -> Result<(Self, crate::replay::ReadScanSeed), StoreError> {
        let mut store = Self::bind_existing(root, ops)?;
        crate::identity::validate_authority_tree(&store.root.authority_path())?;
        // Admission always validates actual canonical bytes. A cache cannot
        // establish generation identity or bless an old/unknown empty scaffold.
        let (scan, candidate) = if retain_artifacts {
            store.scan_read_with_stable_candidate()?
        } else {
            store.scan_authority_with_stable_candidate()?
        };
        store.replay_candidate = candidate.clone();
        let scan = Some((scan, candidate));
        Ok((store, scan))
    }

    // Bootstrap/root binding only: callers must explicitly acquire and check
    // canonical data or a source-bound cache candidate before using a view.
    pub(crate) fn bind_existing(
        root: StoreRoot,
        ops: Box<dyn FileOps>,
    ) -> Result<Self, StoreError> {
        let authority = root.authority_path();
        match std::fs::symlink_metadata(&authority) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(StoreError::at_path(
                    StoreErrorCode::NotInitialized,
                    &authority,
                    "authority is absent",
                ));
            }
            Err(error) => return Err(StoreError::io(&authority, error)),
            Ok(_) => {}
        }
        crate::identity::validate_authority_layout(&authority)?;
        let io_scope = IoScope::open_project(root.as_path())?.bind_authority()?;
        let gitignore = authority.join(".gitignore");
        let gitignore_bytes = ops.read(&io_scope, &gitignore)?;
        if gitignore_bytes != b".runtime/\n" {
            return Err(StoreError::at_path(
                StoreErrorCode::AlreadyInitializedDifferently,
                gitignore,
                "bootstrap authority differs from canonical bytes",
            ));
        }
        let identity = io_scope.authority_identity()?;
        let project_path = authority.join("project.md");
        let project = decode_artifact(".keelume/project.md", &ops.read(&io_scope, &project_path)?)?;
        if !matches!(
            &project.payload,
            keelume_model::declaration::DeclarationPayload::Project(_)
        ) || project.project_init.is_none()
        {
            return Err(StoreError::at_path(
                StoreErrorCode::RecoveryRequired,
                project_path,
                "Project lacks a complete new-generation initialization binding",
            ));
        }
        let store = Self {
            root,
            identity,
            store_id: STORE_SEQUENCE.fetch_add(1, Ordering::Relaxed),
            ops,
            io_scope,
            replay_candidate: None,
            project,
        };
        store.validate_project_binding()?;
        Ok(store)
    }

    fn initialize_cache(
        &self,
        snapshot: &crate::replay::AuthoritySnapshot,
        ledger_bytes: &[u8],
        authority_file_stamps: &[crate::replay_candidate::AuthorityFileStampV1],
    ) -> Result<(), StoreError> {
        let runtime = self.root.authority_path().join(".runtime");
        let publish = runtime.join("publish");
        let index = runtime.join("index.json");
        let expected = crate::replay::encode_cache(
            self.generation_id(),
            snapshot,
            ledger_bytes,
            authority_file_stamps,
        )?;
        if index.exists() {
            let current = self.ops.read(&self.io_scope, &index)?;
            if current == expected {
                return Ok(());
            }
            self.ops
                .atomic_replace(&self.io_scope, &publish, &index, &expected)?;
            self.ops.sync_dir(&self.io_scope, &runtime)?;
            return Ok(());
        }
        self.ensure_bootstrap_file(&publish, &index, &expected)
    }
}

fn require_bootstrap_layout(
    guard: &crate::lock::CanonicalRootGuard,
    expected: crate::lock::RootLockIdentity,
    expected_state: crate::ManagedRootStateV1,
    expected_materials: Option<keelume_model::workspace::FileIdentity>,
) -> Result<(), StoreError> {
    let observed = guard.managed_root()?;
    if observed.legacy_root_present
        || observed.state != expected_state
        || observed.materials_identity != expected_materials
        || observed.managed_identity
            != Some(keelume_model::workspace::FileIdentity {
                device: expected.st_dev,
                inode: expected.st_ino,
            })
    {
        return Err(StoreError::at_path(
            StoreErrorCode::ReadSourceChanged,
            guard.root().join(".keelume"),
            "initialization scaffold changed under the canonical root guard",
        ));
    }
    Ok(())
}
