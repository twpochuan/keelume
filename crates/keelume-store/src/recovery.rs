//! Explicit, stale-safe recovery operations.

use keelume_model::{GenerationId, Sha256Digest, canonicalize_json_value_v1};
use serde::Serialize;
use serde_json::{Map, Value as JsonValue};

use crate::{
    digest::sha256,
    error::{StoreError, StoreErrorCode},
    fsops::NoClobber,
    lock::WriterLease,
    replay::{AuthoritySnapshot, encode_cache},
    store::Store,
};

/// Immutable proof describing one exact trailing-suffix truncation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TailRepairPlan {
    pub generation_id: GenerationId,
    pub original_len: u64,
    pub truncate_to: u64,
    pub prefix_last_digest: Option<Sha256Digest>,
    pub suffix_digest: Sha256Digest,
    pub plan_digest: Sha256Digest,
}

/// Read-only valid prefix and optional incomplete-tail plan from one scan.
/// The partial bytes are never interpreted as a complete event or Missing.
pub struct RecoveryInspection {
    pub generation_id: GenerationId,
    pub authority: AuthoritySnapshot,
    pub tail_repair_plan: Option<TailRepairPlan>,
}

/// Whether an exact repair changed the ledger in this call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TailRepairOutcome {
    Applied,
    AlreadyApplied,
}

/// Receipt for a runtime-only cache replacement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CacheRebuildReceipt {
    pub ledger_len: u64,
    pub authority_prefix_digest: Sha256Digest,
}

impl Store {
    /// Produces a deterministic plan only when a valid prefix has a partial suffix.
    pub fn plan_tail_repair(&self) -> Result<TailRepairPlan, StoreError> {
        self.inspect_recovery()?.tail_repair_plan.ok_or_else(|| {
            StoreError::at_path(
                StoreErrorCode::RecoveryRequired,
                self.root.authority_path().join("events.jsonl"),
                "ledger has no truncated suffix to plan",
            )
        })
    }

    pub fn inspect_recovery(&self) -> Result<RecoveryInspection, StoreError> {
        let scan = self.scan_authority()?;
        let tail_repair_plan = scan
            .tail
            .map(|tail| {
                let mut plan = TailRepairPlan {
                    generation_id: self.generation_id().clone(),
                    original_len: tail.original_len,
                    truncate_to: tail.truncate_to,
                    prefix_last_digest: tail.prefix_last_digest,
                    suffix_digest: sha256(&tail.suffix),
                    plan_digest: sha256(b"placeholder"),
                };
                plan.plan_digest = sha256(&tail_plan_preimage(&plan)?);
                Ok::<_, StoreError>(plan)
            })
            .transpose()?;
        Ok(RecoveryInspection {
            generation_id: self.generation_id().clone(),
            authority: scan.snapshot,
            tail_repair_plan,
        })
    }

    /// Applies only the exact planned suffix removal; stale content is never changed.
    pub fn apply_tail_repair(
        &self,
        lease: &mut WriterLease,
        plan: &TailRepairPlan,
    ) -> Result<TailRepairOutcome, StoreError> {
        self.validate_writer_lease(lease)?;
        if &plan.generation_id != self.generation_id() {
            return Err(stale(
                "tail repair plan belongs to another governance generation",
            ));
        }
        if sha256(&tail_plan_preimage(plan)?) != plan.plan_digest {
            return Err(stale("tail repair plan digest is invalid"));
        }
        let events_path = self.root.authority_path().join("events.jsonl");
        let current = self.ops.read(&self.io_scope, &events_path)?;
        if current.len() as u64 == plan.truncate_to {
            let scan = self.scan_authority()?;
            if scan.tail.is_none() && scan.snapshot.last_digest == plan.prefix_last_digest {
                return Ok(TailRepairOutcome::AlreadyApplied);
            }
            return Err(stale(
                "already-truncated ledger is not the planned valid prefix",
            ));
        }
        if current.len() as u64 != plan.original_len
            || plan.truncate_to > plan.original_len
            || sha256(&current[plan.truncate_to as usize..]) != plan.suffix_digest
        {
            return Err(stale(
                "current ledger length or suffix differs from the plan",
            ));
        }
        let scan = self.scan_authority()?;
        let tail = scan
            .tail
            .ok_or_else(|| stale("current ledger no longer has a partial suffix"))?;
        if tail.original_len != plan.original_len
            || tail.truncate_to != plan.truncate_to
            || tail.prefix_last_digest != plan.prefix_last_digest
            || sha256(&tail.suffix) != plan.suffix_digest
        {
            return Err(stale("current valid prefix differs from the plan"));
        }
        self.ops
            .truncate(&self.io_scope, &events_path, plan.truncate_to)?;
        self.ops
            .sync_dir(&self.io_scope, &self.root.authority_path())?;
        let repaired = self.scan_authority()?;
        if repaired.tail.is_some() || repaired.snapshot.last_digest != plan.prefix_last_digest {
            return Err(StoreError::at_path(
                StoreErrorCode::CorruptLedger,
                events_path,
                "ledger did not replay after exact tail truncation",
            ));
        }
        Ok(TailRepairOutcome::Applied)
    }

    /// Atomically replaces only the non-authoritative runtime index.
    pub fn rebuild_cache(
        &self,
        lease: &mut WriterLease,
        expected: &AuthoritySnapshot,
    ) -> Result<CacheRebuildReceipt, StoreError> {
        self.validate_writer_lease(lease)?;
        let before = self.collect_authority_file_stamps()?;
        let scan = self.scan_authority()?;
        self.ops
            .fault(crate::fsops::FaultPoint::AfterCacheReplayBeforeStampCapture)?;
        let after = self.collect_authority_file_stamps()?;
        if scan.tail.is_some() || &scan.snapshot != expected {
            return Err(stale("authority changed before cache rebuild"));
        }
        let (Some(before), Some(after)) = (before, after) else {
            return Err(stale(
                "authority file stamps are unavailable for cache rebuild",
            ));
        };
        if before != after {
            return Err(stale("authority file stamps changed during cache rebuild"));
        }
        let authority = self.root.authority_path();
        let runtime = authority.join(".runtime");
        let publish = runtime.join("publish");
        self.create_dir_durable(&runtime, 0)?;
        self.create_dir_durable(&publish, 1)?;
        self.ensure_marker(&publish, &runtime.join("writer.lock"), b"")?;
        let bytes = encode_cache(
            self.generation_id(),
            &scan.snapshot,
            &scan.ledger_bytes,
            &after,
        )?;
        self.ops.atomic_replace(
            &self.io_scope,
            &publish,
            &runtime.join("index.json"),
            &bytes,
        )?;
        self.ops.sync_dir(&self.io_scope, &runtime)?;
        Ok(CacheRebuildReceipt {
            ledger_len: scan.ledger_bytes.len() as u64,
            authority_prefix_digest: sha256(&scan.ledger_bytes),
        })
    }

    fn ensure_marker(
        &self,
        publish: &std::path::Path,
        path: &std::path::Path,
        expected: &[u8],
    ) -> Result<(), StoreError> {
        if path.exists() {
            if self.ops.read(&self.io_scope, path)? == expected {
                return Ok(());
            }
            return Err(StoreError::at_path(
                StoreErrorCode::AlreadyInitializedDifferently,
                path,
                "runtime marker differs from canonical bytes",
            ));
        }
        match self
            .ops
            .write_no_clobber(&self.io_scope, publish, path, expected, true)?
        {
            NoClobber::Published => {
                self.ops.sync_dir(
                    &self.io_scope,
                    path.parent().expect("marker path has parent"),
                )?;
                Ok(())
            }
            NoClobber::Exists if self.ops.read(&self.io_scope, path)? == expected => Ok(()),
            NoClobber::Exists => Err(StoreError::at_path(
                StoreErrorCode::AlreadyInitializedDifferently,
                path,
                "racing runtime marker differs from canonical bytes",
            )),
        }
    }
}

pub(crate) fn tail_plan_preimage(plan: &TailRepairPlan) -> Result<Vec<u8>, StoreError> {
    let mut object = Map::new();
    object.insert(
        "digest_kind".into(),
        JsonValue::String("keelume_tail_repair_plan_v1".into()),
    );
    object.insert(
        "generation_id".into(),
        JsonValue::String(plan.generation_id.as_str().to_owned()),
    );
    object.insert("original_len".into(), JsonValue::from(plan.original_len));
    object.insert(
        "prefix_last_digest".into(),
        plan.prefix_last_digest
            .as_ref()
            .map_or(JsonValue::Null, |digest| {
                JsonValue::String(digest.as_str().to_owned())
            }),
    );
    object.insert(
        "suffix_digest".into(),
        JsonValue::String(plan.suffix_digest.as_str().to_owned()),
    );
    object.insert("truncate_to".into(), JsonValue::from(plan.truncate_to));
    canonicalize_json_value_v1(&JsonValue::Object(object))
        .map_err(|error| StoreError::new(StoreErrorCode::InvalidEvent, error.to_string()))
}

fn stale(detail: &str) -> StoreError {
    StoreError::new(StoreErrorCode::StaleRecoveryPlan, detail)
}

#[cfg(test)]
mod tests {
    fn initial_project() -> crate::artifact::ArtifactDraft {
        crate::artifact::ArtifactDraft {
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            generation_id: keelume_model::GenerationId::new(format!("sha256:{}", "0".repeat(64)))
                .unwrap(),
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
            payload: keelume_model::declaration::DeclarationPayload::Project(
                keelume_model::Project {
                    schema_version: keelume_model::ModelSchemaVersion::V1,
                    id: keelume_model::ProjectId::new("CPBN").unwrap(),
                    name: keelume_model::ValidatedText::new("Store fixture").unwrap(),
                },
            ),
            semantic_json: keelume_model::canonical::CanonicalJson::new(b"{}".to_vec()).unwrap(),
            markdown_body: "# Project\n".to_owned(),
        }
    }

    use std::{
        fs::{self, OpenOptions},
        io::Write,
        path::Path,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };

    use super::*;
    use crate::{
        StoreRoot,
        error::StoreErrorCode,
        fsops::{FaultPoint, FileOps, NoClobber, StdFileOps},
    };

    struct CacheFaultOps {
        inner: StdFileOps,
        publish_fault_armed: Arc<AtomicBool>,
        stamp_instability_armed: Arc<AtomicBool>,
        unstable_path: std::path::PathBuf,
        observed: Arc<Mutex<Vec<FaultPoint>>>,
    }

    impl FileOps for CacheFaultOps {
        fn sync_file(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<(), StoreError> {
            self.inner.sync_file(scope, path)
        }
        fn fault(&self, point: FaultPoint) -> Result<(), StoreError> {
            if self.publish_fault_armed.load(Ordering::SeqCst)
                && point == FaultPoint::BeforeCachePublish
            {
                self.observed.lock().unwrap().push(point);
                return Err(StoreError::new(StoreErrorCode::Io, "injected cache fault"));
            }
            if self.stamp_instability_armed.load(Ordering::SeqCst)
                && point == FaultPoint::AfterCacheReplayBeforeStampCapture
            {
                self.observed.lock().unwrap().push(point);
                fs::create_dir(&self.unstable_path)
                    .map_err(|error| StoreError::io(&self.unstable_path, error))?;
            }
            Ok(())
        }

        fn create_dir(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<(), StoreError> {
            self.inner.create_dir(scope, path)
        }

        fn sync_dir(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<(), StoreError> {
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
            self.fault(FaultPoint::BeforeCachePublish)?;
            self.inner
                .atomic_replace(scope, publish_dir, final_path, bytes)
        }

        fn append(
            &self,
            scope: &crate::fsops::IoScope,
            path: &Path,
            bytes: &[u8],
        ) -> Result<(), crate::error::AppendError> {
            self.inner.append(scope, path, bytes)
        }

        fn truncate(
            &self,
            scope: &crate::fsops::IoScope,
            path: &Path,
            length: u64,
        ) -> Result<(), StoreError> {
            self.inner.truncate(scope, path, length)
        }
    }

    #[test]
    fn tail_repair_state_matrix_is_exact() {
        let temp = tempfile::tempdir().unwrap();
        let (store, mut lease) =
            Store::initialize(StoreRoot::new(temp.path().to_owned()), initial_project()).unwrap();
        let events = temp.path().join(".keelume/events.jsonl");
        OpenOptions::new()
            .append(true)
            .open(&events)
            .unwrap()
            .write_all(b"{\"bad\"")
            .unwrap();
        let plan = store.plan_tail_repair().unwrap();
        assert_eq!(plan.generation_id, initial_project().generation_id);
        assert_eq!(plan.original_len, 6);
        assert_eq!(plan.truncate_to, 0);
        assert_eq!(plan.prefix_last_digest, None);
        assert_eq!(
            plan.suffix_digest.as_str(),
            "sha256:998ca1c50e5d1777ea03a47bcf41f849421230be4711d4e4de843f44a1508c15"
        );
        assert_eq!(
            plan.plan_digest.as_str(),
            "sha256:1f4930ca8f83310d9041a108460f3fda2aa33fa948eb3cad0451f132604b7844"
        );
        const PREIMAGE: &[u8] = br#"{"digest_kind":"keelume_tail_repair_plan_v1","generation_id":"sha256:0000000000000000000000000000000000000000000000000000000000000000","original_len":6,"prefix_last_digest":null,"suffix_digest":"sha256:998ca1c50e5d1777ea03a47bcf41f849421230be4711d4e4de843f44a1508c15","truncate_to":0}"#;
        assert_eq!(tail_plan_preimage(&plan).unwrap(), PREIMAGE);

        fs::write(&events, b"{\"no!\"").unwrap();
        let changed = fs::read(&events).unwrap();
        assert_eq!(
            store.apply_tail_repair(&mut lease, &plan).unwrap_err().code,
            StoreErrorCode::StaleRecoveryPlan
        );
        assert_eq!(fs::read(&events).unwrap(), changed);
        fs::write(&events, b"{\"bad\"").unwrap();
        assert_eq!(
            store.apply_tail_repair(&mut lease, &plan).unwrap(),
            TailRepairOutcome::Applied
        );
        assert_eq!(
            store.apply_tail_repair(&mut lease, &plan).unwrap(),
            TailRepairOutcome::AlreadyApplied
        );
        let mut stale_plan = plan.clone();
        stale_plan.original_len += 1;
        assert_eq!(
            store
                .apply_tail_repair(&mut lease, &stale_plan)
                .unwrap_err()
                .code,
            StoreErrorCode::StaleRecoveryPlan
        );

        let cache_temp = tempfile::tempdir().unwrap();
        let publish_fault_armed = Arc::new(AtomicBool::new(false));
        let stamp_instability_armed = Arc::new(AtomicBool::new(false));
        let observed = Arc::new(Mutex::new(Vec::new()));
        let (cache_store, mut cache_lease) = Store::initialize_with_ops(
            StoreRoot::new(cache_temp.path().to_owned()),
            initial_project(),
            Box::new(CacheFaultOps {
                inner: StdFileOps,
                publish_fault_armed: Arc::clone(&publish_fault_armed),
                stamp_instability_armed,
                unstable_path: cache_temp
                    .path()
                    .join(".keelume/artifacts/unstable-capture"),
                observed: Arc::clone(&observed),
            }),
        )
        .unwrap();
        let snapshot = cache_store.replay_authority().unwrap();
        let events_before = fs::read(cache_temp.path().join(".keelume/events.jsonl")).unwrap();
        publish_fault_armed.store(true, Ordering::SeqCst);
        assert_eq!(
            cache_store
                .rebuild_cache(&mut cache_lease, &snapshot)
                .unwrap_err()
                .code,
            StoreErrorCode::Io
        );
        assert_eq!(
            *observed.lock().unwrap(),
            vec![FaultPoint::BeforeCachePublish]
        );
        assert_eq!(
            fs::read(cache_temp.path().join(".keelume/events.jsonl")).unwrap(),
            events_before
        );
        publish_fault_armed.store(false, Ordering::SeqCst);
        cache_store
            .rebuild_cache(&mut cache_lease, &snapshot)
            .unwrap();
    }

    #[test]
    fn cache_rebuild_unstable_stamp_capture_is_not_published() {
        let temp = tempfile::tempdir().unwrap();
        let publish_fault_armed = Arc::new(AtomicBool::new(false));
        let stamp_instability_armed = Arc::new(AtomicBool::new(false));
        let observed = Arc::new(Mutex::new(Vec::new()));
        let unstable_path = temp.path().join(".keelume/artifacts/unstable-capture");
        let (store, mut lease) = Store::initialize_with_ops(
            StoreRoot::new(temp.path().to_owned()),
            initial_project(),
            Box::new(CacheFaultOps {
                inner: StdFileOps,
                publish_fault_armed,
                stamp_instability_armed: Arc::clone(&stamp_instability_armed),
                unstable_path: unstable_path.clone(),
                observed: Arc::clone(&observed),
            }),
        )
        .unwrap();
        let snapshot = store.replay_authority().unwrap();
        let index = temp.path().join(".keelume/.runtime/index.json");
        let before = fs::read(&index).unwrap();

        stamp_instability_armed.store(true, Ordering::SeqCst);
        let error = store.rebuild_cache(&mut lease, &snapshot).unwrap_err();
        assert_eq!(error.code, StoreErrorCode::StaleRecoveryPlan);
        assert_eq!(
            error.detail,
            "authority file stamps changed during cache rebuild"
        );
        assert_eq!(
            *observed.lock().unwrap(),
            vec![FaultPoint::AfterCacheReplayBeforeStampCapture]
        );
        assert_eq!(fs::read(&index).unwrap(), before);

        stamp_instability_armed.store(false, Ordering::SeqCst);
        fs::remove_dir(&unstable_path).unwrap();
        store.rebuild_cache(&mut lease, &snapshot).unwrap();
        assert!(
            Store::open(StoreRoot::new(temp.path().to_owned()))
                .unwrap()
                .verified_replay_view()
                .unwrap()
                .referenced_artifacts()
                .is_empty()
        );
    }
}
