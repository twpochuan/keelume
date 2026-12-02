//! Root locking and durable bootstrap filesystem operations.

use std::path::Path;

use crate::{
    error::{StoreError, StoreErrorCode},
    fsops::{FaultPoint, NoClobber},
    lock::WriterLease,
    store::Store,
};

impl Store {
    pub(crate) fn ensure_bootstrap(&self, lease: &mut WriterLease) -> Result<(), StoreError> {
        self.validate_writer_root(lease)?;
        let authority = self.root.authority_path();
        let artifacts = authority.join("artifacts");
        self.ensure_runtime_direct()?;
        let publish = authority.join(".runtime/publish");
        self.create_dir_durable(&artifacts, 0)?;
        self.ensure_bootstrap_file(&publish, &authority.join(".gitignore"), b".runtime/\n")?;
        Ok(())
    }

    pub(crate) fn ensure_runtime(&self, lease: &WriterLease) -> Result<(), StoreError> {
        self.validate_writer_lease(lease)?;
        self.ensure_runtime_direct()
    }

    fn ensure_runtime_direct(&self) -> Result<(), StoreError> {
        let authority = self.root.authority_path();
        let runtime = authority.join(".runtime");
        let publish = runtime.join("publish");
        self.create_dir_durable(&runtime, 0)?;
        self.create_dir_durable(&publish, 1)?;
        self.ensure_bootstrap_file(&publish, &runtime.join("writer.lock"), b"")
    }

    pub(crate) fn create_dir_durable(&self, path: &Path, depth: usize) -> Result<(), StoreError> {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_dir() => return Ok(()),
            Ok(_) => {
                return Err(StoreError::at_path(
                    StoreErrorCode::AlreadyInitializedDifferently,
                    path,
                    "required directory component is another entry type",
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(StoreError::io(path, error)),
        }
        let parent = path.parent().ok_or_else(|| {
            StoreError::at_path(StoreErrorCode::Io, path, "directory has no parent")
        })?;
        self.ops.create_dir(&self.io_scope, path)?;
        self.ops.sync_dir(&self.io_scope, path)?;
        self.ops.sync_dir(&self.io_scope, parent)?;
        self.ops
            .fault(FaultPoint::AfterDirectoryComponentSync(depth))?;
        Ok(())
    }

    pub(crate) fn ensure_bootstrap_file(
        &self,
        publish_dir: &Path,
        final_path: &Path,
        expected: &[u8],
    ) -> Result<(), StoreError> {
        if final_path.exists() {
            let current = self.ops.read(&self.io_scope, final_path)?;
            if current == expected {
                return Ok(());
            }
            return Err(StoreError::at_path(
                StoreErrorCode::AlreadyInitializedDifferently,
                final_path,
                "existing bootstrap authority differs from canonical bytes",
            ));
        }
        match self
            .ops
            .write_no_clobber(&self.io_scope, publish_dir, final_path, expected, true)?
        {
            NoClobber::Published => {
                let parent = final_path.parent().expect("bootstrap path has parent");
                self.ops.sync_dir(&self.io_scope, parent)?;
                self.ops.fault(FaultPoint::AfterParentSync)?;
                Ok(())
            }
            NoClobber::Exists => {
                let current = self.ops.read(&self.io_scope, final_path)?;
                if current == expected {
                    Ok(())
                } else {
                    Err(StoreError::at_path(
                        StoreErrorCode::AlreadyInitializedDifferently,
                        final_path,
                        "racing bootstrap authority differs from canonical bytes",
                    ))
                }
            }
        }
    }
}
