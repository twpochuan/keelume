//! Index installation and one HEAD-dereferencing ref transaction. This is a
//! live resource guard, not a serializable save grant or recovery registry.
use super::{
    durability,
    effects::{SaveObjectSyncV1, input_output},
    error::{SaveGitError, io},
    hash::{hex, parse_hex},
    index::SaveIndexImageV1,
    objects::SaveCandidateObjectsV1,
    ref_session::RefSession,
    repository::{CheckedSaveEnvironment, SaveRepositoryV1, read_regular},
    tree::invalid,
};
use crate::WorkspaceAuthority;
use keelume_model::{
    Sha256Digest,
    candidate_save::{
        SaveEffectObservationV1, SaveHeadOriginalV1, SavePathOriginalV1, SaveReflogObservationV1,
    },
};
use sha2::Digest;
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

pub struct SaveIndexRefTransactionV1<'a> {
    repository: &'a SaveRepositoryV1,
    head: &'a SaveHeadOriginalV1,
    candidate: &'a SaveCandidateObjectsV1,
    pin: &'a str,
    objects_synced: &'a SaveObjectSyncV1,
    live_before: SaveIndexImageV1,
    after: SaveIndexImageV1,
    lock: File,
    lock_path: PathBuf,
    install: Option<PathBuf>,
    session: Option<RefSession>,
    installed: bool,
    index_synced: bool,
    released: bool,
}

/// Same-invocation synchronized completion and exact own-HEAD handoff. Neither
/// external observations nor Deserialize can create this result. Recovery uses
/// confirm_completed_save to reobserve and resynchronize before receiving it.
#[derive(Debug)]
pub struct SaveCompletedV1 {
    authority: WorkspaceAuthority,
    observation: SaveEffectObservationV1,
}

impl SaveCompletedV1 {
    pub fn observation(&self) -> &SaveEffectObservationV1 {
        &self.observation
    }
    pub fn into_authority(self) -> WorkspaceAuthority {
        self.authority
    }
}

impl SaveRepositoryV1 {
    /// Caller must freshly admit this stage under its Store writer before
    /// entering. On return, caller rechecks current policy, then calls install.
    pub fn prepare_index_ref<'a>(
        &'a self,
        head: &'a SaveHeadOriginalV1,
        original_index: &SaveIndexImageV1,
        candidate: &'a SaveCandidateObjectsV1,
        pin: &'a str,
        objects_synced: &'a SaveObjectSyncV1,
    ) -> Result<SaveIndexRefTransactionV1<'a>, SaveGitError> {
        let environment = self.checked_environment()?;
        objects_synced.check(&environment, candidate)?;
        self.check_head(head)?;
        if self.observe_candidate_pin(pin)?.as_deref()
            != Some(candidate.commit().object_id.as_slice())
        {
            return Err(invalid("fixed candidate pin is missing or different"));
        }
        if candidate.parent() != head.commit.object_id
            || candidate.object_format() != self.facts().object_format
        {
            return Err(invalid("candidate parent or object format differs"));
        }
        let after_projection = original_index.project_delta(candidate.delta())?;
        let index_path = Path::new(&self.facts().index_path);
        let lock_path = with_lock(index_path);
        let lock = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    SaveGitError::LockUnavailable(lock_path.display().to_string())
                } else {
                    io(&lock_path, error)
                }
            })?;
        // Own-lock cleanup on any pre-ref failure is safe: no child exists yet.
        let before = match self.read_index() {
            Ok(before) => before,
            Err(error) => {
                remove_owned(&lock_path, &lock)?;
                return Err(error);
            }
        };
        if before.projection() != original_index.projection()
            && before.projection() != &after_projection
        {
            remove_owned(&lock_path, &lock)?;
            return Err(SaveGitError::IndexChanged(
                "locked index is neither fixed before nor after".into(),
            ));
        }
        let mut transaction = SaveIndexRefTransactionV1 {
            repository: self,
            head,
            candidate,
            pin,
            objects_synced,
            after: before.clone(),
            live_before: before,
            lock,
            lock_path,
            install: None,
            session: None,
            installed: false,
            index_synced: false,
            released: false,
        };
        if transaction.live_before.projection() == &after_projection {
            transaction.installed = true;
        } else {
            transaction.build_install()?;
        }
        #[cfg(test)]
        if let Some(target) = SWITCH_BEFORE_PREPARE.with(|fault| fault.borrow_mut().take()) {
            let result = self
                .effect_command()
                .args(["symbolic-ref", "HEAD", &target])
                .output()
                .map_err(|error| io(Path::new(&self.facts().head_path), error))?;
            if !result.status.success() {
                return Err(invalid("test HEAD switch failed"));
            }
        }
        transaction.session = Some(RefSession::spawn(self.effect_command())?);
        transaction.session.as_mut().expect("owned child").prepare(
            &hex(candidate.parent()),
            &hex(&candidate.commit().object_id),
        )?;
        // prepare:ok alone is insufficient after a pre-prepare branch switch.
        self.check_head(head)?;
        for path in [
            with_lock(Path::new(&self.facts().head_path)),
            with_lock(Path::new(&head.branch_path)),
        ] {
            if !fs::symlink_metadata(&path)
                .map_err(|error| io(&path, error))?
                .is_file()
            {
                return Err(invalid(
                    "prepared transaction lacks required HEAD/branch lock",
                ));
            }
        }
        Ok(transaction)
    }

    pub fn observe_save_effects(
        &self,
        head: &SaveHeadOriginalV1,
    ) -> Result<SaveEffectObservationV1, SaveGitError> {
        let environment = self.checked_environment()?;
        Ok(observe_checked_save_effects(&environment, head)?.facts)
    }

    /// Reconfirm an observed Git-after state without repeating object/ref/index
    /// mutation. This is also the durability step after a lost commit reply.
    /// Attempt still decides whether canonical recording remains authorized.
    pub fn confirm_completed_save(
        &self,
        head: &SaveHeadOriginalV1,
        index: &SaveIndexImageV1,
        candidate: &SaveCandidateObjectsV1,
        pin: &str,
        authority: &WorkspaceAuthority,
        originals: &[SavePathOriginalV1],
    ) -> Result<SaveCompletedV1, SaveGitError> {
        let synced = self.sync_candidate_objects(candidate)?;
        self.confirm_synced_save(head, index, candidate, pin, authority, originals, &synced)
    }

    fn confirm_synced_save(
        &self,
        head: &SaveHeadOriginalV1,
        index: &SaveIndexImageV1,
        candidate: &SaveCandidateObjectsV1,
        pin: &str,
        authority: &WorkspaceAuthority,
        originals: &[SavePathOriginalV1],
        synced: &SaveObjectSyncV1,
    ) -> Result<SaveCompletedV1, SaveGitError> {
        let environment = self.checked_environment()?;
        synced.check(&environment, candidate)?;
        self.check_worktree(authority, originals)?;
        let expected = index.project_delta(candidate.delta())?;
        let check = |facts: &SaveEffectObservationV1| -> Result<(), SaveGitError> {
            if facts.raw_head != head.raw_head
                || facts.symbolic_target != head.symbolic_target
                || facts.branch_oid != candidate.commit().object_id
                || facts.index != expected
                || facts.index_lock.is_some()
                || facts.head_lock.is_some()
                || facts.branch_lock.is_some()
                || candidate.parent() != head.commit.object_id
            {
                return Err(invalid(
                    "Git completion is not the exact unlocked after state",
                ));
            }
            if self.observe_candidate_pin(pin)?.as_deref()
                != Some(candidate.commit().object_id.as_slice())
            {
                return Err(invalid("fixed pin changed"));
            }
            Ok(())
        };
        let before_sync = observe_checked_save_effects(&environment, head)?;
        check(&before_sync.facts)?;
        self.sync_named_ref(pin)?;
        self.sync_named_ref(&head.symbolic_target)?;
        for path in [
            environment.head_path(),
            before_sync.reflog_paths[0].as_path(),
            before_sync.reflog_paths[1].as_path(),
            environment.index_path(),
        ] {
            if path.try_exists().map_err(|error| io(path, error))? {
                durability::regular(path)?;
                durability::directory(path.parent().expect("Git path parent"))?;
            }
        }
        // Synchronization is a distinct boundary: the earlier checked value
        // cannot stand for the environment or paths observed after it.
        let environment = self.checked_environment()?;
        self.check_worktree(authority, originals)?;
        let facts = observe_checked_save_effects(&environment, head)?.facts;
        check(&facts)?;
        synced.check(&environment, candidate)?;
        let keelume_model::GitHead::Branch { name, .. } = &authority.binding().head else {
            return Err(invalid("save completion requires the original branch mode"));
        };
        let before = keelume_model::GitHead::Branch {
            name: name.clone(),
            commit: keelume_model::GitCommitId::new(hex(&head.commit.object_id))
                .map_err(|_| invalid("invalid save parent"))?,
        };
        let candidate = keelume_model::GitCommitId::new(hex(&candidate.commit().object_id))
            .map_err(|_| invalid("invalid saved candidate"))?;
        let authority = authority
            .after_saved_head(&before, &candidate)
            .map_err(|e| invalid(&e.to_string()))?;
        Ok(SaveCompletedV1 {
            authority,
            observation: facts,
        })
    }
}

struct CheckedEffectObservation {
    facts: SaveEffectObservationV1,
    reflog_paths: [PathBuf; 2],
}

fn observe_checked_save_effects(
    environment: &CheckedSaveEnvironment<'_>,
    head: &SaveHeadOriginalV1,
) -> Result<CheckedEffectObservation, SaveGitError> {
    let repository = environment.repository();
    let raw_head = read_regular(environment.head_path())?;
    let symbolic = repository.read(&["symbolic-ref", "--quiet", "HEAD"])?;
    let symbolic_target = std::str::from_utf8(&symbolic)
        .map_err(|_| invalid("invalid symbolic HEAD"))?
        .strip_suffix('\n')
        .ok_or_else(|| invalid("missing HEAD delimiter"))?
        .to_owned();
    let oid = repository.read(&["show-ref", "--verify", "--hash", &head.symbolic_target])?;
    let branch_oid = parse_hex(
        std::str::from_utf8(&oid)
            .map_err(|_| invalid("invalid branch OID"))?
            .strip_suffix('\n')
            .ok_or_else(|| invalid("missing ref delimiter"))?,
        repository.facts().object_format.oid_bytes(),
    )?;
    let index = repository.read_index()?.projection().clone();
    let index_lock = optional(&with_lock(environment.index_path()))?;
    let head_lock = optional(&with_lock(environment.head_path()))?;
    let branch_lock = optional(&with_lock(Path::new(&head.branch_path)))?;
    let head_reflog_path = PathBuf::from(repository.git_path("logs/HEAD")?);
    let head_reflog = reflog(&head_reflog_path)?;
    let branch_reflog_path =
        PathBuf::from(repository.git_path(&format!("logs/{}", head.symbolic_target))?);
    let branch_reflog = reflog(&branch_reflog_path)?;
    Ok(CheckedEffectObservation {
        facts: SaveEffectObservationV1 {
            raw_head,
            symbolic_target,
            branch_oid,
            index,
            index_lock,
            head_lock,
            branch_lock,
            head_reflog,
            branch_reflog,
        },
        reflog_paths: [head_reflog_path, branch_reflog_path],
    })
}

#[cfg(test)]
thread_local! { pub(crate) static SWITCH_BEFORE_PREPARE: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) }; }

impl SaveIndexRefTransactionV1<'_> {
    fn build_install(&mut self) -> Result<(), SaveGitError> {
        let path = Path::new(&self.repository.facts().index_path);
        let parent = path
            .parent()
            .ok_or_else(|| invalid("index has no parent"))?;
        let permissions = fs::metadata(path).map_err(|error| io(path, error))?.mode() & 0o777;
        let (mut file, temp) = loop {
            let temp = parent.join(format!(
                "index.keelume-save-{}-{}",
                std::process::id(),
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(permissions)
                .open(&temp)
            {
                Ok(file) => break (file, temp),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(io(&temp, error)),
            }
        };
        self.install = Some(temp.clone());
        file.write_all(self.live_before.raw_bytes())
            .map_err(|error| io(&temp, error))?;
        drop(file);
        let mut command = self.repository.effect_command();
        command
            .args([
                "-c",
                "core.splitIndex=false",
                "-c",
                "core.untrackedCache=false",
                "update-index",
                "-z",
                "--index-info",
            ])
            .env("GIT_INDEX_FILE", &temp);
        let mut bytes = Vec::new();
        for change in self.candidate.delta() {
            let (mode, oid) = match &change.after {
                Some(after) => (after.mode, hex(&after.object_id)),
                None => (
                    0,
                    "0".repeat(self.candidate.object_format().oid_bytes() * 2),
                ),
            };
            bytes.extend_from_slice(format!("{mode:o} {oid}\t").as_bytes());
            bytes.extend_from_slice(&change.path);
            bytes.push(0);
        }
        input_output(command, &bytes)?;
        let after =
            SaveIndexImageV1::from_bytes(self.candidate.object_format(), &read_regular(&temp)?)?;
        self.live_before
            .check_postimage(&after, self.candidate.delta())?;
        self.after = after;
        Ok(())
    }

    /// Fresh W/attributes and exact HEAD are checked after both locks. The
    /// App must also freshly check clock and Attempt admission at this boundary.
    pub fn install_index(
        &mut self,
        authority: &WorkspaceAuthority,
        originals: &[SavePathOriginalV1],
    ) -> Result<(), SaveGitError> {
        self.repository.revalidate_environment()?;
        self.repository.check_head(self.head)?;
        self.repository.check_worktree(authority, originals)?;
        if self.repository.read_index()?.projection() != self.live_before.projection() {
            return Err(SaveGitError::IndexChanged(
                "index drifted under owned lock".into(),
            ));
        }
        if !self.installed {
            let temp = self
                .install
                .as_ref()
                .ok_or_else(|| invalid("missing index installation image"))?;
            let actual =
                SaveIndexImageV1::from_bytes(self.candidate.object_format(), &read_regular(temp)?)?;
            if actual.raw_bytes() != self.after.raw_bytes() {
                return Err(SaveGitError::IndexChanged(
                    "private installation image changed".into(),
                ));
            }
            durability::regular(temp)?;
            let target = Path::new(&self.repository.facts().index_path);
            fs::rename(temp, target).map_err(|error| io(target, error))?;
            self.install = None;
            self.installed = true;
            durability::directory(target.parent().expect("index parent"))?;
        } else {
            durability::regular(Path::new(&self.repository.facts().index_path))?;
            durability::directory(
                Path::new(&self.repository.facts().index_path)
                    .parent()
                    .expect("index parent"),
            )?;
        }
        self.index_synced = true;
        Ok(())
    }

    /// The error return may follow a committed ref. The child is settled and
    /// effects are observed before our live lock is removed; query the same
    /// fixed request to decide recovery. This never writes canonical state.
    pub fn commit_ref(
        mut self,
        authority: &WorkspaceAuthority,
        originals: &[SavePathOriginalV1],
    ) -> Result<SaveCompletedV1, SaveGitError> {
        if !self.installed || !self.index_synced {
            return Err(invalid(
                "index must be installed and synchronized before ref commit",
            ));
        }
        self.repository.revalidate_environment()?;
        self.repository.check_head(self.head)?;
        self.repository.check_worktree(authority, originals)?;
        if self.repository.read_index()?.projection() != self.after.projection() {
            return Err(SaveGitError::IndexChanged(
                "installed index differs before ref commit".into(),
            ));
        }
        let outcome = self.session.as_mut().expect("prepared child").finish(true);
        let observed = self.repository.observe_save_effects(self.head);
        if self.session.as_ref().is_some_and(RefSession::is_settled) && observed.is_ok() {
            self.release()?;
        }
        let facts = observed?;
        outcome?;
        if facts.raw_head != self.head.raw_head
            || facts.symbolic_target != self.head.symbolic_target
            || facts.branch_oid != self.candidate.commit().object_id
            || &facts.index != self.after.projection()
        {
            return Err(invalid("completed Git effects differ from fixed after"));
        }
        self.repository.confirm_synced_save(
            self.head,
            &self.live_before,
            self.candidate,
            self.pin,
            authority,
            originals,
            self.objects_synced,
        )
    }

    pub fn abort(mut self) -> Result<SaveEffectObservationV1, SaveGitError> {
        let result = if let Some(session) = &mut self.session {
            session.finish(false)
        } else {
            Ok(())
        };
        let observed = self.repository.observe_save_effects(self.head);
        if self.session.as_ref().is_none_or(RefSession::is_settled) && observed.is_ok() {
            self.release()?;
        }
        result?;
        observed
    }

    fn release(&mut self) -> Result<(), SaveGitError> {
        if !self.released {
            remove_owned(&self.lock_path, &self.lock)?;
            self.released = true;
        }
        Ok(())
    }
}

impl Drop for SaveIndexRefTransactionV1<'_> {
    fn drop(&mut self) {
        if let Some(session) = &mut self.session {
            if !session.is_settled() {
                let _ = session.finish(false);
                session.terminate_and_wait();
            }
        }
        if !self.released
            && self.session.as_ref().is_none_or(RefSession::is_settled)
            && self.repository.observe_save_effects(self.head).is_ok()
        {
            let _ = self.release();
        }
        if let Some(temp) = self.install.take() {
            let _ = fs::remove_file(temp);
        }
    }
}

fn with_lock(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    PathBuf::from(name)
}
fn remove_owned(path: &Path, file: &File) -> Result<(), SaveGitError> {
    let owned = file.metadata().map_err(|error| io(path, error))?;
    let current = fs::symlink_metadata(path).map_err(|error| io(path, error))?;
    if (owned.dev(), owned.ino()) != (current.dev(), current.ino()) || !current.is_file() {
        return Err(SaveGitError::LockUnavailable(path.display().to_string()));
    }
    fs::remove_file(path).map_err(|error| io(path, error))
}
fn optional(path: &Path) -> Result<Option<Vec<u8>>, SaveGitError> {
    match fs::symlink_metadata(path) {
        Ok(_) => read_regular(path).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io(path, error)),
    }
}
fn reflog(path: &Path) -> Result<Option<SaveReflogObservationV1>, SaveGitError> {
    optional(path)?
        .map(|bytes| {
            let last = bytes
                .strip_suffix(b"\n")
                .unwrap_or(&bytes)
                .rsplit(|b| *b == b'\n')
                .next()
                .unwrap_or_default()
                .to_vec();
            Ok(SaveReflogObservationV1 {
                byte_len: bytes.len() as u64,
                sha256: Sha256Digest::new(format!("sha256:{:x}", sha2::Sha256::digest(&bytes)))
                    .map_err(|_| invalid("reflog digest"))?,
                last_record: last,
            })
        })
        .transpose()
}
