use keelume_core::ports::{Candidate, VcsPort};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

pub(super) fn open(checkout: &Path) -> Box<dyn VcsPort> {
    Box::new(Git {
        checkout: checkout.to_owned(),
    })
}

struct Git {
    checkout: PathBuf,
}

impl VcsPort for Git {
    fn probe(&self) -> Result<(), String> {
        let output = Command::new("git")
            .current_dir(&self.checkout)
            .arg("--version")
            .output()
            .map_err(|_| "Git is unavailable")?;
        if !output.status.success() || !output.stdout.starts_with(b"git version ") {
            return Err("Git version probe failed".into());
        }
        Ok(())
    }

    fn candidate(&self, _revision: &str) -> Result<Candidate, String> {
        Err("Git candidate identity is unavailable in Stage 0".into())
    }

    fn changed_paths(&self, _base: &str, _head: &str) -> Result<Vec<String>, String> {
        Err("Git change inspection is unavailable in Stage 0".into())
    }
}
