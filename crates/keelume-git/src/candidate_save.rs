//! Direct Git method witnesses for the NG-004 candidate-save implementation.
//!
//! This initial test-only file is not yet connected to the product module tree.
//! Standalone observations distinguish a viable held-ref method from a failed
//! assumption before implementing SaveAdmission or the public save operation.

#[cfg(test)]
mod tests {
    use std::{
        fs,
        io::{BufRead, BufReader, Write},
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        process::{Child, Command, Output, Stdio},
        sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc,
        },
        thread,
        time::Duration,
    };

    fn command(root: &Path) -> Command {
        let mut cmd = Command::new("git");
        cmd.arg("-C")
            .arg(root)
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "commit.gpgSign=false",
            ])
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("LC_ALL", "C")
            .env("GIT_AUTHOR_NAME", "NG004 method witness")
            .env("GIT_AUTHOR_EMAIL", "probe@example.invalid")
            .env("GIT_COMMITTER_NAME", "NG004 method witness")
            .env("GIT_COMMITTER_EMAIL", "probe@example.invalid")
            .env("GIT_AUTHOR_DATE", "2026-10-23T00:00:00+0000")
            .env("GIT_COMMITTER_DATE", "2026-10-23T00:00:00+0000");
        for key in [
            "GIT_DIR",
            "GIT_COMMON_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
        ] {
            cmd.env_remove(key);
        }
        cmd
    }

    struct Fixture {
        root: PathBuf,
        observations: PathBuf,
        counter: AtomicUsize,
        before: String,
        candidate: String,
    }

    struct Snapshot {
        head: Vec<u8>,
        index: Vec<u8>,
        live: Vec<u8>,
        main: String,
        locks: Vec<String>,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            // Retain synthetic fixtures, including unexpected locks and partial
            // effects. Never remove them on failure or reuse a prior run's root.
            let output = PathBuf::from(
                std::env::var_os("KEELUME_NG004_PROBE_ROOT")
                    .expect("explicit external method-observation root required"),
            );
            assert!(output.is_absolute());
            let base = output.join(name);
            fs::create_dir(&base).unwrap();
            let root = base.join("repo");
            let observations = base.join("observations");
            fs::create_dir(&root).unwrap();
            fs::create_dir(&observations).unwrap();
            let mut f = Self {
                root,
                observations,
                counter: AtomicUsize::new(0),
                before: String::new(),
                candidate: String::new(),
            };
            f.git(&["init", "-q", "-b", "main"], None);
            fs::write(f.root.join("tracked.txt"), b"base\n").unwrap();
            f.git(&["add", "--", "tracked.txt"], None);
            f.git(&["commit", "-q", "-m", "base"], None);
            f.before = f.git(&["rev-parse", "--verify", "refs/heads/main"], None);
            f.git(&["branch", "side", &f.before], None);
            fs::write(f.root.join("tracked.txt"), b"saved candidate\n").unwrap();
            let blob = f.git(
                &["hash-object", "-w", "--stdin"],
                Some(b"saved candidate\n"),
            );
            let tree = f.git(
                &["mktree"],
                Some(format!("100644 blob {blob}\ttracked.txt\n").as_bytes()),
            );
            f.candidate = f.git(
                &["commit-tree", &tree, "-p", &f.before],
                Some(b"fixed diagnostic candidate\n"),
            );
            fs::write(
                f.observations.join("fixture.txt"),
                format!("before={}\ncandidate={}\n", f.before, f.candidate),
            )
            .unwrap();
            f
        }

        fn run(&self, args: &[&str], input: Option<&[u8]>) -> Output {
            let mut child = command(&self.root)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            if let Some(input) = input {
                child.stdin.take().unwrap().write_all(input).unwrap();
            }
            drop(child.stdin.take());
            let out = child.wait_with_output().unwrap();
            let n = self.counter.fetch_add(1, Ordering::Relaxed);
            let prefix = self.observations.join(format!("command-{n:03}"));
            fs::write(
                prefix.with_extension("txt"),
                format!("args={args:?}\nstatus={:?}\n", out.status),
            )
            .unwrap();
            fs::write(prefix.with_extension("stdout"), &out.stdout).unwrap();
            fs::write(prefix.with_extension("stderr"), &out.stderr).unwrap();
            out
        }

        fn git(&self, args: &[&str], input: Option<&[u8]>) -> String {
            let out = self.run(args, input);
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap().trim_end().to_owned()
        }

        fn snapshot(&self, label: &str) -> Snapshot {
            let dir = self.observations.join(label);
            fs::create_dir(&dir).unwrap();
            for file in [
                "HEAD",
                "index",
                "refs/heads/main",
                "refs/heads/side",
                "logs/HEAD",
                "logs/refs/heads/main",
                "logs/refs/heads/side",
            ] {
                let source = self.root.join(".git").join(file);
                let target = dir.join(file);
                fs::create_dir_all(target.parent().unwrap()).unwrap();
                if source.exists() {
                    fs::copy(source, target).unwrap();
                }
            }
            let head = fs::read(self.root.join(".git/HEAD")).unwrap();
            let index = fs::read(self.root.join(".git/index")).unwrap();
            let live = fs::read(self.root.join("tracked.txt")).unwrap();
            fs::write(dir.join("live-original"), &live).unwrap();
            let main = self.git(&["rev-parse", "--verify", "refs/heads/main"], None);
            let symref = self.git(&["symbolic-ref", "--quiet", "HEAD"], None);
            let entries = self.git(&["ls-files", "--stage", "--debug"], None);
            fs::write(dir.join("entries.txt"), entries).unwrap();
            let mut locks = Vec::new();
            for file in [
                "HEAD.lock",
                "refs/heads/main.lock",
                "refs/heads/side.lock",
                "index.lock",
                "packed-refs.lock",
            ] {
                let source = self.root.join(".git").join(file);
                if source.exists() {
                    locks.push(file.to_owned());
                    let target = dir.join(file);
                    fs::create_dir_all(target.parent().unwrap()).unwrap();
                    fs::copy(source, target).unwrap();
                }
            }
            fs::write(
                dir.join("facts.txt"),
                format!("main={main}\nsymref={symref}\nlocks={locks:?}\n"),
            )
            .unwrap();
            eprintln!(
                "{} {label}: main={main}, symref={symref}, locks={locks:?}",
                self.root.display()
            );
            Snapshot {
                head,
                index,
                live,
                main,
                locks,
            }
        }
    }

    struct Transaction {
        child: Child,
        lines: mpsc::Receiver<String>,
        reader: Option<thread::JoinHandle<()>>,
        input: fs::File,
        exit_original: PathBuf,
        hook_release: Option<PathBuf>,
    }

    impl Transaction {
        fn prepare(f: &Fixture) -> Self {
            Self::prepare_with_hook(f, None)
        }

        fn prepare_with_hook(f: &Fixture, hooks: Option<&Path>) -> Self {
            Self::prepare_ref(f, hooks, "refs/heads/main")
        }

        fn prepare_ref(f: &Fixture, hooks: Option<&Path>, reference: &str) -> Self {
            let stderr = fs::File::create(f.observations.join("transaction.stderr")).unwrap();
            let mut cmd = command(&f.root);
            let hook_release = hooks.map(|_| f.observations.join("release-committed-hook"));
            if let Some(hooks) = hooks {
                cmd.arg("-c")
                    .arg(format!("core.hooksPath={}", hooks.display()))
                    .env(
                        "KEELUME_METHOD_COMMITTED",
                        f.observations.join("committed-marker"),
                    )
                    .env("KEELUME_METHOD_RELEASE", hook_release.as_ref().unwrap());
            }
            let mut child = cmd
                .args(["update-ref", "--stdin"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(stderr)
                .spawn()
                .unwrap();
            let stdout = child.stdout.take().unwrap();
            let mut original = fs::File::create(f.observations.join("transaction.stdout")).unwrap();
            let (send, lines) = mpsc::channel();
            let reader = thread::spawn(move || {
                for line in BufReader::new(stdout).lines() {
                    let line = line.unwrap();
                    writeln!(original, "{line}").unwrap();
                    let _ = send.send(line);
                }
            });
            let mut t = Self {
                child,
                lines,
                reader: Some(reader),
                input: fs::File::create(f.observations.join("transaction.stdin")).unwrap(),
                exit_original: f.observations.join("transaction.exit"),
                hook_release,
            };
            t.send("start");
            t.expect("start: ok");
            t.send(&format!("update {reference} {} {}", f.candidate, f.before));
            t.send("prepare");
            t.expect("prepare: ok");
            t
        }

        fn send(&mut self, line: &str) {
            writeln!(self.input, "{line}").unwrap();
            self.input.flush().unwrap();
            let input = self.child.stdin.as_mut().unwrap();
            writeln!(input, "{line}").unwrap();
            input.flush().unwrap();
        }

        fn expect(&self, wanted: &str) {
            assert_eq!(
                self.lines.recv_timeout(Duration::from_secs(10)).unwrap(),
                wanted
            );
        }

        fn finish(mut self, action: &str) {
            self.send(action);
            self.expect(&format!("{action}: ok"));
            drop(self.child.stdin.take());
            let status = self.child.wait().unwrap();
            fs::write(&self.exit_original, format!("{status:?}\n")).unwrap();
            assert!(status.success());
            self.reader.take().unwrap().join().unwrap();
        }

        fn kill(mut self) {
            self.child.kill().unwrap();
            let status = self.child.wait().unwrap();
            fs::write(&self.exit_original, format!("{status:?}\n")).unwrap();
            if let Some(release) = &self.hook_release {
                fs::write(release, b"release\n").unwrap();
            }
            self.reader.take().unwrap().join().unwrap();
            assert!(!status.success());
            assert!(!self.lines.try_iter().any(|line| line == "commit: ok"));
        }
    }

    impl Drop for Transaction {
        fn drop(&mut self) {
            // Kill only our synthetic child if a witness failed. Preserve its
            // locks and all originals; kill/exit is not rollback evidence.
            if self.child.try_wait().unwrap().is_none() {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
            if let Some(release) = &self.hook_release {
                let _ = fs::write(release, b"release\n");
            }
            if let Some(reader) = self.reader.take() {
                let _ = reader.join();
            }
        }
    }

    #[test]
    fn ordinary_branch_prepare_commit_keeps_index_and_live() {
        let f = Fixture::new("ordinary-commit");
        let before = f.snapshot("before");
        let t = Transaction::prepare(&f);
        let held = f.snapshot("prepared");
        assert_eq!(held.main, f.before);
        assert_eq!(held.index, before.index);
        assert_eq!(held.live, before.live);
        t.finish("commit");
        let after = f.snapshot("committed");
        assert_eq!(after.main, f.candidate);
        assert_eq!(after.index, before.index);
        assert_eq!(after.live, before.live);
        assert!(after.locks.is_empty());
    }

    #[test]
    fn ordinary_branch_prepare_abort_preserves_refs_and_originals() {
        let f = Fixture::new("ordinary-abort");
        let before = f.snapshot("before");
        let log = fs::read(f.root.join(".git/logs/refs/heads/main")).unwrap();
        let t = Transaction::prepare(&f);
        f.snapshot("prepared");
        t.finish("abort");
        let after = f.snapshot("aborted");
        assert_eq!(after.main, f.before);
        assert_eq!(after.head, before.head);
        assert_eq!(after.index, before.index);
        assert_eq!(after.live, before.live);
        assert_eq!(
            fs::read(f.root.join(".git/logs/refs/heads/main")).unwrap(),
            log
        );
        assert!(after.locks.is_empty());
    }

    fn challenge_head(name: &str, args: &[&str]) {
        let f = Fixture::new(name);
        f.snapshot("before");
        let t = Transaction::prepare(&f);
        let held = f.snapshot("prepared-last-guard");
        let intervention = f.run(args, None);
        let observed = f.snapshot("after-intervention");
        eprintln!(
            "intervention={:?}, head_changed={}, index_changed={}, live_changed={}",
            intervention.status,
            observed.head != held.head,
            observed.index != held.index,
            observed.live != held.live
        );
        t.finish("abort");
        let after = f.snapshot("aborted");
        assert_eq!(after.main, f.before);
        assert_eq!(after.live, observed.live);
        // Failure refutes this held-ref method. It must not be relabeled as
        // product success, or repaired by excluding ordinary branch support.
        assert_eq!(
            observed.head, held.head,
            "same-OID HEAD change passed the held-ref window"
        );
        // Same-tree fixture only: these assertions do not license inferring
        // zero effects from an arbitrary failed switch in the real provider.
        assert_eq!(observed.index, held.index);
        assert_eq!(observed.live, held.live);
    }

    #[test]
    fn prepared_ref_prevents_same_oid_symbolic_head_change() {
        challenge_head(
            "symbolic-switch",
            &["symbolic-ref", "HEAD", "refs/heads/side"],
        );
    }

    #[test]
    fn prepared_ref_observes_real_switch_effects_even_when_command_fails() {
        challenge_head("real-switch", &["switch", "-q", "side"]);
    }

    #[test]
    fn unheld_switches_succeed_and_preprepare_same_oid_drift_is_visible() {
        let f = Fixture::new("preprepare-switch");
        let original = f.snapshot("bound-main");
        f.git(&["symbolic-ref", "HEAD", "refs/heads/side"], None);
        assert_eq!(f.git(&["rev-parse", "HEAD"], None), f.before);
        f.git(&["symbolic-ref", "HEAD", "refs/heads/main"], None);
        f.git(&["switch", "-q", "side"], None);
        assert_eq!(f.git(&["rev-parse", "HEAD"], None), f.before);
        let t = Transaction::prepare(&f);
        let held = f.snapshot("prepared-after-head-change");
        // The fixed original symref, not just its OID, is an admission input.
        assert_ne!(held.head, original.head);
        t.finish("abort");
        let after = f.snapshot("aborted-drift");
        assert_eq!(after.main, f.before);
        assert_eq!(after.head, held.head);
        assert_eq!(after.index, held.index);
        assert_eq!(after.live, original.live);
    }

    #[test]
    fn prepared_process_kill_preserves_before_values_but_leaves_observed_locks() {
        let f = Fixture::new("prepared-kill");
        let original = f.snapshot("before");
        let t = Transaction::prepare(&f);
        f.snapshot("prepared");
        t.kill();
        let after = f.snapshot("killed");
        assert_eq!(after.main, f.before);
        assert_eq!(after.head, original.head);
        assert_eq!(after.index, original.index);
        assert_eq!(after.live, original.live);
        assert!(
            !after.locks.is_empty(),
            "this platform witness expects retained prepared locks"
        );
        // Deliberately do not remove locks: a failed child is not clean abort.
    }

    #[test]
    fn committed_ref_without_ack_is_still_an_effect() {
        let f = Fixture::new("committed-no-ack");
        let original = f.snapshot("before");
        let hooks = f.observations.join("fixture-hooks");
        fs::create_dir(&hooks).unwrap();
        let hook = hooks.join("reference-transaction");
        // Synthetic repo only. This marker observes a completed ref effect;
        // it neither changes a real host hook nor supplies product authority.
        fs::write(&hook, b"#!/bin/sh\nif [ \"$1\" = committed ]; then\n  : > \"$KEELUME_METHOD_COMMITTED\"\n  while [ ! -f \"$KEELUME_METHOD_RELEASE\" ]; do sleep 0.01; done\nfi\n").unwrap();
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o700)).unwrap();
        let mut t = Transaction::prepare_with_hook(&f, Some(&hooks));
        f.snapshot("prepared");
        t.send("commit");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !f.observations.join("committed-marker").exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "committed hook not reached"
            );
            thread::sleep(Duration::from_millis(10));
        }
        let partial = f.snapshot("ref-committed-no-ack");
        assert_eq!(partial.main, f.candidate);
        t.kill();
        let after = f.snapshot("killed-with-ref-effect");
        assert_eq!(after.main, f.candidate);
        assert_eq!(after.index, original.index);
        assert_eq!(after.live, original.live);
    }

    #[test]
    fn index_before_and_after_images_remain_distinguishable_across_install() {
        let f = Fixture::new("index-boundaries");
        let original = f.snapshot("before");
        let image = f.observations.join("prepared-index-image");
        let out = command(&f.root)
            .env("GIT_INDEX_FILE", &image)
            .args(["read-tree", &f.candidate])
            .output()
            .unwrap();
        fs::write(f.observations.join("prepare-index.stdout"), &out.stdout).unwrap();
        fs::write(f.observations.join("prepare-index.stderr"), &out.stderr).unwrap();
        assert!(out.status.success());
        let after_image = fs::read(image).unwrap();
        assert_ne!(after_image, original.index);
        Transaction::prepare(&f).finish("commit");
        f.snapshot("ref-only");
        let lock_path = f.root.join(".git/index.lock");
        let mut lock = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .unwrap();
        assert_eq!(fs::read(f.root.join(".git/index")).unwrap(), original.index);
        lock.write_all(&after_image).unwrap();
        lock.sync_all().unwrap();
        drop(lock);
        let paused = f.snapshot("index-written-not-installed");
        assert_eq!(paused.main, f.candidate);
        assert_eq!(paused.index, original.index);
        assert_eq!(fs::read(&lock_path).unwrap(), after_image);
        fs::rename(&lock_path, f.root.join(".git/index")).unwrap();
        let installed = f.snapshot("index-installed");
        assert_eq!(installed.index, after_image);
        assert_eq!(installed.live, original.live);
        // This is a fixed before/after filesystem witness, not an implemented
        // recovery policy or permission to reclaim someone else's index.lock.
    }

    struct ProbeIndexEntry {
        path: Vec<u8>,
        fields: Vec<u8>,
        encoded: Vec<u8>,
    }

    // Diagnostic decoding of these controlled SHA-1 fixtures only. This does
    // not validate checksums/extensions or qualify a production index parser.
    fn probe_index_entries(bytes: &[u8]) -> Vec<ProbeIndexEntry> {
        assert_eq!(&bytes[..4], b"DIRC");
        let version = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
        assert!((2..=4).contains(&version));
        let count = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
        let mut offset = 12;
        let mut previous = Vec::new();
        let mut entries = Vec::new();
        for _ in 0..count {
            let start = offset;
            let flags = u16::from_be_bytes(bytes[start + 60..start + 62].try_into().unwrap());
            offset += 62 + if flags & 0x4000 != 0 { 2 } else { 0 };
            let fields = bytes[start..offset].to_vec();
            let mut path = Vec::new();
            if version == 4 {
                let mut byte = bytes[offset];
                offset += 1;
                let mut remove = usize::from(byte & 0x7f);
                while byte & 0x80 != 0 {
                    byte = bytes[offset];
                    offset += 1;
                    remove = ((remove + 1) << 7) + usize::from(byte & 0x7f);
                }
                path.extend_from_slice(&previous[..previous.len() - remove]);
            }
            let end = offset + bytes[offset..].iter().position(|b| *b == 0).unwrap();
            path.extend_from_slice(&bytes[offset..end]);
            offset = end + 1;
            if version != 4 {
                offset = start + (offset - start).next_multiple_of(8);
            }
            previous = path.clone();
            entries.push(ProbeIndexEntry {
                path,
                fields,
                encoded: bytes[start..offset].to_vec(),
            });
        }
        entries
    }

    #[test]
    fn copied_index_delta_preserves_unrelated_fields_across_v2_v3_v4() {
        for version in [2, 3, 4] {
            let f = Fixture::new(&format!("index-copy-v{version}"));
            fs::create_dir(f.root.join("dir")).unwrap();
            for name in ["aa", "ab", "ac"] {
                fs::write(f.root.join("dir").join(name), b"original\n").unwrap();
            }
            f.git(&["add", "--", "dir"], None);
            f.git(&["commit", "-qm", "additional index entries"], None);
            fs::write(f.root.join("dir/ac"), b"unrelated staged original\n").unwrap();
            f.git(&["add", "--", "dir/ac"], None);
            f.git(&["update-index", "--assume-unchanged", "dir/ac"], None);
            if version >= 3 {
                f.git(&["update-index", "--skip-worktree", "dir/ab"], None);
                fs::write(f.root.join("dir/ad"), b"unrelated intent-to-add\n").unwrap();
                f.git(&["add", "--intent-to-add", "--", "dir/ad"], None);
            }
            f.git(&["update-index", "--untracked-cache"], None);
            f.git(
                &["update-index", &format!("--index-version={version}")],
                None,
            );
            let index = f.root.join(".git/index");
            let before = fs::read(&index).unwrap();
            assert_eq!(
                u32::from_be_bytes(before[4..8].try_into().unwrap()),
                version
            );
            fs::write(f.observations.join("index-before"), &before).unwrap();
            let before_entries = probe_index_entries(&before);
            // A normal status may refresh stat without changing the index's
            // declared content. Save comparison must distinguish those facts.
            fs::write(f.root.join("dir/aa"), b"original\n").unwrap();
            fs::File::open(f.root.join("dir/aa"))
                .unwrap()
                .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_600_000_000))
                .unwrap();
            let status = command(&f.root)
                .env("GIT_OPTIONAL_LOCKS", "1")
                .args(["status", "--porcelain=v1", "--untracked-files=no"])
                .output()
                .unwrap();
            assert!(status.status.success());
            let refreshed = fs::read(&index).unwrap();
            fs::write(f.observations.join("index-after-status"), &refreshed).unwrap();
            assert!(
                refreshed != before,
                "normal status did not refresh this fixture"
            );
            let refreshed_entries = probe_index_entries(&refreshed);
            assert_eq!(refreshed_entries.len(), before_entries.len());
            for (old, new) in before_entries.iter().zip(&refreshed_entries) {
                assert_eq!(old.path, new.path);
                assert_eq!(old.fields[24..28], new.fields[24..28]); // mode
                assert_eq!(old.fields[40..], new.fields[40..]); // OID/stage/flags
            }
            let before = refreshed;
            let before_entries = refreshed_entries;
            let copy = f.observations.join("working-index-copy");
            fs::write(&copy, &before).unwrap();
            let mut child = command(&f.root)
                .args(["-c", "core.fsmonitor=false", "update-index", "--index-info"])
                .env("GIT_INDEX_FILE", &copy)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(b"0 0000000000000000000000000000000000000000\tdir/aa\n")
                .unwrap();
            let result = child.wait_with_output().unwrap();
            fs::write(f.observations.join("copy-update.stderr"), &result.stderr).unwrap();
            assert!(result.status.success());
            assert_eq!(fs::read(&index).unwrap(), before, "live index was changed");
            assert_eq!(fs::read(f.root.join("dir/aa")).unwrap(), b"original\n");
            let after = fs::read(copy).unwrap();
            let after_entries = probe_index_entries(&after);
            assert_eq!(after_entries.len() + 1, before_entries.len());
            let mut changed_representation = Vec::new();
            for old in before_entries
                .iter()
                .filter(|entry| entry.path != b"dir/aa")
            {
                let new = after_entries
                    .iter()
                    .find(|entry| entry.path == old.path)
                    .unwrap();
                assert_eq!(
                    new.fields, old.fields,
                    "unrelated entry fields/stat changed"
                );
                if new.encoded != old.encoded {
                    changed_representation.push(String::from_utf8(old.path.clone()).unwrap());
                }
            }
            if version == 4 {
                assert!(changed_representation.iter().any(|path| path == "dir/ab"));
            } else {
                assert!(changed_representation.is_empty());
            }
            fs::write(f.observations.join("result.txt"), format!(
                "version={version}\nstatus_changed_bytes_not_semantics=true\nunrelated_fields_and_stat_equal=true\nchanged_encoded_entries={changed_representation:?}\nlive_index_unchanged=true\n"
            )).unwrap();
        }
    }

    #[test]
    fn different_tree_switch_is_stopped_before_worktree_by_held_index_lock() {
        for hold_index in [false, true] {
            let f = Fixture::new(if hold_index {
                "switch-index-held"
            } else {
                "switch-index-unheld"
            });
            f.git(
                &["update-ref", "refs/heads/side", &f.candidate, &f.before],
                None,
            );
            fs::write(f.root.join("tracked.txt"), b"base\n").unwrap();
            f.git(&["update-index", "--refresh"], None);
            let before = f.snapshot("before");
            let lock_path = f.root.join(".git/index.lock");
            let index_lock = hold_index.then(|| {
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&lock_path)
                    .unwrap()
            });
            let t = Transaction::prepare(&f);
            let result = f.run(&["switch", "-q", "side"], None);
            let after = f.snapshot("after-switch");
            assert!(!result.status.success());
            assert_eq!(after.head, before.head);
            if hold_index {
                assert_eq!(after.index, before.index);
                assert_eq!(after.live, before.live);
            }
            fs::write(
                f.observations.join("result.txt"),
                format!(
                    "index_lock_held={hold_index}\nindex_changed={}\nworktree_changed={}\n",
                    after.index != before.index,
                    after.live != before.live,
                ),
            )
            .unwrap();
            t.finish("abort");
            drop(index_lock);
            // Retain this fixture's lock too: the probe grants no automatic
            // lock ownership/recovery rule to the product.
        }
    }

    // Diagnostic SHA-1 extension extraction only. Product decoding must also
    // validate the checksum, all lengths/flags and every supported extension.
    fn probe_index_extension(bytes: &[u8], signature: &[u8; 4]) -> Option<Vec<u8>> {
        let mut offset = 12
            + probe_index_entries(bytes)
                .iter()
                .map(|entry| entry.encoded.len())
                .sum::<usize>();
        while offset < bytes.len() - 20 {
            let size =
                u32::from_be_bytes(bytes[offset + 4..offset + 8].try_into().unwrap()) as usize;
            let data = &bytes[offset + 8..offset + 8 + size];
            if &bytes[offset..offset + 4] == signature {
                return Some(data.to_vec());
            }
            offset += 8 + size;
        }
        assert_eq!(offset, bytes.len() - 20);
        None
    }

    fn update_index_copy(f: &Fixture, path: &Path, input: &[u8]) {
        let mut child = command(&f.root)
            .args(["-c", "core.fsmonitor=false", "update-index", "--index-info"])
            .env("GIT_INDEX_FILE", path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let output = child.wait_with_output().unwrap();
        fs::write(path.with_extension("stderr"), &output.stderr).unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn copied_index_delta_preserves_unrelated_resolve_undo() {
        let f = Fixture::new("index-resolve-undo");
        let base = f.git(&["rev-parse", &format!("{}:tracked.txt", f.before)], None);
        let changed = f.git(
            &["rev-parse", &format!("{}:tracked.txt", f.candidate)],
            None,
        );
        let other = f.git(
            &["hash-object", "-w", "--stdin"],
            Some(b"other resolution\n"),
        );
        f.git(&["update-index", "--index-info"], Some(format!(
            "100644 {base} 1\tresolved.txt\n100644 {changed} 2\tresolved.txt\n100644 {other} 3\tresolved.txt\n"
        ).as_bytes()));
        fs::write(f.root.join("resolved.txt"), b"resolved by user\n").unwrap();
        f.git(&["add", "--", "resolved.txt"], None);
        f.git(
            &["update-index", "--index-version=4", "--untracked-cache"],
            None,
        );
        let index = f.root.join(".git/index");
        let before = fs::read(&index).unwrap();
        let undo = probe_index_extension(&before, b"REUC").expect("actual Git resolve-undo");
        assert!(!undo.is_empty());
        fs::write(f.observations.join("index-before"), &before).unwrap();
        let copy = f.observations.join("working-index-copy");
        fs::write(&copy, &before).unwrap();
        update_index_copy(
            &f,
            &copy,
            format!("100644 {changed}\ttracked.txt\n").as_bytes(),
        );
        let after = fs::read(&copy).unwrap();
        assert_eq!(probe_index_extension(&after, b"REUC"), Some(undo));
        let old_entries = probe_index_entries(&before);
        let new_entries = probe_index_entries(&after);
        assert_eq!(
            old_entries
                .iter()
                .find(|e| e.path == b"resolved.txt")
                .unwrap()
                .fields,
            new_entries
                .iter()
                .find(|e| e.path == b"resolved.txt")
                .unwrap()
                .fields
        );
        assert_eq!(fs::read(&index).unwrap(), before);
        fs::write(
            f.observations.join("result.txt"),
            b"unrelated_REUC_and_decoded_entry_preserved=true\nlive_index_unchanged=true\n",
        )
        .unwrap();
    }

    #[test]
    fn linked_worktree_index_first_keeps_owned_lock_through_ref_commit() {
        let mut f = Fixture::new("linked-index-first");
        let linked = f.root.parent().unwrap().join("linked");
        f.git(
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "linked",
                linked.to_str().unwrap(),
                &f.before,
            ],
            None,
        );
        f.root = linked;
        assert!(f.root.join(".git").is_file());
        let git_path = |name: &str| {
            let path = PathBuf::from(f.git(&["rev-parse", "--git-path", name], None));
            if path.is_absolute() {
                path
            } else {
                f.root.join(path)
            }
        };
        let index = git_path("index");
        let head = git_path("HEAD");
        let branch = git_path("refs/heads/linked");
        let lock_path = index.with_extension("lock");
        let head_lock = head.with_extension("lock");
        let branch_lock = branch.with_extension("lock");
        assert!(!head_lock.exists() && !branch_lock.exists());
        fs::write(f.root.join("tracked.txt"), b"saved candidate\n").unwrap();
        let live = fs::read(f.root.join("tracked.txt")).unwrap();
        let before = fs::read(&index).unwrap();
        fs::write(f.observations.join("index-before"), &before).unwrap();
        let copy = f.observations.join("working-index-copy");
        fs::write(&copy, &before).unwrap();
        let blob = f.git(
            &["rev-parse", &format!("{}:tracked.txt", f.candidate)],
            None,
        );
        update_index_copy(
            &f,
            &copy,
            format!("100644 {blob}\ttracked.txt\n").as_bytes(),
        );
        let after = fs::read(&copy).unwrap();
        let mut lock = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .unwrap();
        lock.write_all(&after).unwrap();
        lock.sync_all().unwrap();
        let transaction = Transaction::prepare_ref(&f, None, "HEAD");
        assert!(head_lock.exists() && branch_lock.exists());
        assert_eq!(fs::read(&head).unwrap(), b"ref: refs/heads/linked\n");
        assert_eq!(f.git(&["rev-parse", "HEAD"], None), f.before);
        // Keep index.lock; rename a separate same-directory installation file.
        let install = index.with_extension("ng004-install");
        fs::copy(&lock_path, &install).unwrap();
        fs::File::open(&install).unwrap().sync_all().unwrap();
        fs::rename(&install, &index).unwrap();
        fs::File::open(index.parent().unwrap())
            .unwrap()
            .sync_all()
            .unwrap();
        assert!(lock_path.exists());
        assert_eq!(fs::read(&index).unwrap(), after);
        assert_eq!(
            f.git(&["diff", "--cached", "--name-only"], None),
            "tracked.txt"
        );
        assert!(!f.run(&["update-index", "--refresh"], None).status.success());
        assert!(
            !f.run(&["symbolic-ref", "HEAD", "refs/heads/side"], None)
                .status
                .success()
        );
        transaction.finish("commit");
        assert_eq!(f.git(&["rev-parse", "HEAD"], None), f.candidate);
        assert_eq!(fs::read(&index).unwrap(), after);
        assert_eq!(fs::read(f.root.join("tracked.txt")).unwrap(), live);
        assert!(lock_path.exists());
        drop(lock);
        fs::remove_file(&lock_path).unwrap(); // known live owner, not crash recovery
        fs::write(f.observations.join("result.txt"), format!(
            "index={index:?}\nHEAD={head:?}\nbranch={branch:?}\nindex_first_with_owned_lock=true\nworktree_unchanged=true\n"
        )).unwrap();
    }

    #[test]
    fn dereferenced_head_transaction_checks_exact_branch_before_effects() {
        for switched in [false, true] {
            let f = Fixture::new(if switched {
                "head-deref-preprepare-switch"
            } else {
                "head-deref-commit"
            });
            if switched {
                f.git(&["symbolic-ref", "HEAD", "refs/heads/side"], None);
            }
            let before = f.snapshot("before");
            let transaction = Transaction::prepare_ref(&f, None, "HEAD");
            let held = f.snapshot("prepared");
            assert!(held.locks.iter().any(|name| name == "HEAD.lock"));
            assert!(held.locks.iter().any(|name| name
                == if switched {
                    "refs/heads/side.lock"
                } else {
                    "refs/heads/main.lock"
                }));
            let expected_branch = b"ref: refs/heads/main\n";
            if held.head != expected_branch {
                assert!(switched);
                transaction.finish("abort");
                let after = f.snapshot("refused");
                assert_eq!(after.head, before.head);
                assert_eq!(after.main, before.main);
                assert_eq!(after.index, before.index);
                assert_eq!(after.live, before.live);
                assert_eq!(f.git(&["rev-parse", "refs/heads/side"], None), f.before);
                assert!(after.locks.is_empty());
            } else {
                assert!(!switched);
                assert!(
                    !f.run(&["symbolic-ref", "HEAD", "refs/heads/side"], None)
                        .status
                        .success()
                );
                transaction.finish("commit");
                let after = f.snapshot("committed");
                assert_eq!(after.head, before.head); // remains symbolic, not detached
                assert_eq!(after.main, f.candidate);
                assert_eq!(after.index, before.index);
                assert_eq!(after.live, before.live);
                assert!(after.locks.is_empty());
            }
        }
    }
}
