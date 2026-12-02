//! Actual public native + adapter runs, including concurrent Abort and source drift.
//! CLI signal and outer-process crash witnesses live in cli_generation_contract.
//! Retirement tests use synthetic repositories
//! and actual public cleanup followed by a separate Git clone.
use crate::{
    evidence::run::{self, EvidenceRunCancellation, VerificationRunRequestV1},
    work_package_spec::live_candidate_contract::{
        Fixture, prepared_dependent_evidence_fixture, prepared_evidence_fixture,
        prepared_h1_evidence_fixture, prepared_material_evidence_fixture,
        submit_prepared_evidence_fixture, submitted_evidence_fixture,
    },
};
use keelume_model::{
    AttemptId,
    event::{OperationAddress, OperationKey},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const NATIVE: &str = r#"import json, os, pathlib, platform, shutil, sys
counter = pathlib.Path(os.environ['TMPDIR']) / 'native.launches'
with counter.open('a') as output:
    output.write('launch\n')
number = len(counter.read_text().splitlines())
checks_a = [
    pathlib.Path('src/work_package-0.rs').read_text() == '// implemented\n',
    os.environ.get('ROLE') == 'native',
    os.environ.get('NEEDED_VALUE') == 'native-required',
    os.environ.get('PATH') == '/ng006-no-tools',
    os.environ.get('NG006_PARENT_SENTINEL') is None,
    shutil.which('cargo') is None and shutil.which('rustc') is None,
    sys.argv == ['fixtures/native.py'],
]
checks_b = [2 + 2 == 4, number <= int(os.environ['PASS_RUNS'])]
result = {'raw_marker':'ng006_native_raw_not_canonical_5742',
    'version':platform.python_version(), 'executable':str(pathlib.Path(sys.executable).resolve()),
    'argv':sys.argv, 'cwd':os.getcwd(),
    'selected_environment':{key:os.environ.get(key) for key in ['ROLE','NEEDED_VALUE','PATH','NG006_PARENT_SENTINEL']},
    'tests':{'V-A':all(checks_a),'V-B':all(checks_b)},
    'assertions':{'V-A':len(checks_a),'V-B':len(checks_b)}}
print(json.dumps(result), flush=True)
sys.exit(0 if all(checks_a) and all(checks_b) else 7)
"#;

const ADAPTER: &str = r#"import hashlib, json, os, pathlib, platform, shutil, sys
counter = pathlib.Path(os.environ['TMPDIR']) / 'adapter.launches'
with counter.open('a') as output:
    output.write('launch\n')
assert os.environ.get('ROLE') == 'adapter'
assert os.environ.get('NEEDED_VALUE') == 'adapter-required'
assert os.environ.get('PATH') == '/ng006-no-tools'
assert os.environ.get('NG006_PARENT_SENTINEL') is None
assert shutil.which('cargo') is None and shutil.which('rustc') is None
assert sys.argv == ['fixtures/adapter.py']
print(json.dumps({'executable':str(pathlib.Path(sys.executable).resolve()),'argv':sys.argv,'cwd':os.getcwd(),
    'selected_environment':{key:os.environ.get(key) for key in ['ROLE','NEEDED_VALUE','PATH','NG006_PARENT_SENTINEL']}}),
    file=sys.stderr, flush=True)
header = json.loads(sys.stdin.buffer.readline())
assert header['kind'] == 'evidence_adapter_input' and header['schema_version'] == 1
stdout = sys.stdin.buffer.read(header['stdout_length'])
stderr = sys.stdin.buffer.read(header['stderr_length'])
assert len(stdout) == header['stdout_length'] and len(stderr) == header['stderr_length']
stdout_digest = 'sha256:' + hashlib.sha256(stdout).hexdigest()
stderr_digest = 'sha256:' + hashlib.sha256(stderr).hexdigest()
assert stdout_digest == header['native']['stdout']['digest']
assert stderr_digest == header['native']['stderr']['digest']
native = json.loads(stdout)
tests = []
for identifier in ['V-A','V-B']:
    if identifier == 'V-B' and os.environ['OMIT_B'] == '1':
        continue
    tests.append({'verification_id':identifier,'test_id':'native-' + identifier,
        'termination':'passed' if native['tests'][identifier] else 'failed',
        'assertions':native['assertions'][identifier]})
result = {'protocol':'keelume/1','schema_version':1,'kind':'neutral_evidence_observation',
    'run_binding_root':header['run_binding_root'],
    'native_stdout_digest':stdout_digest,'native_stderr_digest':stderr_digest,
    'native_version':{'status':'observed','value':native['version'],'source':'native_self_report'},
    'adapter_version':{'status':'observed','value':platform.python_version(),'source':'adapter_self_report'},
    'tests':tests,'limitations':[
        'Child self-report is observed output, not authentication of arbitrary adapters.',
        'Nonhermetic fixture: the launch counter in declared TMPDIR controls the second native outcome.'
    ]}
print(json.dumps(result), flush=True)
"#;

fn hash(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}
#[cfg(unix)]
#[test]
fn material_input_distinguishes_open_roles_and_observes_normal_bytes() {
    use crate::evidence::originals::{observe_input, open_material_directory};
    use std::os::unix::fs::symlink;

    let fixture = crate::test_support::planning::Fixture::new();
    let reports = ".keelume/materials/reports";
    let parent = fixture.root.join(reports);
    fs::create_dir_all(&parent).unwrap();
    let bytes = b"private material contents\n";
    fs::write(parent.join("control.txt"), bytes).unwrap();
    let observe = |name: &str| observe_input(&fixture.authority, &format!("{reports}/{name}"));

    let control = observe("control.txt");
    assert_eq!(control.error, None);
    assert_eq!(control.byte_length, Some(bytes.len() as u64));
    assert_eq!(control.digest.unwrap().as_str(), hash(bytes));

    let missing = std::io::Error::from_raw_os_error(libc::ENOENT);
    for (name, role) in [
        ("absent-dir/control.txt", "directory component"),
        ("absent-private-file", "final file"),
    ] {
        let failed = observe(name);
        assert_eq!(
            failed.error.unwrap(),
            format!("cli:evidence_execution: material {role} no-follow open failed: {missing}")
        );
        assert_eq!((failed.digest, failed.byte_length), (None, None));
    }

    symlink(&parent, parent.join("linked-dir")).unwrap();
    symlink("control.txt", parent.join("linked-file")).unwrap();
    for name in ["linked-dir/control.txt", "linked-file"] {
        let refused = observe(name);
        assert!(refused.error.is_some());
        assert_eq!((refused.digest, refused.byte_length), (None, None));
    }
    assert_eq!(fs::read(parent.join("control.txt")).unwrap(), bytes);

    let root_error =
        open_material_directory(&parent.join("absent-root"), Path::new("")).unwrap_err();
    assert_eq!(root_error.code(), "io");
    assert_eq!(root_error.stage(), Some("evidence_material_root"));
    assert_eq!(root_error.object()["raw_os_error"], libc::ENOENT);
}

fn python() -> (PathBuf, String) {
    let executable = [
        "/opt/homebrew/opt/python@3.12/bin/python3.12",
        "/usr/bin/python3",
        "/usr/local/bin/python3",
    ]
    .into_iter()
    .find_map(|path| fs::canonicalize(path).ok())
    .expect("controlled fixture requires Python 3");
    let version = Command::new(&executable)
        .args(["-c", "import platform; print(platform.python_version())"])
        .output()
        .expect("observe actual fixture tool version during setup");
    assert!(version.status.success());
    (
        executable,
        String::from_utf8(version.stdout).unwrap().trim().to_owned(),
    )
}
pub(crate) struct ControlledFixture {
    pub(crate) fixture: Fixture,
    pub(crate) attempt: AttemptId,
    pub(crate) execution: tempfile::TempDir,
    executable: PathBuf,
    manifest_path: &'static str,
}
enum ControlledFixtureKind {
    Submitted,
    SubmittedMaterials(bool),
    Unsubmitted(usize),
    H1,
    SuccessorJourney,
}

impl ControlledFixture {
    fn new(omit_b: bool) -> Self {
        Self::with_expected_source(omit_b, "// implemented\n")
    }
    fn with_expected_source(omit_b: bool, expected_source: &str) -> Self {
        Self::with_contract(omit_b, expected_source, 3, 1, None)
    }

    // Parameters describe the committed fixture before Start/Submit. A larger
    // read set is real input: native assertions read every added data file.
    pub(crate) fn with_contract(
        omit_b: bool,
        expected_source: &str,
        read_path_count: usize,
        pass_runs: usize,
        max_age_ms: Option<u64>,
    ) -> Self {
        Self::with_process_barriers(
            omit_b,
            expected_source,
            read_path_count,
            pass_runs,
            max_age_ms,
            (1, true),
            (false, false),
        )
    }

    /// Cost collectors begin their measured Attempt lifecycle themselves.
    pub(crate) fn unsubmitted_contract(
        expected_source: &str,
        read_path_count: usize,
        pass_runs: usize,
        work_package_count: usize,
    ) -> Self {
        Self::with_process_barriers(
            false,
            expected_source,
            read_path_count,
            pass_runs,
            None,
            (work_package_count, false),
            (false, false),
        )
    }

    /// Separate H1 policy fixture; one diagnostic run and twelve full runs
    /// share the same 64-path contract without changing the targeted defaults.
    pub(crate) fn unsubmitted_h1_contract(
        expected_source: &str,
        read_path_count: usize,
        pass_runs: usize,
    ) -> Self {
        assert_eq!(read_path_count, 64, "H1 keeps the declared read-path shape");
        Self::with_fixture_kind(
            false,
            expected_source,
            read_path_count,
            pass_runs,
            None,
            ControlledFixtureKind::H1,
            (false, false),
        )
    }

    fn with_process_barriers(
        omit_b: bool,
        expected_source: &str,
        read_path_count: usize,
        pass_runs: usize,
        max_age_ms: Option<u64>,
        lifecycle: (usize, bool),
        process_barriers: (bool, bool),
    ) -> Self {
        let (work_package_count, submitted) = lifecycle;
        let kind = if submitted {
            assert_eq!(work_package_count, 1);
            ControlledFixtureKind::Submitted
        } else {
            ControlledFixtureKind::Unsubmitted(work_package_count)
        };
        Self::with_fixture_kind(
            omit_b,
            expected_source,
            read_path_count,
            pass_runs,
            max_age_ms,
            kind,
            process_barriers,
        )
    }

    fn with_fixture_kind(
        omit_b: bool,
        expected_source: &str,
        read_path_count: usize,
        pass_runs: usize,
        max_age_ms: Option<u64>,
        kind: ControlledFixtureKind,
        process_barriers: (bool, bool),
    ) -> Self {
        let h1 = matches!(&kind, ControlledFixtureKind::H1);
        let materials = matches!(&kind, ControlledFixtureKind::SubmittedMaterials(_));
        let manifest_path = if materials {
            ".keelume/materials/reports/controlled-manifest.json"
        } else {
            "fixtures/manifest.json"
        };
        let successor_journey = matches!(&kind, ControlledFixtureKind::SuccessorJourney);
        let (native_barrier, adapter_barrier) = process_barriers;
        assert!(read_path_count >= 3 && pass_runs > 0);
        assert!(max_age_ms.is_none_or(|age| age > 0));
        let extra_files = (0..read_path_count - 3)
            .map(|index| {
                (
                    format!("fixtures/data-{index:04}.txt"),
                    format!("ng006-read-input-{index}\n").into_bytes(),
                )
            })
            .collect::<Vec<_>>();
        // The manifest is committed before Start. A review-cycle fixture can
        // describe the correction which the implementer must still deliver.
        let mut native = NATIVE.replace(
            "'// implemented\\n'",
            &serde_json::to_string(expected_source).unwrap(),
        );
        if successor_journey {
            // Declared before Start: only actual native launch two fails; a
            // later run really executes the same assertions again.
            native = native.replace("number <= int(os.environ['PASS_RUNS'])", "number != 2");
        }
        if !extra_files.is_empty() {
            let checks = extra_files
                .iter()
                .map(|(path, bytes)| {
                    format!(
                        "pathlib.Path({}).read_text() == {}",
                        serde_json::to_string(path).unwrap(),
                        serde_json::to_string(std::str::from_utf8(bytes).unwrap()).unwrap(),
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            native = native.replace(
                "result = {'raw_marker'",
                &format!("checks_a.extend([{checks}])\nresult = {{'raw_marker'"),
            );
        }
        // Cost cohorts have no external outcome-control input. Keep the
        // launch counter only as an observation; default three-path fault
        // fixtures still deliberately fail after their declared success count.
        let mut adapter = if read_path_count > 3 {
            native = native.replace(
                "number <= int(os.environ['PASS_RUNS'])",
                &format!(
                    "pathlib.Path('src/work_package-0.rs').read_text() == {}",
                    serde_json::to_string(expected_source).unwrap()
                ),
            );
            ADAPTER.replace(
                "Nonhermetic fixture: the launch counter in declared TMPDIR controls the second native outcome.",
                "The launch counter is observation-only; outcomes use fixed declared repository inputs and real process checks.",
            )
        } else {
            ADAPTER.to_owned()
        };
        if native_barrier {
            // Compute the assertions and emit real output before the parent
            // changes the source. Keep the change until post-run observation.
            // Publish the complete marker before its final path becomes visible.
            native = native.replace(
                "sys.exit(0 if all(checks_a) and all(checks_b) else 7)",
                r#"import time
directory = pathlib.Path(os.environ['TMPDIR'])
(directory / 'native.ready.tmp').write_text('ready')
(directory / 'native.ready.tmp').replace(directory / 'native.ready')
deadline = time.monotonic() + 110
while not (directory / 'native.release').exists():
    if time.monotonic() >= deadline:
        sys.exit(89)
    time.sleep(0.01)
sys.exit(0 if all(checks_a) and all(checks_b) else 7)"#,
            );
        }
        if adapter_barrier {
            // Emit actual neutral output before waiting for the parent to
            // hold the writer at the final-observation boundary.
            // Use the same complete-marker publication as the native barrier.
            adapter.push_str(
                r#"import time
directory = pathlib.Path(os.environ['TMPDIR'])
(directory / 'adapter.ready.tmp').write_text('ready')
(directory / 'adapter.ready.tmp').replace(directory / 'adapter.ready')
deadline = time.monotonic() + 110
while not (directory / 'adapter.release').exists():
    if time.monotonic() >= deadline:
        sys.exit(89)
    time.sleep(0.01)
"#,
            );
        }
        let execution = tempfile::tempdir().unwrap();
        let (executable, version) = python();
        let executable_digest = hash(&fs::read(&executable).unwrap());
        let command = |role: &str, script: &str| {
            json!({
                "executable":executable,"argv":[script],"cwd":".",
                "environment":{"PATH":"/ng006-no-tools","TMPDIR":execution.path(),"ROLE":role,
                    "NEEDED_VALUE":format!("{role}-required"),"PASS_RUNS":pass_runs.to_string(),"OMIT_B":if omit_b {"1"} else {"0"}},
                "executable_digest":executable_digest,"declared_version":version,
            })
        };
        let limits = json!({"max_stdout_bytes":262144,"max_stderr_bytes":262144,
            "timeout_ms":if native_barrier || adapter_barrier {120000} else {10000},"termination_grace_ms":1000,"drain_timeout_ms":1000});
        let mut read_set = vec![
            json!({"path":"fixtures/native.py","digest":hash(native.as_bytes()),"byte_length":native.len()}),
            json!({"path":"fixtures/adapter.py","digest":hash(adapter.as_bytes()),"byte_length":adapter.len()}),
            json!({"path":"src/work_package-0.rs","digest":hash(expected_source.as_bytes()),"byte_length":expected_source.len()}),
        ];
        read_set.extend(extra_files.iter().map(
            |(path, bytes)| json!({"path":path,"digest":hash(bytes),"byte_length":bytes.len()}),
        ));
        assert_eq!(read_set.len(), read_path_count);
        let b_class = if h1 { "runtime" } else { "targeted" };
        let b_prerequisites = if h1 { vec!["V-A"] } else { Vec::new() };
        let manifest = serde_json::to_vec(&json!({
            "protocol":"keelume/1","schema_version":1,"kind":"controlled_verification_manifest",
            "native":command("native","fixtures/native.py"),"adapter":command("adapter","fixtures/adapter.py"),
            "native_limits":limits,"adapter_limits":limits,
            "read_set":read_set,
            "verifications":[
                {"verification_id":"V-A","test_ids":["native-V-A"],"class":"targeted","max_age_ms":max_age_ms,"resample_after_unix_ms":null,"prerequisites":[]},
                {"verification_id":"V-B","test_ids":["native-V-B"],"class":b_class,"max_age_ms":max_age_ms,"resample_after_unix_ms":null,"prerequisites":b_prerequisites}
            ]
        })).unwrap();
        // A separate precommitted manifest gives the downstream its own actual
        // run without inheriting D's deliberately failing second-launch oracle.
        let downstream = successor_journey.then(|| {
            let native = NATIVE
                .replace("'// implemented\\n'", &serde_json::to_string(expected_source).unwrap())
                .replace("'fixtures/native.py'", "'fixtures/downstream-native.py'")
                .replace("result = {'raw_marker'", "checks_a.append(pathlib.Path('src/work_package-1.rs').read_text() == '// implemented\\n')\nresult = {'raw_marker'");
            let mut consumer: Value = serde_json::from_slice(&manifest).unwrap();
            consumer["native"] = command("native", "fixtures/downstream-native.py");
            consumer["read_set"][0] = json!({"path":"fixtures/downstream-native.py",
                "digest":hash(native.as_bytes()),"byte_length":native.len()});
            consumer["read_set"].as_array_mut().unwrap().push(json!({"path":"src/work_package-1.rs",
                "digest":hash(b"// implemented\n"),"byte_length":b"// implemented\n".len()}));
            (native, serde_json::to_vec(&consumer).unwrap())
        });
        let mut files = vec![
            ("fixtures/native.py", native.as_bytes()),
            ("fixtures/adapter.py", adapter.as_bytes()),
            ("fixtures/manifest.json", manifest.as_slice()),
        ];
        if let Some((native, manifest)) = &downstream {
            files.push(("fixtures/downstream-native.py", native.as_bytes()));
            files.push(("fixtures/downstream-manifest.json", manifest.as_slice()));
        }
        files.extend(
            extra_files
                .iter()
                .map(|(path, bytes)| (path.as_str(), bytes.as_slice())),
        );
        let (fixture, attempt) = match kind {
            ControlledFixtureKind::Submitted => submitted_evidence_fixture(&files),
            ControlledFixtureKind::SubmittedMaterials(split) => {
                let fixture = prepared_material_evidence_fixture(
                    split,
                    ".keelume/materials/evidence/runs",
                    |root| {
                        let material_path = ".keelume/materials/reports/controlled-input.txt";
                        let actual_input = root.join(material_path);
                        let source = native
                        .replace("'NG006_PARENT_SENTINEL']", "'NG006_PARENT_SENTINEL','MATERIAL_INPUT']")
                        .replace("sys.argv == ['fixtures/native.py']",
                            "sys.argv == ['fixtures/native.py', os.environ['MATERIAL_INPUT']]")
                        .replace("result = {'raw_marker'",
                            "checks_a.append(pathlib.Path(os.environ['MATERIAL_INPUT']).read_text() == 'canonical material input\\n')\nresult = {'raw_marker'");
                        let mut fixed: Value = serde_json::from_slice(&manifest).unwrap();
                        fixed["native"]["argv"]
                            .as_array_mut()
                            .unwrap()
                            .push(json!(actual_input));
                        fixed["native"]["environment"]["MATERIAL_INPUT"] = json!(actual_input);
                        fixed["read_set"][0]["digest"] = json!(hash(source.as_bytes()));
                        fixed["read_set"][0]["byte_length"] = json!(source.len());
                        fixed["read_set"].as_array_mut().unwrap().push(json!({
                        "path":material_path,"digest":hash(b"canonical material input\n"),
                        "byte_length":b"canonical material input\n".len()}));
                        let mut missing = fixed.clone();
                        missing["read_set"]
                            .as_array_mut()
                            .unwrap()
                            .last_mut()
                            .unwrap()["path"] =
                            json!(".keelume/materials/reports/canonical-only.txt");
                        let mut mismatched = fixed.clone();
                        let declared = mismatched["read_set"]
                            .as_array_mut()
                            .unwrap()
                            .last_mut()
                            .unwrap();
                        declared["digest"] = json!(hash(b"canonical later input\n"));
                        declared["byte_length"] = json!(b"canonical later input\n".len());
                        vec![
                            ("fixtures/native.py".into(), source.into_bytes()),
                            ("fixtures/adapter.py".into(), adapter.as_bytes().to_vec()),
                            (manifest_path.into(), serde_json::to_vec(&fixed).unwrap()),
                            (
                                ".keelume/materials/reports/missing-manifest.json".into(),
                                serde_json::to_vec(&missing).unwrap(),
                            ),
                            (
                                ".keelume/materials/reports/mismatched-manifest.json".into(),
                                serde_json::to_vec(&mismatched).unwrap(),
                            ),
                            (material_path.into(), b"canonical material input\n".to_vec()),
                        ]
                    },
                );
                let roots = fixture.roots();
                let canonical = roots.canonical_root.as_path();
                let implementation = roots.implementation_root.as_path();
                let source_path = implementation.join("src/work_package-0.rs");
                let before_source = fs::read(&source_path).unwrap();
                fs::write(&source_path, b"// implemented\n").unwrap();
                let original: Value =
                    serde_json::from_slice(&fs::read(canonical.join(manifest_path)).unwrap())
                        .unwrap();
                let mut selection = original.clone();
                selection["kind"] = json!("verification_manifest_selection");
                for role in ["native", "adapter"] {
                    selection[role]
                        .as_object_mut()
                        .unwrap()
                        .remove("executable_digest");
                }
                for input in selection["read_set"].as_array_mut().unwrap() {
                    input.as_object_mut().unwrap().remove("digest");
                    input.as_object_mut().unwrap().remove("byte_length");
                }
                let material_path = ".keelume/materials/reports/controlled-input.txt";
                let implementation_copy = fs::read(implementation.join(material_path)).unwrap();
                if split {
                    fs::write(
                        implementation.join(material_path),
                        b"wrong implementation copy\n",
                    )
                    .unwrap();
                }
                let before = fixture.authority_bytes();
                let proposal = crate::evidence::materialize_manifest_json(
                    roots.clone(),
                    &Fixture::bytes(&selection),
                )
                .unwrap();
                let proposal = proposal.as_json();
                assert_eq!(
                    proposal["manifest"], original,
                    "materialization must use canonical actual bytes, not the implementation copy"
                );
                assert_eq!(proposal["stage"], "pre_submit_observation");
                assert_eq!(proposal["executed"], false);
                assert_eq!(fixture.authority_bytes(), before);
                assert!(!execution.path().join("native.launches").exists());
                if split {
                    fs::write(implementation.join(material_path), implementation_copy).unwrap();
                }
                fs::write(&source_path, before_source).unwrap();
                // Save exactly the producer bytes into both actual tracked
                // roots; normal Submit/run still require the implementation blob.
                let bytes = proposal["manifest_text"].as_str().unwrap().as_bytes();
                for root in if split {
                    vec![canonical, implementation]
                } else {
                    vec![canonical]
                } {
                    fs::write(root.join(manifest_path), bytes).unwrap();
                    crate::test_support::planning::git(root, &["add", "--", manifest_path]);
                    crate::test_support::planning::git(
                        root,
                        &["commit", "-qm", "Save the materialized manifest proposal"],
                    );
                }
                submit_prepared_evidence_fixture(fixture, roots)
            }
            ControlledFixtureKind::SuccessorJourney => (
                prepared_dependent_evidence_fixture(&files),
                AttemptId::new("EVIDENCE-A").unwrap(),
            ),
            ControlledFixtureKind::Unsubmitted(work_package_count) => (
                prepared_evidence_fixture(&files, work_package_count),
                AttemptId::new("EVIDENCE-A").unwrap(),
            ),
            ControlledFixtureKind::H1 => (
                prepared_h1_evidence_fixture(&files),
                AttemptId::new("EVIDENCE-A").unwrap(),
            ),
        };
        // Verify the committed manifest independently of its generated mapping.
        let committed_manifest: Value =
            serde_json::from_slice(&fs::read(fixture.root.path().join(manifest_path)).unwrap())
                .unwrap();
        let verifications = committed_manifest["verifications"].as_array().unwrap();
        assert_eq!(verifications.len(), 2);
        assert_eq!(verifications[0]["verification_id"], "V-A");
        assert_eq!(verifications[0]["class"], "targeted");
        assert_eq!(verifications[0]["prerequisites"], json!([]));
        assert_eq!(verifications[1]["verification_id"], "V-B");
        if h1 {
            assert_eq!(verifications[1]["class"], "runtime");
            assert_eq!(verifications[1]["prerequisites"], json!(["V-A"]));
        } else {
            assert_eq!(verifications[1]["class"], "targeted");
            assert_eq!(verifications[1]["prerequisites"], json!([]));
        }
        Self {
            fixture,
            attempt,
            execution,
            executable,
            manifest_path,
        }
    }
    fn roots(&self) -> crate::OpenRequest {
        self.fixture.roots()
    }
    pub(crate) fn prepare(&self, name: &str) -> Value {
        self.prepare_observation(name, false)
    }
    fn prepare_observed(&self, name: &str) -> Value {
        self.prepare_observation(name, true)
    }
    fn prepare_observation(&self, name: &str, observe: bool) -> Value {
        let directory = self.execution.path().join(name);
        let input = json!({"protocol":"keelume/1","schema_version":1,"kind":"evidence_run_preparation",
            "actor_reference":"worker","attempt_id":self.attempt,"operation_id":self.fixture.operation(),
            "manifest_path":self.manifest_path,"selected_verification_ids":["V-A","V-B"],
            "raw_output_directory":directory});
        let before = self.fixture.cut().view.source.cut().last_sequence;
        let output = if observe {
            journey_app(
                self.fixture.root.path(),
                "evidence.prepare",
                Some(&input),
                |bytes| run::prepare(self.roots(), bytes),
            )
        } else {
            run::prepare(self.roots(), &Fixture::bytes(&input))
        }
        .unwrap()
        .as_json()
        .clone();
        assert!(
            !directory.exists(),
            "read-only preparation created a raw directory"
        );
        assert_eq!(self.fixture.cut().view.source.cut().last_sequence, before);
        output
    }
    pub(crate) fn execute(&self, request: &Value) -> Value {
        run::execute(
            self.roots(),
            VerificationRunRequestV1::from_json_v1(&Fixture::bytes(request)).unwrap(),
            &EvidenceRunCancellation::new(),
        )
        .unwrap()
        .as_json()
        .clone()
    }
    pub(crate) fn launches(&self, role: &str) -> usize {
        fs::read_to_string(self.execution.path().join(format!("{role}.launches")))
            .unwrap()
            .lines()
            .count()
    }
    fn phases(&self, request: &Value) -> [u64; 3] {
        let mut canonical = request.clone();
        canonical
            .as_object_mut()
            .unwrap()
            .remove("raw_output_directory");
        let key: OperationKey =
            keelume_engine::evidence::live_wire::VerificationRunRequestV1::from_value(canonical)
                .unwrap()
                .operation_key();
        let cut = self.fixture.cut();
        [
            OperationAddress::EvidenceNativeClaim(key.clone()),
            OperationAddress::EvidenceAdapterClaim(key.clone()),
            OperationAddress::Public(key),
        ]
        .map(|address| {
            cut.store
                .lookup_current_operation_v2(&cut.view.source, &address)
                .unwrap()
                .expect("actual durable phase must be present")
                .event()
                .sequence
        })
    }
    pub(crate) fn observed(&self, request: &Value) -> Value {
        let mut canonical = request.clone();
        canonical
            .as_object_mut()
            .unwrap()
            .remove("raw_output_directory");
        let key =
            keelume_engine::evidence::live_wire::VerificationRunRequestV1::from_value(canonical)
                .unwrap()
                .operation_key();
        let cut = self.fixture.cut();
        cut.view
            .initialized()
            .unwrap()
            .evidence
            .run(&key)
            .unwrap()
            .as_json()
            .unwrap()
    }
}
fn obligations(value: &Value) -> &Vec<Value> {
    value["current_facts"]["obligations"]
        .as_array()
        .expect("public owner evaluation")
}
fn assert_no_native_raw(path: &Path) {
    for entry in fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            assert_no_native_raw(&entry.path());
        } else if entry.file_type().unwrap().is_file() {
            let bytes = fs::read(entry.path()).unwrap();
            assert!(
                !bytes
                    .windows(b"ng006_native_raw_not_canonical_5742".len())
                    .any(|window| window == b"ng006_native_raw_not_canonical_5742"),
                "native raw was copied to canonical metadata"
            );
        }
    }
}

#[test]
fn captured_observation_waits_boundedly_without_restarting_processes() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    struct ReleaseOnDrop(PathBuf);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            let _ = fs::write(&self.0, b"release");
        }
    }

    let f = ControlledFixture::with_process_barriers(
        false,
        "// implemented\n",
        3,
        10,
        None,
        (1, true),
        (true, true),
    );

    for (name, override_wait, hold, cancel) in [
        ("completed", None, Some(Duration::from_secs(3)), false),
        ("cancelled", None, Some(Duration::from_millis(100)), true),
        (
            "adapter_completed",
            None,
            Some(Duration::from_secs(3)),
            false,
        ),
        ("expired", Some(Duration::ZERO), None, false),
    ] {
        let native_ready = f.execution.path().join("native.ready");
        let native_release = f.execution.path().join("native.release");
        let adapter_ready = f.execution.path().join("adapter.ready");
        let adapter_release = f.execution.path().join("adapter.release");
        for path in [
            &native_ready,
            &native_release,
            &adapter_ready,
            &adapter_release,
        ] {
            if path.exists() {
                fs::remove_file(path).unwrap();
            }
        }

        let request = f.prepare(name)["request_template"].clone();
        let roots = f.fixture.roots();
        let wire = Fixture::bytes(&request);
        let cancellation = EvidenceRunCancellation::new();
        let (busy_tx, busy_rx) = mpsc::channel();

        let result = std::thread::scope(|scope| {
            let cancellation_ref = &cancellation;
            let worker = scope.spawn(move || {
                crate::mutation::evidence_observation_wait_for_test(
                    if name == "adapter_completed" { 1 } else { 0 },
                    override_wait,
                    busy_tx,
                );
                run::execute(
                    roots,
                    VerificationRunRequestV1::from_json_v1(&wire).unwrap(),
                    cancellation_ref,
                )
                .map(|output| output.as_json().clone())
            });
            let native_release_on_drop = ReleaseOnDrop(native_release.clone());
            let adapter_release_on_drop = ReleaseOnDrop(adapter_release.clone());
            let wait_for_barrier = |ready: &Path, role: &str| {
                let deadline = Instant::now() + Duration::from_secs(60);
                while !ready.exists() {
                    assert!(!worker.is_finished(), "{role} ended before its barrier");
                    assert!(Instant::now() < deadline, "{role} barrier not reached");
                    std::thread::sleep(Duration::from_millis(10));
                }
                assert_eq!(fs::read_to_string(ready).unwrap(), "ready");
            };
            wait_for_barrier(&native_ready, "native");
            let release_on_drop = if name == "adapter_completed" {
                drop(native_release_on_drop);
                wait_for_barrier(&adapter_ready, "adapter");
                let claimed = f.observed(&request);
                assert_eq!(claimed["phase"], "adapter_claimed");
                assert_eq!(claimed["pending"], true);
                assert!(!claimed["native"].is_null());
                assert!(claimed["adapter"].is_null());
                assert!(claimed["neutral"].is_null());
                adapter_release_on_drop
            } else {
                drop(adapter_release_on_drop);
                native_release_on_drop
            };

            let cut = f.fixture.cut();
            let writer = cut
                .store
                .acquire_current_writer_v2(cut.view.source.profile())
                .unwrap();
            drop(release_on_drop);

            busy_rx
                .recv_timeout(Duration::from_secs(60))
                .expect("actual post-capture WriterBusy was not reached");
            if cancel {
                cancellation.cancel();
            }

            if let Some(hold) = hold {
                std::thread::sleep(hold);
                assert!(
                    !worker.is_finished(),
                    "captured observation returned while its save could still wait"
                );
                drop(writer);
                worker.join().unwrap()
            } else {
                // The private zero deadline must finish while the real writer
                // is still held. No admin final or new operation is permitted.
                let deadline = Instant::now() + Duration::from_secs(5);
                while !worker.is_finished() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
                let finished = worker.is_finished();
                drop(writer);
                let output = worker.join().unwrap();
                assert!(finished, "observation wait ignored its finite deadline");
                output
            }
        });

        let observed = f.observed(&request);
        match name {
            "expired" => {
                let error = result.unwrap_err();
                assert_eq!(error.code(), "writer_busy");
                assert!(error.committed_response().is_some());
                assert_eq!(observed["phase"], "native_claimed");
                assert_eq!(observed["completion"], "unknown");
                assert_eq!(observed["pending"], true);
                assert!(observed["native"].is_null());
            }
            "completed" | "cancelled" | "adapter_completed" => {
                let output = result.unwrap();
                assert_eq!(output["runtime"]["at_commit"], "revoked_only");
                assert_eq!(output["write_authorized"], false);
                assert_eq!(observed["phase"], "final");
                assert_eq!(observed["pending"], false);
                assert_eq!(observed["native"]["process"]["termination"], "exited");
                assert_eq!(observed["native"]["process"]["exit_code"], 0);
                assert_eq!(observed["native"]["process"]["child_reaped"], true);
                if cancel {
                    assert!(observed["adapter"].is_null());
                } else {
                    assert_eq!(observed["adapter"]["termination"], "exited");
                    assert_eq!(observed["adapter"]["exit_code"], 0);
                    assert_eq!(observed["adapter"]["child_reaped"], true);
                }
                if name == "adapter_completed" {
                    let raw = Path::new(request["raw_output_directory"].as_str().unwrap());
                    let stdout = fs::read(raw.join("adapter.stdout")).unwrap();
                    let neutral: Value = serde_json::from_slice(&stdout).unwrap();
                    assert_eq!(observed["neutral"], neutral);
                    assert_eq!(observed["adapter"]["stdout"]["digest"], hash(&stdout));
                    assert_eq!(
                        observed["adapter"]["stdout"]["bytes_retained"],
                        stdout.len() as u64
                    );
                    assert_eq!(observed["adapter"]["stdout"]["digest_scope"], "complete");
                    assert_eq!(
                        observed["native"]["process"]["stdout"]["digest"],
                        hash(&fs::read(raw.join("native.stdout")).unwrap())
                    );
                }
            }
            _ => unreachable!(),
        }

        let launches = (f.launches("native"), f.launches("adapter"));
        let original_retry = f.execute(&request);
        if name == "expired" {
            let unused_raw = fs::canonicalize(f.roots().canonical_root)
                .unwrap()
                .join(".keelume/materials/evidence/runs/pending-must-not-create/raw");
            assert!(!unused_raw.parent().unwrap().exists());
            let mut changed_transport = request.clone();
            changed_transport["raw_output_directory"] = json!(unused_raw);
            let before_retry = f.fixture.cut().view.source.cut().clone();
            let changed_retry = f.execute(&changed_transport);
            assert_eq!(changed_retry["receipt"], original_retry["receipt"]);
            assert_eq!(f.fixture.cut().view.source.cut(), &before_retry);
            assert!(!unused_raw.parent().unwrap().exists());
        }
        assert_eq!(
            (f.launches("native"), f.launches("adapter")),
            launches,
            "retry reconstructed a process launch"
        );
        assert_eq!(f.observed(&request), observed);
    }

    assert_eq!(f.launches("native"), 4);
    assert_eq!(f.launches("adapter"), 2);
}

#[test]
fn sealed_release_snapshot_keeps_complete_bytes_and_explicit_refresh() {
    use crate::application::{Application, ApplicationView};
    use crate::read_view::{BatchReadDemand, CurrentReadDemand, ReleaseReadDemand};

    // A legal Approved fixture is sufficient for a complete unready Release
    // reading. No native process, Evidence run or Accepted lifecycle is needed.
    let fixture = prepared_evidence_fixture(&[], 1);
    let no_release = Application::open(fixture.roots(), CurrentReadDemand::Active).unwrap();
    let undemanded = no_release.read_view();
    assert!(undemanded.batch().current_release().is_none());
    assert!(undemanded.batch().current_release_snapshot().is_none());
    let current = Application::open(
        fixture.roots(),
        BatchReadDemand {
            release: Some(ReleaseReadDemand::Current),
            ..Default::default()
        },
    )
    .unwrap();
    let current_view = current.read_view();
    let current_json = current_view.batch().current_release().unwrap();
    assert_eq!(current_json["kind"], "release_current_read");
    assert_eq!(current_json["snapshot"]["kind"], "release_current_snapshot");
    assert!(current_view.batch().current_release_snapshot().is_none());

    let mut app = Application::open(
        fixture.roots(),
        BatchReadDemand {
            release: Some(ReleaseReadDemand::Snapshot),
            ..Default::default()
        },
    )
    .unwrap();
    let complete_bytes = |view: &ApplicationView| {
        let batch = view.batch();
        let snapshot = batch.current_release_snapshot().unwrap();
        let value = batch.current_release().unwrap();
        assert_eq!(value["kind"], "release_current_snapshot");
        assert_eq!(snapshot.as_json(), value);
        assert_eq!(
            serde_json::from_slice::<Value>(snapshot.as_bytes()).unwrap(),
            *value
        );
        assert_eq!(
            snapshot.as_bytes(),
            keelume_model::canonicalize_json_value_v1(value).unwrap()
        );
        assert_eq!(value["snapshot_root"], json!(snapshot.snapshot_root()));
        assert_eq!(
            value["release_basis_root"],
            json!(snapshot.release_basis_root())
        );
        assert_eq!(value["cut"], json!(snapshot.cut()));
        assert_eq!(
            snapshot.cut().sequence(),
            batch.version().prefix().last_sequence()
        );
        snapshot.as_bytes().to_vec()
    };
    let held = app.read_view();
    let original = complete_bytes(&held);
    let old_sequence = held.batch().version().prefix().last_sequence();
    assert_eq!(
        app.refresh(&current_view).unwrap_err().code(),
        "read_view_application_mismatch"
    );
    assert_eq!(complete_bytes(&app.read_view()), original);

    // A public declaration append changes the canonical cut. Held bytes and
    // the JSON getter stay on the old reading until successful explicit refresh.
    fixture
        .work_package("save", &fixture.next_work_package(false))
        .unwrap();
    assert_eq!(complete_bytes(&held), original);
    assert_eq!(complete_bytes(&app.read_view()), original);
    let refreshed = app.refresh(&held).unwrap();
    assert!(refreshed.batch().version().prefix().last_sequence() > old_sequence);
    let latest = complete_bytes(&refreshed);
    assert_ne!(latest, original);
    assert_eq!(complete_bytes(&held), original);
    assert_eq!(
        app.refresh(&held).unwrap_err().code(),
        "read_view_not_current"
    );
    assert_eq!(complete_bytes(&app.read_view()), latest);

    // Isolated fixture failure: getters need no disk; a failed acquisition
    // leaves the last successful snapshot and every older handle intact.
    let root = fixture.root.path();
    fs::rename(root.join(".keelume"), root.join(".keelume-unavailable")).unwrap();
    assert_eq!(complete_bytes(&held), original);
    assert_eq!(complete_bytes(&refreshed), latest);
    let failed = app.refresh(&refreshed);
    fs::rename(root.join(".keelume-unavailable"), root.join(".keelume")).unwrap();
    assert!(failed.is_err());
    assert_eq!(complete_bytes(&app.read_view()), latest);
    assert_eq!(complete_bytes(&held), original);
}

#[test]
fn complete_public_run_exact_and_new_native_failure_preserve_latest_observation() {
    for split in [true, false] {
        complete_material_run(split);
    }
}

fn complete_material_run(split: bool) {
    let f = ControlledFixture::with_fixture_kind(
        false,
        "// implemented\n",
        3,
        2,
        None,
        ControlledFixtureKind::SubmittedMaterials(split),
        (false, false),
    );
    let canonical = fs::canonicalize(f.fixture.root.path()).unwrap();
    let material = canonical.join(".keelume/materials/reports/controlled-input.txt");
    let prepared = f.prepare("first");
    let mut request = prepared["request_template"].clone();
    #[cfg(unix)]
    {
        let external_alias = f.execution.path().join("relative-output-link");
        std::os::unix::fs::symlink(".", &external_alias).unwrap();
        request["raw_output_directory"] = json!(external_alias.join("first"));
    }
    let before = f.fixture.cut().view.source.cut().last_sequence;
    let first = f.execute(&request);
    assert_eq!(f.phases(&request), [before + 1, before + 2, before + 3]);
    assert_eq!((f.launches("native"), f.launches("adapter")), (1, 1));
    let native: Value =
        serde_json::from_slice(&fs::read(f.execution.path().join("first/native.stdout")).unwrap())
            .unwrap();
    assert_eq!(native["executable"], json!(f.executable));
    assert_eq!(native["argv"], json!(["fixtures/native.py", material]));
    assert_eq!(
        native["selected_environment"]["MATERIAL_INPUT"],
        json!(material)
    );
    assert_eq!(
        native["cwd"],
        json!(fs::canonicalize(f.roots().implementation_root).unwrap())
    );
    assert_eq!(
        native["selected_environment"]["NEEDED_VALUE"],
        "native-required"
    );
    assert!(native["assertions"]["V-A"].as_u64().unwrap() > 0);
    assert!(native["assertions"]["V-B"].as_u64().unwrap() > 0);
    let observed = f.observed(&request);
    let adapter: Value =
        serde_json::from_slice(&fs::read(f.execution.path().join("first/adapter.stderr")).unwrap())
            .unwrap();
    for (process, child) in [
        (&observed["native"]["process"], &native),
        (&observed["adapter"], &adapter),
    ] {
        assert_eq!(process["exit_code"], 0);
        assert_eq!(process["child_reaped"], true);
        assert_eq!(process["launch"]["executable"], child["executable"]);
        assert_eq!(process["launch"]["argv"], child["argv"]);
        assert_eq!(process["launch"]["cwd"], child["cwd"]);
        for key in ["ROLE", "NEEDED_VALUE", "PATH"] {
            assert_eq!(
                process["launch"]["environment"][key],
                child["selected_environment"][key]
            );
        }
        assert!(
            process["launch"]["environment"]
                .get("NG006_PARENT_SENTINEL")
                .is_none()
        );
        assert!(child["selected_environment"]["NG006_PARENT_SENTINEL"].is_null());
        assert_eq!(process["stdout"]["digest_scope"], "complete");
        assert_eq!(process["stderr"]["digest_scope"], "complete");
    }
    let after = f.prepare("read-only-after-first");
    assert_eq!(after["current_facts"]["satisfied"], true);
    assert_eq!(obligations(&after).len(), 2);
    assert!(
        obligations(&after)
            .iter()
            .all(|row| row["satisfied"] == true)
    );
    let source = f.fixture.cut().view.source.cut().clone();
    assert_eq!(f.execute(&request)["receipt"], first["receipt"]);
    let unused_retry = canonical.join(".keelume/materials/evidence/runs/exact-must-not-create");
    let mut transported_retry = request.clone();
    transported_retry["raw_output_directory"] = json!(unused_retry);
    assert_eq!(f.execute(&transported_retry)["receipt"], first["receipt"]);
    assert!(!unused_retry.parent().unwrap().exists());
    assert_eq!(f.fixture.cut().view.source.cut(), &source);
    assert_eq!((f.launches("native"), f.launches("adapter")), (1, 1));
    for role in ["native", "adapter"] {
        for stream in ["stdout", "stderr"] {
            assert!(
                f.execution
                    .path()
                    .join(format!("first/{role}.{stream}"))
                    .is_file(),
                "compact final did not retain raw execution output"
            );
        }
    }
    assert_no_native_raw(&f.fixture.root.path().join(".keelume"));
    // An implementation checkout copy cannot replace the current canonical input.
    let fixed_material = fs::read(&material).unwrap();
    fs::write(&material, b"changed canonical material\n").unwrap();
    if split {
        assert_eq!(
            fs::read(
                f.roots()
                    .implementation_root
                    .join(".keelume/materials/reports/controlled-input.txt")
            )
            .unwrap(),
            fixed_material
        );
    }
    let drifted = f.prepare("canonical-input-drift");
    assert_eq!(drifted["current_facts"]["satisfied"], false);
    assert!(
        run::execute(
            f.roots(),
            VerificationRunRequestV1::from_json_v1(&Fixture::bytes(&drifted["request_template"]))
                .unwrap(),
            &EvidenceRunCancellation::new()
        )
        .is_err()
    );
    assert_eq!((f.launches("native"), f.launches("adapter")), (1, 1));
    fs::write(&material, &fixed_material).unwrap();
    assert_eq!(
        f.prepare("restored-canonical")["current_facts"]["satisfied"],
        true
    );

    let material_manifest = canonical.join(f.manifest_path);
    let fixed_manifest = fs::read(&material_manifest).unwrap();
    let mut changed_manifest = fixed_manifest.clone();
    changed_manifest.push(b'\n');
    fs::write(&material_manifest, &changed_manifest).unwrap();
    let cut = crate::planning::service::CurrentPlanSourceV2::open(&f.roots()).unwrap();
    let candidate = cut
        .view
        .initialized()
        .unwrap()
        .attempt
        .record(&f.attempt)
        .unwrap()
        .fixed_candidate()
        .unwrap()
        .commit()
        .clone();
    let manifest_path = keelume_model::RepoRelativePath::new(f.manifest_path).unwrap();
    assert_eq!(
        crate::evidence::originals::acquire_fixed_manifest(
            &cut.authority,
            &candidate,
            &manifest_path,
            None
        )
        .unwrap_err()
        .code(),
        "evidence_manifest_mismatch"
    );
    drop(cut);
    fs::write(&material_manifest, fixed_manifest).unwrap();

    // Reuse the genuine Submitted material inputs and Approved runs policy.
    // The public schema-2 producer supplies the complete schema-1 run request;
    // this consumer neither chooses the raw path nor rewrites the template.
    let raw_parent = canonical.join(".keelume/materials/evidence/runs");
    assert!(!raw_parent.exists());
    let default_intent = json!({
        "protocol":"keelume/1","schema_version":2,"kind":"evidence_run_preparation",
        "actor_reference":"worker","attempt_id":f.attempt,
        "operation_id":f.fixture.operation(),"manifest_path":f.manifest_path,
        "selected_verification_ids":["V-A","V-B"]
    });
    let default_preparation = run::prepare(f.roots(), &Fixture::bytes(&default_intent)).unwrap();
    assert_eq!(default_preparation.as_json()["schema_version"], 2);
    assert_eq!(
        default_preparation.as_json()["raw_output_location"]["selection"],
        "project_default"
    );
    let default_request = default_preparation.as_json()["request_template"].clone();
    assert_eq!(default_request["schema_version"], 1);
    let default_raw = PathBuf::from(default_request["raw_output_directory"].as_str().unwrap());
    assert_eq!(default_raw.parent().unwrap(), raw_parent);
    assert!(!raw_parent.exists(), "preparation created raw parents");
    let before_default = f.fixture.cut().view.source.cut().last_sequence;
    let default_result = f.execute(&default_request);
    let default_phases = f.phases(&default_request);
    assert_eq!(
        default_phases,
        [before_default + 1, before_default + 2, before_default + 3]
    );
    let default_observed = f.observed(&default_request);
    assert_eq!(default_observed["phase"], "final");
    assert_eq!(default_observed["completion"], "known");
    assert_eq!(default_observed["pending"], false);
    assert_eq!(default_observed["native"]["process"]["exit_code"], 0);
    assert_eq!(default_observed["adapter"]["exit_code"], 0);
    let neutral: Value =
        serde_json::from_slice(&fs::read(default_raw.join("adapter.stdout")).unwrap()).unwrap();
    assert_eq!(default_observed["neutral"], neutral);
    let evaluated_default = f.prepare("read-only-after-default");
    assert_eq!(evaluated_default["current_facts"]["satisfied"], true);
    assert!(obligations(&evaluated_default).iter().all(|row| {
        row["satisfied"] == true && row["native_claim_sequence"] == default_phases[0]
    }));
    assert_eq!(
        f.execute(&default_request)["receipt"],
        default_result["receipt"]
    );
    assert_eq!((f.launches("native"), f.launches("adapter")), (2, 2));
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for directory in [raw_parent.as_path(), default_raw.as_path()] {
            let metadata = fs::symlink_metadata(directory).unwrap();
            assert!(metadata.is_dir());
            assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
            assert_eq!(metadata.mode() & 0o7777, 0o700);
        }
        for role in ["native", "adapter"] {
            for stream in ["stdout", "stderr"] {
                let metadata =
                    fs::symlink_metadata(default_raw.join(format!("{role}.{stream}"))).unwrap();
                assert!(metadata.is_file());
                assert_eq!(metadata.mode() & 0o7777, 0o600);
            }
        }
    }

    // The existing explicit-path failure remains a distinct third native run.
    // The same Approved subtree admits both generated and explicit captures.
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        let acl_parent = raw_parent.join("inherited-acl");
        fs::create_dir(&acl_parent).unwrap();
        let configured = Command::new("/bin/chmod")
            .args([
                "+a",
                "everyone allow read,search,file_inherit,directory_inherit",
            ])
            .arg(&acl_parent)
            .output()
            .unwrap();
        assert!(
            configured.status.success(),
            "{}",
            String::from_utf8_lossy(&configured.stderr)
        );
        let refused_raw = acl_parent.join("refused");
        let mut refused = f.prepare("inherited-acl-refusal")["request_template"].clone();
        refused["raw_output_directory"] = json!(refused_raw);
        let before = f.fixture.cut().view.source.cut().clone();
        let error = run::execute(
            f.roots(),
            VerificationRunRequestV1::from_json_v1(&Fixture::bytes(&refused)).unwrap(),
            &EvidenceRunCancellation::new(),
        )
        .unwrap_err();
        assert_eq!(error.stage(), Some("evidence_raw_privacy"));
        assert_eq!(
            error.cause().unwrap().object()["created_directories"],
            json!([refused_raw])
        );
        assert_eq!(f.fixture.cut().view.source.cut(), &before);
        assert_eq!((f.launches("native"), f.launches("adapter")), (2, 2));
        let metadata = fs::metadata(&refused_raw).unwrap();
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
        assert_eq!(metadata.mode() & 0o7777, 0o700);
        let acl = Command::new("/bin/ls")
            .args(["-lde"])
            .arg(&refused_raw)
            .output()
            .unwrap();
        assert!(
            acl.status.success(),
            "{}",
            String::from_utf8_lossy(&acl.stderr)
        );
        let acl = String::from_utf8(acl.stdout).unwrap();
        // The chmod input names everyone. Darwin may render that principal as a UUID.
        assert!(acl.contains("inherited allow"), "{acl}");
        assert!(fs::read_dir(&refused_raw).unwrap().next().is_none());
    }
    let raw = raw_parent.join("missing-parent/second");
    assert!(!raw.parent().unwrap().exists());
    let mut second_request = f.prepare("second")["request_template"].clone();
    second_request["raw_output_directory"] = json!(raw);
    f.execute(&second_request);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for directory in [raw.parent().unwrap(), raw.as_path()] {
            let metadata = fs::symlink_metadata(directory).unwrap();
            assert!(metadata.is_dir());
            assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
            assert_eq!(metadata.mode() & 0o7777, 0o700);
        }
    }
    let mut collision = f.prepare("raw-collision")["request_template"].clone();
    collision["raw_output_directory"] = json!(raw);
    let before_collision = f.fixture.cut().view.source.cut().clone();
    let collision_error = run::execute(
        f.roots(),
        VerificationRunRequestV1::from_json_v1(&Fixture::bytes(&collision)).unwrap(),
        &EvidenceRunCancellation::new(),
    )
    .unwrap_err();
    assert_eq!(collision_error.stage(), Some("evidence_raw_directory"));
    assert_eq!(f.fixture.cut().view.source.cut(), &before_collision);
    let second_phases = f.phases(&second_request);
    assert!(second_phases[0] > f.phases(&request)[2]);
    assert_eq!((f.launches("native"), f.launches("adapter")), (3, 3));
    let native: Value =
        serde_json::from_slice(&fs::read(raw.join("native.stdout")).unwrap()).unwrap();
    assert_eq!(native["tests"]["V-B"], false);
    let observed = f.observed(&second_request);
    assert_eq!(observed["native"]["process"]["exit_code"], 7);
    assert_eq!(observed["native"]["process"]["termination"], "exited");
    assert_eq!(
        observed["adapter"]["exit_code"], 0,
        "eligible adapter must parse the real native failure"
    );
    let latest = f.prepare("read-only-after-failure");
    assert_eq!(latest["current_facts"]["satisfied"], false);
    assert!(
        obligations(&latest)
            .iter()
            .all(|row| row["satisfied"] == false
                && row["status"] == "unsatisfied"
                && row["native_claim_sequence"] == second_phases[0])
    );
    assert_eq!(f.execute(&request)["receipt"], first["receipt"]);
    assert_eq!((f.launches("native"), f.launches("adapter")), (3, 3));
    for role in ["native", "adapter"] {
        for stream in ["stdout", "stderr"] {
            assert!(raw.join(format!("{role}.{stream}")).is_file());
        }
    }
    // Use the same acquisition and classifier consumed by ordinary progress
    // and review. Capture files remain physically present and untracked.
    let cut = crate::planning::service::CurrentPlanSourceV2::open(&f.roots()).unwrap();
    let owners = cut.view.initialized().unwrap();
    let record = owners.attempt.record(&f.attempt).unwrap();
    let policies = record.workset_policy().into_iter().collect::<Vec<_>>();
    let (observations, _) = crate::attempt::git_probe::observe_current_workset(
        &cut.store,
        &cut.view.source,
        owners,
        &cut.authority,
        &f.attempt,
        record.original_delivery_base(),
        &policies,
    )
    .unwrap();
    let workset = observations
        .workset_with_policy(
            &f.attempt,
            Some(record.baseline()),
            record.workset_policy(),
            cut.authority.binding(),
        )
        .unwrap();
    assert!(workset.untracked_added().is_empty());
    assert!(workset.ignored_added().is_empty());
    assert!(workset.tracked_changes().is_empty());
    drop(cut);

    for wrong_family in [
        keelume_model::materials::MaterialReservedNameCaseV1::NoReservedNameMatch,
        keelume_model::materials::MaterialReservedNameCaseV1::ReservedNameMatch,
    ] {
        assert!(
            keelume_engine::evidence::live_policy::require_raw_namespace_case(wrong_family, false)
                .is_err()
        );
    }
    let unicode_raw = f.execution.path().join(".note-◇");
    run::create_raw_directory(&canonical, &unicode_raw).unwrap();
    assert!(unicode_raw.is_dir());
    for protected in [
        ".keelume/materials/operations/raw",
        ".keelume/materials/reports/raw",
    ] {
        fs::create_dir_all(canonical.join(protected).parent().unwrap()).unwrap();
        assert!(run::create_raw_directory(&canonical, &canonical.join(protected)).is_err());
        assert!(!canonical.join(protected).exists());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let authority_metadata = fs::metadata(canonical.join(".keelume")).unwrap();
        for spelling in [".KEELUME", ".Keelume"] {
            if let Ok(alias) = fs::metadata(canonical.join(spelling))
                && (alias.dev(), alias.ino())
                    == (authority_metadata.dev(), authority_metadata.ino())
            {
                assert!(
                    run::create_raw_directory(
                        &canonical,
                        &canonical.join(spelling).join("alias-raw")
                    )
                    .is_err()
                );
                assert!(!canonical.join(".keelume/alias-raw").exists());
            }
        }
        let reserved =
            keelume_model::RepoRelativePath::new(".keelume/materials/evidence/runs/.GIT").unwrap();
        let case = keelume_git::observe_reserved_name_case(&canonical, &reserved).unwrap();
        let result = run::create_raw_directory(&canonical, &canonical.join(reserved.as_str()));
        if case.fact() == keelume_model::materials::MaterialReservedNameCaseV1::Sensitive {
            result.unwrap();
        } else {
            assert!(result.is_err());
            assert!(!canonical.join(reserved.as_str()).exists());
        }
        let link = canonical.join(".keelume/materials/evidence/linked");
        std::os::unix::fs::symlink(&raw_parent, &link).unwrap();
        for suffix in ["redirected", "missing/redirected"] {
            assert!(run::create_raw_directory(&canonical, &link.join(suffix)).is_err());
            assert!(!raw_parent.join(suffix).exists());
        }
        assert!(!raw_parent.join("missing").exists());
        fs::remove_file(link).unwrap();
    }
    // Only the canonical branch receives this later material commit. The
    // original Submitted candidate must still supply every declared blob.
    let missing = ".keelume/materials/reports/canonical-only.txt";
    fs::write(canonical.join(missing), &fixed_material).unwrap();
    let changed = ".keelume/materials/reports/controlled-input.txt";
    fs::write(&material, b"canonical later input\n").unwrap();
    crate::test_support::planning::git(&canonical, &["add", "--", missing, changed]);
    crate::test_support::planning::git(
        &canonical,
        &[
            "commit",
            "--only",
            "-qm",
            "Canonical-only material stays outside Submitted",
            "--",
            missing,
            changed,
        ],
    );
    let cut = crate::planning::service::CurrentPlanSourceV2::open(&f.roots()).unwrap();
    let missing_manifest =
        keelume_model::RepoRelativePath::new(".keelume/materials/reports/missing-manifest.json")
            .unwrap();
    assert_eq!(
        crate::evidence::originals::acquire_fixed_manifest(
            &cut.authority,
            &candidate,
            &missing_manifest,
            None
        )
        .unwrap_err()
        .code(),
        "evidence_input_missing"
    );
    let mismatched_manifest =
        keelume_model::RepoRelativePath::new(".keelume/materials/reports/mismatched-manifest.json")
            .unwrap();
    assert_eq!(
        crate::evidence::originals::acquire_fixed_manifest(
            &cut.authority,
            &candidate,
            &mismatched_manifest,
            None
        )
        .unwrap_err()
        .code(),
        "evidence_input_mismatch"
    );
}

#[cfg(unix)]
#[test]
fn bounded_process_capture_records_actual_pipe_overflow_and_write_failures() {
    run::assert_capture_boundaries();
}

#[cfg(unix)]
#[test]
fn running_native_preserves_real_observations_across_drift_abort_and_other_mutation() {
    use crate::test_support::planning;
    use std::os::unix::{
        ffi::OsStrExt,
        fs::{FileTypeExt, OpenOptionsExt},
    };
    use std::time::{Duration, Instant};

    let f = ControlledFixture::with_process_barriers(
        false,
        "// implemented\n",
        3,
        10,
        None,
        (1, true),
        (true, false),
    );
    let root = f.fixture.root.path();
    let head = || {
        let output = Command::new("git")
            .current_dir(root)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    let original_head = head();
    // This is an operation-specific admission, never ordinary InProgress
    // eligibility or a lease for a ReviewPending Attempt.
    {
        let mut cut = f.fixture.cut();
        let owners = cut.view.initialized().unwrap().clone();
        let record = owners.attempt.record(&f.attempt).unwrap();
        let facts = crate::attempt::current::qualified_facts(
            &cut.store,
            &mut cut.view,
            &owners,
            record.work_package_id(),
            Some(&f.attempt),
        )
        .unwrap();
        assert!(
            owners
                .attempt
                .current_eligibility(
                    cut.view.source.profile(),
                    &f.attempt,
                    &crate::read_view::evidence::current_cut(&cut.view, &owners).unwrap(),
                    &facts.qualified,
                    &facts.dependencies,
                    &facts.findings,
                )
                .is_err()
        );
    }

    // Independent causes share one genuinely Submitted setup. Abort is last
    // because its legal terminal transition remains in canonical history.
    for cause in [
        "unrelated_draft",
        "read_set_drift",
        "read_set_fifo",
        "head_moved",
        "abort",
    ] {
        let ready = f.execution.path().join("native.ready");
        let release = f.execution.path().join("native.release");
        for path in [&ready, &release] {
            if path.exists() {
                fs::remove_file(path).unwrap();
            }
        }
        let request = f.prepare(cause)["request_template"].clone();
        let roots = f.fixture.roots();
        let wire = Fixture::bytes(&request);
        let before = f.fixture.cut().view.source.cut().last_sequence;
        let result = std::thread::scope(|scope| {
            let worker = scope.spawn(move || {
                run::execute(
                    roots,
                    VerificationRunRequestV1::from_json_v1(&wire).unwrap(),
                    &EvidenceRunCancellation::new(),
                )
                .map(|output| output.as_json().clone())
            });
            struct ReleaseOnDrop(PathBuf);
            impl Drop for ReleaseOnDrop {
                fn drop(&mut self) {
                    let _ = fs::write(&self.0, b"release");
                }
            }
            let release_on_drop = ReleaseOnDrop(release.clone());
            // A regression must fail within the fixture's finite wait instead
            // of leaving scope.join blocked in FIFO open. The rescue peer is
            // created only on failure/unwind, never on a passing execution.
            struct FifoRescue(Option<PathBuf>);
            impl Drop for FifoRescue {
                fn drop(&mut self) {
                    if let Some(path) = self.0.take() {
                        let peer = fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .custom_flags(libc::O_NONBLOCK)
                            .open(&path);
                        let _ = fs::remove_file(&path);
                        let _ = fs::write(&path, b"// implemented\n");
                        drop(peer);
                    }
                }
            }
            let mut fifo_rescue = FifoRescue(None);
            let deadline = Instant::now() + Duration::from_secs(60);
            while !ready.exists() {
                assert!(
                    !worker.is_finished(),
                    "native exited before barrier: {cause}"
                );
                assert!(
                    Instant::now() < deadline,
                    "native barrier not reached: {cause}"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(fs::read_to_string(&ready).unwrap(), "ready");
            let claimed = f.observed(&request);
            assert_eq!(claimed["phase"], "native_claimed");
            assert_eq!(claimed["completion"], "unknown");
            assert_eq!(claimed["pending"], true);
            assert!(claimed["native"].is_null());
            assert!(!worker.is_finished());

            match cause {
                "unrelated_draft" => {
                    let draft = f.fixture.next_work_package(false);
                    f.fixture.work_package("save", &draft).unwrap();
                    assert_eq!(head(), original_head);
                    assert!(!worker.is_finished(), "canonical writer waited for native");
                }
                "read_set_drift" => {
                    fs::write(
                        root.join("src/work_package-0.rs"),
                        b"// changed during native\n",
                    )
                    .unwrap();
                    assert_eq!(head(), original_head);
                }
                "read_set_fifo" => {
                    let path = root.join("src/work_package-0.rs");
                    fs::remove_file(&path).unwrap();
                    let encoded = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
                    // SAFETY: encoded is a live NUL-terminated path into this
                    // disposable fixture; no host path or other process is used.
                    assert_eq!(unsafe { libc::mkfifo(encoded.as_ptr(), 0o600) }, 0);
                    fifo_rescue.0 = Some(path.clone());
                    assert!(fs::symlink_metadata(&path).unwrap().file_type().is_fifo());
                    assert_eq!(head(), original_head);
                }
                "head_moved" => {
                    planning::git(
                        root,
                        &[
                            "commit",
                            "--allow-empty",
                            "-qm",
                            "Move synthetic HEAD while native is running",
                        ],
                    );
                    assert_ne!(head(), original_head);
                    assert_eq!(
                        fs::read(root.join("src/work_package-0.rs")).unwrap(),
                        b"// implemented\n"
                    );
                }
                "abort" => {
                    let cut = f.fixture.cut();
                    let owners = cut.view.initialized().unwrap();
                    let record = owners.attempt.record(&f.attempt).unwrap();
                    let abort = json!({"protocol":"keelume/1","schema_version":2,"action":"abort",
                        "generation_id":cut.store.generation_id(),"project_id":"PROJECT",
                        "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":f.fixture.operation(),
                        "attempt_id":f.attempt,"actor_reference":"worker",
                        "expected":crate::read_view::evidence::current_cut(&cut.view, owners).unwrap(),
                        "expected_record_root":record.root(),"mode":"canonical_only_recovery",
                        "reason":"Abort while the original real native process waits outside the writer"});
                    drop(cut);
                    crate::attempt::mutation::execute_current_json(
                        f.fixture.roots(),
                        "recover",
                        &Fixture::bytes(&abort),
                    )
                    .unwrap();
                    assert!(
                        !worker.is_finished(),
                        "Abort could not acquire the writer during native"
                    );
                }
                _ => unreachable!(),
            }
            drop(release_on_drop);
            if cause == "read_set_fifo" {
                let deadline = Instant::now() + Duration::from_secs(60);
                while !worker.is_finished() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
                let returned_without_peer = worker.is_finished();
                if returned_without_peer {
                    fifo_rescue.0 = None;
                }
                drop(fifo_rescue);
                let output = worker.join().unwrap();
                assert!(
                    returned_without_peer,
                    "post-native observation waited for a FIFO writer"
                );
                output.unwrap()
            } else {
                worker.join().unwrap().unwrap()
            }
        });
        assert_eq!(result["runtime"]["at_commit"], "revoked_only");
        assert_eq!(result["write_authorized"], false);
        match crate::runtime::acquire_snapshot(&f.fixture.roots()) {
            Err(error) => assert_eq!(error.code(), "context_revoked"),
            Ok(_) => panic!("canonical-only observation published a writable runtime"),
        }
        let observed = f.observed(&request);
        assert_eq!(observed["phase"], "final");
        assert_eq!(observed["completion"], "known");
        assert_eq!(observed["pending"], false);
        let native = &observed["native"];
        assert_eq!(
            native["process"]["exit_code"], 0,
            "true native success changed: {cause}"
        );
        assert_eq!(native["process"]["termination"], "exited");
        assert_eq!(native["process"]["child_reaped"], true);
        assert_eq!(native["process"]["stdout"]["digest_scope"], "complete");
        let raw: Value = serde_json::from_slice(
            &fs::read(f.execution.path().join(cause).join("native.stdout")).unwrap(),
        )
        .unwrap();
        assert_eq!(raw["tests"]["V-A"], true);
        assert_eq!(raw["tests"]["V-B"], true);
        if cause == "read_set_fifo" {
            let input = |phase: &str| {
                native[phase]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|input| input["path"] == "src/work_package-0.rs")
                    .unwrap()
            };
            assert_eq!(
                input("read_set_before")["digest"],
                hash(b"// implemented\n")
            );
            let after = input("read_set_after");
            assert!(after["digest"].is_null());
            assert!(after["byte_length"].is_null());
            assert!(
                after["error"]
                    .as_str()
                    .unwrap()
                    .contains("not a regular file")
            );
            assert!(
                fs::symlink_metadata(root.join("src/work_package-0.rs"))
                    .unwrap()
                    .file_type()
                    .is_fifo()
            );
            assert_eq!(head(), original_head);
        } else if cause == "read_set_drift" {
            let input = |phase: &str| {
                native[phase]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|input| input["path"] == "src/work_package-0.rs")
                    .unwrap()
            };
            assert_eq!(
                input("read_set_before")["digest"],
                hash(b"// implemented\n")
            );
            assert_eq!(
                input("read_set_after")["digest"],
                hash(b"// changed during native\n")
            );
            assert_ne!(input("read_set_before"), input("read_set_after"));
            assert_eq!(head(), original_head);
            assert_eq!(
                fs::read(root.join("src/work_package-0.rs")).unwrap(),
                b"// changed during native\n"
            );
        } else {
            assert_eq!(native["read_set_before"], native["read_set_after"]);
        }
        if cause == "unrelated_draft" {
            assert_eq!(observed["adapter"]["exit_code"], 0);
            assert_eq!(f.phases(&request), [before + 1, before + 3, before + 4]);
            assert_eq!(
                f.prepare("after-unrelated")["current_facts"]["satisfied"],
                true
            );
        } else {
            assert!(observed["adapter"].is_null());
            assert!(observed["neutral"].is_null());
            let mut canonical = request.clone();
            canonical
                .as_object_mut()
                .unwrap()
                .remove("raw_output_directory");
            let key = keelume_engine::evidence::live_wire::VerificationRunRequestV1::from_value(
                canonical,
            )
            .unwrap()
            .operation_key();
            let cut = f.fixture.cut();
            assert!(
                cut.store
                    .lookup_current_operation_v2(
                        &cut.view.source,
                        &OperationAddress::EvidenceAdapterClaim(key),
                    )
                    .unwrap()
                    .is_none()
            );
            // Preparation is a read, not fresh-claim admission. It binds
            // today's workspace, reads the retained Submit and exact current
            // Approved obligations; neither Abort nor a different HEAD removes
            // those originals. The native facts remain true, the absent adapter
            // leaves satisfaction false. Any read refusal remains a test failure,
            // not permission to weaken a product gate.
            assert_eq!(
                f.prepare("after-invalidated")["current_facts"]["satisfied"],
                false
            );
        }
        // Exact retries and canonical queries preserve the original facts;
        // workspace restoration is deliberately later than durable observation.
        let sequence = f.fixture.cut().view.source.cut().last_sequence;
        let launches = f.launches("native");
        assert_eq!(f.execute(&request)["receipt"], result["receipt"]);
        let mut canonical = request.clone();
        canonical
            .as_object_mut()
            .unwrap()
            .remove("raw_output_directory");
        let queried = crate::planning::api::query_operation_json(
            f.fixture.roots(),
            &Fixture::bytes(&canonical),
        )
        .unwrap();
        assert_eq!(queried.as_json()["outcome"], "exact");
        assert_eq!(queried.as_json()["receipt"], result["receipt"]);
        assert_eq!(f.fixture.cut().view.source.cut().last_sequence, sequence);
        assert_eq!(f.launches("native"), launches);
        assert_eq!(f.launches("adapter"), 1);
        assert_eq!(f.observed(&request), observed);
        if cause == "read_set_fifo" {
            fs::remove_file(root.join("src/work_package-0.rs")).unwrap();
        }
        if matches!(cause, "read_set_drift" | "read_set_fifo") {
            fs::write(root.join("src/work_package-0.rs"), b"// implemented\n").unwrap();
        }
        if cause == "head_moved" {
            assert_ne!(head(), original_head);
            planning::git(root, &["reset", "--soft", &original_head]);
        }
    }
}

#[test]
fn complete_native_and_adapter_do_not_hide_missing_required_b() {
    let f = ControlledFixture::new(true);
    let request = f.prepare("missing-b")["request_template"].clone();
    f.execute(&request);
    let phases = f.phases(&request);
    assert!(phases[0] < phases[1] && phases[1] < phases[2]);
    assert_eq!((f.launches("native"), f.launches("adapter")), (1, 1));
    let neutral: Value = serde_json::from_slice(
        &fs::read(f.execution.path().join("missing-b/adapter.stdout")).unwrap(),
    )
    .unwrap();
    assert_eq!(neutral["tests"].as_array().unwrap().len(), 1);
    assert_eq!(neutral["tests"][0]["verification_id"], "V-A");
    assert_eq!(neutral["tests"][0]["termination"], "passed");
    let observed = f.observed(&request);
    assert_eq!(observed["native"]["process"]["exit_code"], 0);
    assert_eq!(observed["adapter"]["exit_code"], 0);
    let evaluation = f.prepare("read-only-incomplete");
    assert_eq!(evaluation["current_facts"]["satisfied"], false);
    assert_eq!(
        obligations(&evaluation).len(),
        2,
        "WorkPackage's required B disappeared with the adapter omission"
    );
    let b = obligations(&evaluation)
        .iter()
        .find(|row| row["verification_id"] == "V-B")
        .unwrap();
    assert_eq!(b["satisfied"], false);
    assert_eq!(b["native_claim_sequence"], phases[0]);
    assert_no_native_raw(&f.fixture.root.path().join(".keelume"));
}

#[test]
fn public_review_resume_resubmit_fresh_evidence_and_historical_accepted() {
    use crate::test_support::planning;
    use keelume_engine::attempt::live::AttemptCurrentCutV1;
    use keelume_model::AttemptState;
    let f = ControlledFixture::with_expected_source(false, "// corrected\n");
    let root = f.fixture.root.path();
    journey_scenario(
        root,
        "B-review-resume-resubmit",
        json!({"work_package_count":1}),
    );
    let generation = f.fixture.cut().store.generation_id().clone();
    let expected = |cut: &crate::planning::service::CurrentPlanSourceV2| {
        AttemptCurrentCutV1::from_roots(
            cut.view.source.profile(),
            cut.view.source.cut().last_sequence,
            cut.view.source.cut().last_digest.clone().unwrap(),
            &cut.view.initialized().unwrap().roots(),
        )
        .unwrap()
    };
    let mutate = |action: &str, request: &Value| {
        journey_app(
            f.fixture.root.path(),
            &format!("attempt.{action}"),
            Some(request),
            |bytes| {
                crate::attempt::mutation::execute_current_json(f.fixture.roots(), action, bytes)
            },
        )
        .map(|output| output.as_json().clone())
    };
    let current = || {
        let selector = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "generation_id":generation,"project_id":"PROJECT","attempt_id":f.attempt});
        crate::query::current_owner_json(f.fixture.roots(), "attempt", &Fixture::bytes(&selector))
            .unwrap()
            .as_json()["facts"]["record"]
            .clone()
    };
    let runtime = || fs::read(crate::runtime::runtime_paths(root).1).unwrap();

    let assert_handoff = |handoff: &Value| {
        assert_eq!(handoff["capsule"]["role"], "observer");
        assert!(handoff.get("work_package_qualification").is_some());
        assert!(handoff.get("current_qualification").is_none());
        let startup = &handoff["startup"];
        assert_eq!(
            startup,
            &json!({
                "plan_goal":handoff["selected_plan"]["declaration"]["goal"],
                "plan_non_goals":handoff["selected_plan"]["declaration"]["non_goals"],
                "work_package_outcome":handoff["approved_work_package"]["declaration"]["goal"],
                "work_package_out_of_scope":handoff["approved_work_package"]["declaration"]["out_of_scope"],
                "stop_conditions":handoff["approved_work_package"]["declaration"]["stop_conditions"],
            })
        );
        assert!(handoff["capsule"].get("context_digest").is_none());
        let mut h0 = handoff.clone();
        h0.as_object_mut()
            .unwrap()
            .remove("context_digest")
            .unwrap();
        let preimage = json!({"domain":"keelume.postreview-reading.v2","handoff":h0});
        let bytes = keelume_model::canonicalize_json_value_v1(&preimage).unwrap();
        assert_eq!(handoff["context_digest"], json!(hash(&bytes)));
        h0.as_object_mut().unwrap().remove("startup").unwrap();
        let omitted = json!({"domain":"keelume.postreview-reading.v2","handoff":h0});
        assert_ne!(
            handoff["context_digest"],
            json!(hash(
                &keelume_model::canonicalize_json_value_v1(&omitted).unwrap()
            ))
        );
    };
    let postreview_request = || {
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "generation_id":generation,"project_id":"PROJECT","actor_reference":"reading-observer",
        "attempt_id":f.attempt,"mode":"postreview","role":"observer"})
    };
    let read_postreview = |action, request: &Value| {
        crate::context::ContextRequestV1::from_json_v1(action, &Fixture::bytes(request))
            .and_then(|request| crate::context::execute(f.fixture.roots(), request))
            .map(|output| output.as_json().clone())
    };

    // Literal wire counterexamples are independent of the generated selector.
    for action in [
        crate::context::ContextActionV1::Capsule,
        crate::context::ContextActionV1::ExecutionHandoff,
        crate::context::ContextActionV1::Section,
    ] {
        let overview = matches!(action, crate::context::ContextActionV1::Section);
        let mut good = postreview_request();
        if overview {
            good["projection"] = json!("overview");
        }
        assert!(
            crate::context::ContextRequestV1::from_json_v1(action, &Fixture::bytes(&good)).is_ok()
        );
        for role in [json!("reader"), json!("implementer"), Value::Null] {
            let mut bad = good.clone();
            bad["role"] = role;
            assert!(
                crate::context::ContextRequestV1::from_json_v1(action, &Fixture::bytes(&bad))
                    .is_err()
            );
        }
        let fields: &[&str] = if overview {
            &["selectors", "expected_read_prefix"]
        } else {
            &["projection", "selectors", "expected_read_prefix"]
        };
        for field in fields {
            for value in [Value::Null, json!({}), json!("overview")] {
                let mut bad = good.clone();
                bad[*field] = value;
                assert!(
                    crate::context::ContextRequestV1::from_json_v1(action, &Fixture::bytes(&bad))
                        .is_err(),
                    "{action:?} accepted forbidden {field}: {bad}"
                );
            }
        }
        for field in [
            "expected_context_digest",
            "evaluation_time",
            "evaluation_time_ms",
        ] {
            let mut bad = good.clone();
            bad[field] = Value::Null;
            assert!(
                crate::context::ContextRequestV1::from_json_v1(action, &Fixture::bytes(&bad))
                    .is_err()
            );
        }
    }

    let review_request = |verdict: &str, selector: Option<&Value>, findings: Value| {
        let cut = f.fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let record = owners.attempt.record(&f.attempt).unwrap();
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"action":"review",
            "project_id":"PROJECT","generation_id":cut.store.generation_id(),
            "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":f.fixture.operation(),
            "attempt_id":f.attempt,"actor_reference":"implementation-reviewer",
            "reviewer_reference":"implementation-reviewer","expected":expected(&cut),
            "expected_record_root":record.root(),"expected_binding_root":record.binding_root(),
            "expected_submission_root":record.submission_record().unwrap().root(),
            "expected_candidate_root":record.fixed_candidate().unwrap().root(),
            "expected_review_basis_root":record.review_basis_root().unwrap().unwrap(),
            "expected_evidence_root":selector.map(|_| owners.evidence.root()),
            "evidence_selector":selector,"verdict":verdict,"findings":findings,
            "statement":"Review this exact submitted candidate and its complete findings"})
    };
    let implementation_handoff = |verdict: &str,
                                  selector: Option<&Value>,
                                  findings: Value,
                                  reviewer: &str| {
        let request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"kind":"implementation",
        "generation_id":generation,"project_id":"PROJECT","attempt_id":f.attempt,
        "reviewer_reference":reviewer,"review_intent":{
            "operation_id":f.fixture.operation(),"verdict":verdict,
            "findings":findings.as_array().unwrap().iter().map(|row| json!({
                "finding_id":row["finding_id"],"disposition":row["disposition"]
            })).collect::<Vec<_>>(),
            "statement":"Review the actual submitted behavior and the stated Finding judgments",
            "evidence_manifest_path":selector.map(|value| &value["manifest_path"])
        }});
        let before = f.fixture.cut().view.source.cut().clone();
        let output = journey_app(root, "review.handoff", Some(&request), |bytes| {
            let typed = crate::context::ContextRequestV1::from_json_v1(
                crate::context::ContextActionV1::ReviewHandoff,
                bytes,
            )?;
            crate::context::execute(f.fixture.roots(), typed)
        })
        .unwrap()
        .as_json()
        .clone();
        assert_eq!(f.fixture.cut().view.source.cut(), &before);
        assert_eq!(output["kind"], "implementation_review_handoff");
        assert!(output.get("reviewer_preferences").is_none());
        assert_eq!(output["schema_version"], 1);
        assert_eq!(output["write_authorized"], false);
        assert_handoff(&output["postreview_handoff"]);
        assert_eq!(output["applicable_findings"].as_array().unwrap().len(), 2);
        assert_eq!(
            output["required_pass_finding_ids"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        // Exercise both public representations at the CR and successful PASS
        // cuts. Their fresh evaluation times/digests need not be identical.
        if !output["review_proposal"].is_null() {
            let mut overview_request = request.clone();
            overview_request["schema_version"] = json!(3);
            overview_request["projection"] = json!("overview");
            let overview = read_postreview(
                crate::context::ContextActionV1::ReviewHandoff,
                &overview_request,
            )
            .unwrap();
            assert_eq!(overview["schema_version"], 2);
            assert_eq!(overview["kind"], "implementation_review_overview");
            assert!(overview.get("postreview_handoff").is_none());
            for key in [
                "protocol",
                "project_id",
                "generation_id",
                "finding_facts_status",
                "applicable_findings",
                "required_pass_finding_ids",
                "gaps",
                "review_proposal",
                "write_authorized",
                "publication",
                "limitations",
            ] {
                assert_eq!(overview[key], output[key], "{key}");
            }
            let projected = &overview["postreview_overview"];
            let full = &output["postreview_handoff"];
            assert_eq!(projected["kind"], "postreview_context_overview");
            assert_eq!(projected["startup"], full["startup"]);
            assert_eq!(projected["read_prefix"], full["read_prefix"]);
            assert_eq!(
                projected["finding_read_request"],
                full["finding_read_request"]
            );
            assert_eq!(
                projected["continuation"]["delivery_base"],
                full["attempt"]["delivery_base"]
            );
            assert_eq!(
                projected["continuation"]["binding"],
                full["attempt"]["binding"]
            );
            for row in projected["assessment"].as_array().unwrap() {
                assert_eq!(
                    &row["value"],
                    full.pointer(row["pointer"].as_str().unwrap()).unwrap()
                );
            }
            assert_eq!(f.fixture.cut().view.source.cut(), &before);
            if verdict == "changes_requested" {
                let mut no_intent = overview_request.clone();
                no_intent["review_intent"] = Value::Null;
                let no_intent =
                    read_postreview(crate::context::ContextActionV1::ReviewHandoff, &no_intent)
                        .unwrap();
                assert!(no_intent["review_proposal"].is_null());
                assert!(
                    no_intent["gaps"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|row| row["reason"] == "review_intent_required")
                );
                assert_eq!(
                    no_intent["applicable_findings"],
                    output["applicable_findings"]
                );
                assert_eq!(
                    no_intent["required_pass_finding_ids"],
                    output["required_pass_finding_ids"]
                );
                for (schema, projection) in [
                    (2, Some(json!("overview"))),
                    (2, Some(Value::Null)),
                    (3, None),
                    (3, Some(Value::Null)),
                    (3, Some(json!("handoff"))),
                ] {
                    let mut invalid = request.clone();
                    invalid["schema_version"] = json!(schema);
                    if let Some(value) = projection {
                        invalid["projection"] = value;
                    }
                    assert!(
                        crate::context::ContextRequestV1::from_json_v1(
                            crate::context::ContextActionV1::ReviewHandoff,
                            &Fixture::bytes(&invalid)
                        )
                        .is_err()
                    );
                }
            }
        }
        output
    };
    // The normal semantic consumer retains a complete public subject before
    // making its judgments. Legacy schema 2/3 above remain compatibility oracles.
    let bound_read_request = |selector: Option<&Value>| {
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":4,"kind":"implementation",
            "generation_id":generation,"project_id":"PROJECT","attempt_id":f.attempt,
            "reviewer_reference":"implementation-reviewer","projection":"overview",
            "evidence_manifest_path":selector.map(|value| &value["manifest_path"]),
            "review_intent":null})
    };
    let bound_intent_request =
        |reading_request: &Value, subject: &Value, verdict: &str, findings: Value| {
            let mut request = reading_request.clone();
            request["review_intent"] = json!({
                "operation_id":f.fixture.operation(),"verdict":verdict,
                "findings":findings.as_array().unwrap().iter().map(|row| json!({
                    "finding_id":row["finding_id"],"disposition":row["disposition"]
                })).collect::<Vec<_>>(),
                "statement":"Judge the exact previously read candidate and Finding versions",
                "expected_subject":subject,
            });
            request
        };
    let bound_handoff = |request: &Value| {
        let before = f.fixture.cut().view.source.cut().clone();
        let before_runtime = runtime();
        let output = read_postreview(crate::context::ContextActionV1::ReviewHandoff, request);
        assert_eq!(f.fixture.cut().view.source.cut(), &before);
        assert_eq!(runtime(), before_runtime);
        output
    };
    let progress_request = |action: &str| {
        let cut = f.fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let record = owners.attempt.record(&f.attempt).unwrap();
        let mut request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"action":action,
            "project_id":"PROJECT","generation_id":cut.store.generation_id(),
            "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":f.fixture.operation(),
            "attempt_id":f.attempt,"actor_reference":"worker","expected":expected(&cut),
            "expected_record_root":record.root(),"expected_binding_root":record.binding_root(),
            "workspace_binding":cut.authority.binding()});
        if action == "checkpoint" {
            request["summary"] =
                json!("Corrected the reviewed behavior on the original delivery base");
            request["unfinished_responsibilities"] =
                json!(["Fresh controlled Evidence and review"]);
            request["evidence_limits"] = json!(["Checkpoint is not Accepted"]);
            request["contributions"] = json!([{"declared_reference":"correction-contributor","role":"contributor",
                "source_operation_epoch":request["operation_epoch"],"source_operation_id":request["operation_id"],
                "target":{"kind":"attempt","attempt_id":f.attempt}}]);
        } else {
            request["statement"] = json!("Submit the complete corrected candidate");
        }
        // Keep this complete independently assembled request as the oracle;
        // the normal writer receives only the actual preparation output.
        let subject = json!({"attempt_id":f.attempt,"record_root":request["expected_record_root"]});
        let intent = if action == "checkpoint" {
            json!({"action":"checkpoint","subject":subject,"summary":request["summary"],
                "unfinished_responsibilities":request["unfinished_responsibilities"],"evidence_limits":request["evidence_limits"],
                "contributions":[{"declared_reference":"correction-contributor","role":"contributor"}]})
        } else {
            json!({"action":"submit","subject":subject,
                "candidate_commit":request["workspace_binding"]["head"]["commit"],"statement":request["statement"]})
        };
        let input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "kind":"attempt_operation_preparation","operation_id":request["operation_id"],
            "actor_reference":request["actor_reference"],"intent":intent});
        let before = cut.view.source.cut().clone();
        drop(cut);
        let before_runtime = runtime();
        let prepared = crate::attempt::mutation::operation_prepare(
            f.fixture.roots(),
            action,
            &Fixture::bytes(&input),
        )
        .unwrap();
        assert_eq!(prepared.as_json()["write_authorized"], false);
        assert_eq!(prepared.as_json()["publication"], "not_attempted");
        assert_eq!(prepared.as_json()["request"], request);
        assert_eq!(f.fixture.cut().view.source.cut(), &before);
        assert_eq!(runtime(), before_runtime);
        prepared.as_json()["request"].clone()
    };
    let finding_id = keelume_model::FindingId::new("F-REVIEW").unwrap();
    let inapplicable_id = keelume_model::FindingId::new("F-INAPPLICABLE").unwrap();
    let current_finding = |id: &keelume_model::FindingId| {
        let selector = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "generation_id":generation,"project_id":"PROJECT","finding_id":id});
        crate::query::current_owner_json(f.fixture.roots(), "finding", &Fixture::bytes(&selector))
            .unwrap()
            .as_json()["facts"]["finding"]
            .clone()
    };
    let dispositions = |disposition: &str| {
        use crate::query::{QueryRequestV1, QuerySessionV1, ReadQueryV1};
        let active = QuerySessionV1::open_active(f.fixture.roots())
            .unwrap()
            .execute(QueryRequestV1::read(ReadQueryV1::Active))
            .unwrap();
        let rows = active.as_json()["attempts"].as_array().unwrap();
        let attempt = rows
            .iter()
            .find(|row| row["record"]["attempt_id"] == json!(f.attempt))
            .unwrap();
        assert_eq!(attempt["findings"]["schema_version"], 2);
        let applicable = attempt["findings"]["applicable"].as_array().unwrap();
        assert!(
            applicable
                .iter()
                .all(|row| row["pass_disposition_required"] == true)
        );
        assert_eq!(applicable.len(), 2);
        assert!(
            applicable
                .iter()
                .any(|row| row["finding_id"] == json!(finding_id))
        );
        assert!(
            applicable
                .iter()
                .any(|row| row["finding_id"] == json!(inapplicable_id))
        );
        json!(applicable.iter().map(|row| json!({
            "finding_id":row["finding_id"],"finding_record_root":row["record_root"],
            "correction_lineage_root":row["correction_lineage_root"],
            "disposition":if disposition == "resolved" && row["finding_id"] == json!(inapplicable_id) {
                "not_applicable"
            } else { disposition },
        })).collect::<Vec<_>>())
    };
    let first = current();
    let pending_read = read_postreview(
        crate::context::ContextActionV1::ExecutionHandoff,
        &postreview_request(),
    )
    .unwrap();
    assert_eq!(pending_read["kind"], "postreview_handoff");
    assert_handoff(&pending_read);
    assert_eq!(
        pending_read["capsule"]["attempt_state"],
        json!(AttemptState::ReviewPending)
    );
    assert_eq!(pending_read["evidence"]["status"], "not_evaluated");
    assert_eq!(pending_read["capsule"]["lease"]["status"], "unknown");
    assert_eq!(first["state"], json!(AttemptState::ReviewPending));
    assert_eq!(
        run::current(f.fixture.roots()).unwrap().as_json()["runs"],
        json!([])
    );
    for id in [&finding_id, &inapplicable_id] {
        let input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "kind":"finding_record_preparation","operation_id":f.fixture.operation(),
            "actor_reference":"implementation-reviewer",
            "subject":{"attempt_id":f.attempt,"submission_root":first["submission"]["root"]},
            "finding_id":id,"origin_role":"reviewer","category":"current_ac_blocker","acceptance_ids":["AC-1"],
            "source_reference":"fixture://review-correction",
            "source_excerpt":"The submitted source still needs the corrected behavior.",
            "source_digest":null,"summary":"Deliver the corrected source before acceptance"});
        let prepare = |input: &Value| {
            crate::finding::api::record_prepare_json(f.fixture.roots(), &Fixture::bytes(input))
        };
        let before = f.fixture.cut().view.source.cut().clone();
        let before_runtime = runtime();
        let mut wrong = input.clone();
        wrong["subject"]["submission_root"] = json!(f.fixture.operation());
        assert_eq!(
            prepare(&wrong).unwrap_err().code(),
            "prepare_binding_mismatch"
        );
        let mut unknown = input.clone();
        unknown["expected_finding_root"] = json!(f.fixture.operation());
        assert_eq!(prepare(&unknown).unwrap_err().code(), "invalid_request");
        let mut participant = input.clone();
        participant["actor_reference"] = json!("worker");
        assert!(
            prepare(&participant).is_err(),
            "preparation admitted the implementer as reviewer"
        );
        let prepared = prepare(&input).unwrap();
        assert_eq!(prepared.as_json()["write_authorized"], false);
        assert_eq!(prepared.as_json()["publication"], "not_attempted");
        let finding_request = &prepared.as_json()["request"];
        for key in [
            "actor_reference",
            "finding_id",
            "origin_role",
            "category",
            "acceptance_ids",
            "source_reference",
            "source_excerpt",
            "source_digest",
            "summary",
        ] {
            assert_eq!(
                finding_request[key], input[key],
                "Finding preparation changed {key}"
            );
        }
        assert_eq!(f.fixture.cut().view.source.cut(), &before);
        assert_eq!(
            runtime(),
            before_runtime,
            "Finding preparation republished runtime"
        );
        let mut stale_input = input.clone();
        stale_input["operation_id"] = json!(f.fixture.operation());
        stale_input["finding_id"] = json!("F-STALE-PREPARED");
        let stale = prepare(&stale_input).unwrap().as_json()["request"].clone();
        let result = crate::finding::api::record_current_json(
            f.fixture.roots(),
            &Fixture::bytes(finding_request),
        )
        .unwrap();
        let after_record = (f.fixture.cut().view.source.cut().clone(), runtime());
        assert!(
            crate::finding::api::record_current_json(f.fixture.roots(), &Fixture::bytes(&stale))
                .is_err(),
            "stale prepared Finding was silently rebound by the writer"
        );
        assert_eq!(
            (f.fixture.cut().view.source.cut().clone(), runtime()),
            after_record
        );
        assert_eq!(
            prepare(&input).unwrap_err().code(),
            "prepare_operation_already_recorded"
        );
        let exact = crate::planning::api::query_operation_json(
            f.fixture.roots(),
            &Fixture::bytes(finding_request),
        )
        .unwrap();
        assert_eq!(exact.as_json()["receipt"], result.as_json()["receipt"]);
        assert_eq!(current_finding(id)["state"], "open");
    }
    let s1_read_request = bound_read_request(None);
    let s1_read = bound_handoff(&s1_read_request).unwrap();
    assert_eq!(s1_read["schema_version"], 3);
    assert_eq!(s1_read["kind"], "implementation_review_overview");
    assert!(s1_read["review_proposal"].is_null());
    assert_eq!(
        s1_read["review_subject"]["review_basis_root"],
        first["review_basis_root"]
    );
    assert_eq!(
        s1_read["review_subject"]["findings"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(s1_read["review_subject"]["evidence_selector"].is_null());
    // NG-005 uses this existing CR/Resume/Evidence/Accepted/Release journey.
    // No synthetic Accepted state or one-fixture-per-consumer shortcut is used.
    use crate::planning::api::PlanningActionV1 as IssueAction;
    let issue_call = |action, value: &Value| {
        let request =
            crate::planning::api::PlanningRequestV1::from_json_v1(action, &Fixture::bytes(value))?;
        crate::planning::api::execute(f.fixture.roots(), request)
            .map(|output| output.as_json().clone())
    };
    let issue_envelope = || {
        let valid = crate::project::validate(f.fixture.roots()).unwrap();
        let cut = valid.as_json();
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"project_id":"PROJECT",
            "generation_id":generation,"operation_epoch":cut["operation_epoch"],
            "operation_id":f.fixture.operation(),"actor_reference":"issue-courier",
            "confirmation":{"actor_reference":"issue-courier","statement":"Register the complete Issue original"},
            "expected_planning_root":cut["planning_root"],"workspace_binding_digest":cut["workspace_binding_digest"],
            "route":"issue_record","decision":null,"observed_revocations":[]})
    };
    let selected =
        crate::project::status(f.fixture.roots()).unwrap().as_json()["selected_plan"].clone();
    let selected_facts = issue_call(
        IssueAction::CommitmentPrepare,
        &json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"project_id":"PROJECT",
            "generation_id":generation,"candidate_ref":selected
        }),
    )
    .unwrap();
    let preparation = &selected_facts["preparation"];
    let source = preparation["source_bundle"]["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .find(|endpoint| endpoint["endpoint_root"] == preparation["after_sources"]["endpoint_ref"])
        .unwrap()["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["key"]["source_ref"]["kind"] == "requirement")
        .unwrap();
    let candidate_root = preparation["baselines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|baseline| baseline["approved"]["reference"] == selected)
        .unwrap()["candidate_root"]
        .clone();
    let issue_binding = json!({"kind":"requirement","plan":selected,
        "candidate_root":candidate_root,
        "requirement_id":source["key"]["source_ref"]["requirement_id"],"source_id":source["id"]});
    let issue_source = json!({"kind":"user","original_proposer":"issue-user","registered_by":"issue-courier",
        "relay":[],"source_reference":"fixture://same-delivery-issue"});
    let mut issue_record = issue_envelope();
    issue_record["record"] = json!({"kind":"general","source":issue_source,
        "content":"Keep this requirement attached to the delivered commitment","impact_bindings":[issue_binding],"links":[]});
    let semantic_binding = json!({"kind":"requirement","plan":issue_binding["plan"],"requirement_id":issue_binding["requirement_id"]});
    let mut semantic_record = issue_record["record"].clone();
    semantic_record["impact_bindings"] = json!([semantic_binding]);
    let issue_input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"issue_operation_preparation",
        "operation_id":issue_record["operation_id"],"actor_reference":issue_record["actor_reference"],
        "confirmation":issue_record["confirmation"]["statement"],"intent":{"action":"record","record":semantic_record},
        "decision":null,"observed_revocations":[]});
    let prepared = crate::planning::api::issue_prepare_json(
        f.fixture.roots(),
        "record",
        &Fixture::bytes(&issue_input),
    )
    .unwrap();
    assert_eq!(prepared.as_json()["request"], issue_record);
    let issue_record = prepared.as_json()["request"].clone();
    crate::runtime::fail_next_at("runtime_before_bundle_staging");
    let failed_issue = json!(issue_call(IssueAction::IssueRecord, &issue_record).unwrap_err());
    assert_eq!(
        failed_issue["committed"]["publication"],
        "recovery_required"
    );
    let issue_receipt = failed_issue["committed"]["receipt"].clone();
    let issue_id = issue_receipt["issue_id"].clone();
    assert!(issue_id.is_string());
    let committed_issue_cut = f.fixture.cut().view.source.cut().clone();
    let before_exact_runtime = runtime();
    let exact = crate::planning::api::query_operation_json(
        f.fixture.roots(),
        &Fixture::bytes(&issue_record),
    )
    .unwrap();
    assert_eq!(exact.as_json()["outcome"], "exact");
    assert_eq!(exact.as_json()["receipt"], issue_receipt);
    assert_eq!(
        issue_call(IssueAction::IssueRecord, &issue_record).unwrap()["receipt"],
        issue_receipt
    );
    assert_eq!(f.fixture.cut().view.source.cut(), &committed_issue_cut);
    assert_eq!(
        runtime(),
        before_exact_runtime,
        "Issue Exact republished runtime"
    );
    let issue_current = |id: &Value| {
        issue_call(
            IssueAction::IssueCurrent,
            &json!({
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"issue_read",
                "project_id":"PROJECT","generation_id":generation,"expected_planning_root":null,
                "selection":{"mode":"current","issue_id":id}
            }),
        )
        .unwrap()
    };
    let original_finding = current_finding(&finding_id);
    let original = &original_finding["record"];
    let reference = json!({"kind":"finding","finding_id":finding_id,
        "original_root":original["record_root"],"version_root":original["record_root"],
        "coordinate":{"operation_epoch":original["request"]["operation_epoch"],
            "operation_id":original["request"]["operation_id"],"sequence":original["sequence"]}});
    let mut reference_record = issue_envelope();
    reference_record["record"] = json!({"kind":"reference_only","source":issue_source,
        "content":"Navigate to the original Finding and its live owner status","references":[reference]});
    let mut semantic_record = reference_record["record"].clone();
    semantic_record["references"] =
        json!([{"kind":"finding","finding_id":finding_id,"version_root":original["record_root"]}]);
    let reference_input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"issue_operation_preparation",
        "operation_id":reference_record["operation_id"],"actor_reference":reference_record["actor_reference"],
        "confirmation":reference_record["confirmation"]["statement"],"intent":{"action":"record","record":semantic_record},
        "decision":null,"observed_revocations":[]});
    let prepared = crate::planning::api::issue_prepare_json(
        f.fixture.roots(),
        "record",
        &Fixture::bytes(&reference_input),
    )
    .unwrap();
    assert_eq!(prepared.as_json()["request"], reference_record);
    let reference_record = prepared.as_json()["request"].clone();
    let reference_receipt =
        issue_call(IssueAction::IssueRecord, &reference_record).unwrap()["receipt"].clone();
    let reference_id = reference_receipt["issue_id"].clone();
    let reference_before = issue_current(&reference_id);
    assert_eq!(
        reference_before["facts"]["result"]["item"]["reference_status"][0]["current_status"]["state"],
        "open"
    );
    assert!(
        reference_before["facts"]["result"]["item"]["issue"]["body"]
            .get("fields")
            .is_none()
    );

    let cr_handoff = implementation_handoff(
        "changes_requested",
        None,
        dispositions("open"),
        "implementation-reviewer",
    );
    assert_eq!(cr_handoff["gaps"], json!([]));
    assert_eq!(
        cr_handoff["postreview_handoff"]["approved_work_package"],
        pending_read["approved_work_package"]
    );
    assert_ne!(
        cr_handoff["postreview_handoff"]["work_package_qualification"]["qualification_root"],
        pending_read["work_package_qualification"]["qualification_root"]
    );
    assert_eq!(
        cr_handoff["postreview_handoff"]["issue_gate"]["status"],
        "blocked"
    );
    // Issue records changed the canonical prefix after S1 was read. They do
    // not silently change S1 or require a global context/read-prefix pin.
    let s1_intent = bound_intent_request(
        &s1_read_request,
        &s1_read["review_subject"],
        "changes_requested",
        dispositions("open"),
    );
    let bound_cr = bound_handoff(&s1_intent).unwrap();
    assert_eq!(bound_cr["gaps"], json!([]));
    assert_eq!(bound_cr["review_subject"], s1_read["review_subject"]);
    let cr = bound_cr["review_proposal"].clone();
    assert_eq!(
        cr["expected_review_basis_root"],
        s1_read["review_subject"]["review_basis_root"]
    );
    assert_eq!(cr["findings"], cr_handoff["review_proposal"]["findings"]);
    assert_eq!(cr["schema_version"], 3);
    assert!(cr["evidence_selector"].is_null());
    for invalid in [
        "missing_subject",
        "null_subject",
        "extra_subject_field",
        "duplicate_finding",
        "old_intent_path",
        "missing_projection",
    ] {
        let mut request = s1_intent.clone();
        match invalid {
            "missing_subject" => {
                request["review_intent"]
                    .as_object_mut()
                    .unwrap()
                    .remove("expected_subject");
            }
            "null_subject" => request["review_intent"]["expected_subject"] = Value::Null,
            "extra_subject_field" => {
                request["review_intent"]["expected_subject"]["context_digest"] =
                    first["review_basis_root"].clone()
            }
            "duplicate_finding" => {
                let row = request["review_intent"]["expected_subject"]["findings"][0].clone();
                request["review_intent"]["expected_subject"]["findings"]
                    .as_array_mut()
                    .unwrap()
                    .push(row);
            }
            "old_intent_path" => request["review_intent"]["evidence_manifest_path"] = Value::Null,
            _ => {
                request.as_object_mut().unwrap().remove("projection");
            }
        }
        assert!(
            crate::context::ContextRequestV1::from_json_v1(
                crate::context::ContextActionV1::ReviewHandoff,
                &Fixture::bytes(&request)
            )
            .is_err(),
            "{invalid}"
        );
    }
    for field in ["finding_record_root", "correction_lineage_root"] {
        let mut request = s1_intent.clone();
        request["review_intent"]["expected_subject"]["findings"][0][field] =
            json!(f.fixture.operation());
        assert_eq!(
            bound_handoff(&request).unwrap_err().code(),
            "implementation_review_subject_mismatch"
        );
    }
    let cr_receipt = mutate("review", &cr).unwrap()["receipt"].clone();
    let changed = current();
    let cr_read = read_postreview(
        crate::context::ContextActionV1::ExecutionHandoff,
        &postreview_request(),
    )
    .unwrap();
    assert_eq!(
        cr_read["attempt"]["state"],
        json!(AttemptState::ChangesRequested)
    );
    assert_eq!(
        cr_read["attempt"]["active_review"],
        changed["active_review"]
    );
    assert_eq!(changed["state"], json!(AttemptState::ChangesRequested));
    assert_eq!(
        changed["submission"], first["submission"],
        "CR cannot rewrite Submit proof"
    );
    assert!(serde_json::from_slice::<Value>(&runtime()).unwrap()["lease"].is_null());
    assert!(
        !f.execution.path().join("native.launches").exists(),
        "CR demanded native Evidence"
    );
    let resume_input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "kind":"attempt_resume_preparation","operation_id":f.fixture.operation(),
        "actor_reference":"worker","subject":{"attempt_id":f.attempt,"review_root":changed["active_review"]["root"]},
        "statement":"Resume the same Attempt for the requested correction"});
    let prepare_resume = |input: &Value| {
        crate::attempt::mutation::resume_prepare(f.fixture.roots(), &Fixture::bytes(input))
    };
    let before_resume_prepare = f.fixture.cut().view.source.cut().clone();
    let before_resume_runtime = runtime();
    let mut wrong_review = resume_input.clone();
    wrong_review["subject"]["review_root"] = json!(f.fixture.operation());
    assert_eq!(
        prepare_resume(&wrong_review).unwrap_err().code(),
        "prepare_binding_mismatch"
    );
    let mut wrong_actor = resume_input.clone();
    wrong_actor["actor_reference"] = json!("other-worker");
    assert!(
        prepare_resume(&wrong_actor).is_err(),
        "Resume preparation replaced the requested actor"
    );
    let mut unknown = resume_input.clone();
    unknown["expected_binding_root"] = json!(f.fixture.operation());
    assert_eq!(
        prepare_resume(&unknown).unwrap_err().code(),
        "invalid_request"
    );
    let product = root.join("src/work_package-0.rs");
    let original_bytes = fs::read(&product).unwrap();
    fs::write(&product, b"// dirty after review\n").unwrap();
    assert!(
        prepare_resume(&resume_input).is_err(),
        "Resume preparation accepted dirty reviewed bytes"
    );
    fs::write(&product, original_bytes).unwrap();
    let reviewed_head = planning::git_text(root, &["rev-parse", "HEAD"]);
    planning::git(
        root,
        &[
            "commit",
            "--allow-empty",
            "-qm",
            "Move only the fixture HEAD",
        ],
    );
    assert!(
        prepare_resume(&resume_input).is_err(),
        "Resume preparation accepted another HEAD"
    );
    // The empty commit has the identical tree; restore only the fixture ref,
    // preserving all uncommitted canonical review records.
    planning::git(root, &["update-ref", "HEAD", reviewed_head.trim()]);
    let resume_prepared = prepare_resume(&resume_input).unwrap();
    assert_eq!(resume_prepared.as_json()["write_authorized"], false);
    assert_eq!(resume_prepared.as_json()["publication"], "not_attempted");
    let resume = resume_prepared.as_json()["request"].clone();
    assert_eq!(resume["statement"], resume_input["statement"]);
    assert_eq!(resume["actor_reference"], resume_input["actor_reference"]);
    assert_eq!(f.fixture.cut().view.source.cut(), &before_resume_prepare);
    assert_eq!(
        runtime(),
        before_resume_runtime,
        "Resume preparation republished runtime"
    );
    let mut stale_input = resume_input.clone();
    stale_input["operation_id"] = json!(f.fixture.operation());
    let stale_resume = prepare_resume(&stale_input).unwrap().as_json()["request"].clone();
    let resumed_receipt = mutate("resume", &resume).unwrap()["receipt"].clone();
    let after_resume = (f.fixture.cut().view.source.cut().clone(), runtime());
    assert!(mutate("resume", &stale_resume).is_err());
    assert_eq!(
        (f.fixture.cut().view.source.cut().clone(), runtime()),
        after_resume
    );
    assert_eq!(
        prepare_resume(&resume_input).unwrap_err().code(),
        "prepare_operation_already_recorded"
    );
    let exact_resume =
        crate::planning::api::query_operation_json(f.fixture.roots(), &Fixture::bytes(&resume))
            .unwrap();
    assert_eq!(exact_resume.as_json()["receipt"], resumed_receipt);
    assert_eq!(current()["state"], json!(AttemptState::InProgress));
    let lease: Value = serde_json::from_slice(&runtime()).unwrap();
    assert_eq!(lease["lease"]["attempt_id"], json!(f.attempt));
    assert!(
        !lease["lease"].is_null(),
        "Resume did not publish an actual write lease"
    );
    fs::write(root.join("src/work_package-0.rs"), b"// corrected\n").unwrap();
    planning::git(root, &["add", "--", "src/work_package-0.rs"]);
    planning::git(
        root,
        &["commit", "-qm", "Correct the reviewed fixture behavior"],
    );
    mutate("checkpoint", &progress_request("checkpoint")).unwrap();
    let submit = progress_request("submit");
    mutate("submit", &submit).unwrap();
    let second = current();
    assert_eq!(second["state"], json!(AttemptState::ReviewPending));
    assert_eq!(second["delivery_base"], first["delivery_base"]);
    assert_ne!(second["submission"]["root"], first["submission"]["root"]);
    assert_ne!(second["candidate"], first["candidate"]);
    assert_eq!(
        bound_handoff(&s1_intent).unwrap_err().code(),
        "implementation_review_subject_mismatch",
        "same Attempt CR/Resume/resubmit rebound the S1 judgment onto S2"
    );
    let s2_unselected = bound_handoff(&bound_read_request(None)).unwrap();
    assert_ne!(
        s2_unselected["review_subject"]["review_basis_root"],
        s1_read["review_subject"]["review_basis_root"]
    );
    assert_eq!(
        s2_unselected["review_subject"]["review_basis_root"],
        second["review_basis_root"]
    );
    let participants = second["participant_basis"]["participants"]
        .as_array()
        .unwrap();
    for prior in first["participant_basis"]["participants"]
        .as_array()
        .unwrap()
    {
        assert!(
            participants.contains(prior),
            "Resume discarded a recorded participant"
        );
    }
    assert!(
        participants
            .iter()
            .any(|row| row["declared_reference"] == "correction-contributor")
    );
    let prepared = f.prepare_observed("corrected");
    assert_eq!(prepared["current_facts"]["satisfied"], false);
    let evidence = prepared["request_template"].clone();
    let selector = json!({"manifest_path":evidence["manifest_path"],"manifest_digest":evidence["manifest_digest"]});
    let missing_handoff = implementation_handoff(
        "pass",
        Some(&selector),
        dispositions("resolved"),
        "implementation-reviewer",
    );
    assert!(missing_handoff["review_proposal"].is_null());
    assert!(!missing_handoff["gaps"].as_array().unwrap().is_empty());
    let missing = review_request("pass", Some(&selector), dispositions("resolved"));
    let before_missing = f.fixture.cut().view.source.cut().clone();
    assert!(
        mutate("review", &missing).is_err(),
        "PASS accepted absent Evidence"
    );
    assert_eq!(f.fixture.cut().view.source.cut(), &before_missing);
    journey_run(&f, "evidence.run", &evidence);
    assert_eq!((f.launches("native"), f.launches("adapter")), (1, 1));
    let excluded_handoff =
        implementation_handoff("pass", Some(&selector), dispositions("resolved"), "worker");
    assert!(excluded_handoff["review_proposal"].is_null());
    assert!(!excluded_handoff["gaps"].as_array().unwrap().is_empty());
    let blocked_issue_handoff = implementation_handoff(
        "pass",
        Some(&selector),
        dispositions("resolved"),
        "implementation-reviewer",
    );
    assert_eq!(
        blocked_issue_handoff["postreview_handoff"]["issue_gate"]["status"],
        "blocked"
    );
    assert_eq!(
        blocked_issue_handoff["postreview_handoff"]["evidence"]["evaluations"][0]["satisfied"],
        true
    );
    assert!(blocked_issue_handoff["review_proposal"].is_null());
    let blocked = review_request("pass", Some(&selector), dispositions("resolved"));
    let blocked_cut = f.fixture.cut().view.source.cut().clone();
    assert!(mutate("review", &blocked).is_err());
    assert_eq!(f.fixture.cut().view.source.cut(), &blocked_cut);
    let pass_read_request = bound_read_request(Some(&selector));
    let pass_read = bound_handoff(&pass_read_request).unwrap();
    assert_eq!(pass_read["review_subject"]["evidence_selector"], selector);
    assert!(pass_read["review_proposal"].is_null());
    let submitted = current();
    let mut issue_link = issue_envelope();
    issue_link["route"] = json!("issue_change");
    issue_link["issue_id"] = issue_id.clone();
    issue_link["change"] = json!({"kind":"general","change":{
        "fields":{"content":"Keep this requirement attached to the delivered commitment",
            "impact_bindings":[issue_binding],"decision":"pending","reason":null,"revisit_conditions":[],
            "links":[{"binding":issue_binding,"target":{"kind":"attempt","work_package":submitted["binding"]["work_package_source"]["approved_ref"],
                "attempt_id":f.attempt,"submission_root":submitted["submission"]["root"]}}]},
        "provenance_correction":null,"note":"Link this exact submitted delivery"}});
    let mut semantic_change = issue_link["change"].clone();
    semantic_change["change"]["fields"]["impact_bindings"] = json!([semantic_binding]);
    semantic_change["change"]["fields"]["links"] = json!([{"binding":semantic_binding,
        "target":{"kind":"attempt","attempt_id":f.attempt,"submission_root":submitted["submission"]["root"]}}]);
    let input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"issue_operation_preparation",
        "operation_id":issue_link["operation_id"],"actor_reference":issue_link["actor_reference"],
        "confirmation":issue_link["confirmation"]["statement"],"decision":null,"observed_revocations":[],
        "intent":{"action":"change","subject":{"issue_id":issue_id,"issue_root":issue_current(&issue_id)["facts"]["result"]["item"]["issue"]["root"]},
            "change":semantic_change}});
    let mut wrong = input.clone();
    wrong["intent"]["change"]["change"]["fields"]["links"][0]["target"]["submission_root"] =
        json!(f.fixture.operation());
    assert_eq!(
        crate::planning::api::issue_prepare_json(
            f.fixture.roots(),
            "change",
            &Fixture::bytes(&wrong)
        )
        .unwrap_err()
        .code(),
        "prepare_binding_mismatch"
    );
    let prepared = crate::planning::api::issue_prepare_json(
        f.fixture.roots(),
        "change",
        &Fixture::bytes(&input),
    )
    .unwrap();
    assert_eq!(prepared.as_json()["request"], issue_link);
    let issue_link = prepared.as_json()["request"].clone();
    let mut stale_input = input.clone();
    stale_input["operation_id"] = json!(f.fixture.operation());
    let stale = crate::planning::api::issue_prepare_json(
        f.fixture.roots(),
        "change",
        &Fixture::bytes(&stale_input),
    )
    .unwrap()
    .as_json()["request"]
        .clone();
    issue_call(IssueAction::IssueChange, &issue_link).unwrap();
    let after_link = (f.fixture.cut().view.source.cut().clone(), runtime());
    assert!(
        issue_call(IssueAction::IssueChange, &stale).is_err(),
        "Issue writer admitted a stale prepared cut"
    );
    assert_eq!(
        (f.fixture.cut().view.source.cut().clone(), runtime()),
        after_link
    );
    let linked_handoff = read_postreview(
        crate::context::ContextActionV1::ExecutionHandoff,
        &postreview_request(),
    )
    .unwrap();
    assert_eq!(linked_handoff["issue_gate"]["status"], "clear");
    assert_eq!(
        linked_handoff["issue_gate"]["planning_root"],
        linked_handoff["release"]["basis"]["issue_gate"]["planning_root"]
    );
    assert_eq!(
        linked_handoff["release"]["basis"]["issue_gate"]["status"],
        "clear"
    );
    assert_eq!(
        linked_handoff["evidence"]["evaluations"][0]["satisfied"],
        true
    );
    let passing_handoff = implementation_handoff(
        "pass",
        Some(&selector),
        dispositions("resolved"),
        "implementation-reviewer",
    );
    assert_eq!(passing_handoff["gaps"], json!([]));
    let pass_intent = bound_intent_request(
        &pass_read_request,
        &pass_read["review_subject"],
        "pass",
        dispositions("resolved"),
    );
    let bound_pass = bound_handoff(&pass_intent).unwrap();
    assert_eq!(bound_pass["gaps"], json!([]));
    assert_eq!(bound_pass["review_subject"], pass_read["review_subject"]);
    let pass = bound_pass["review_proposal"].clone();
    assert_eq!(pass["schema_version"], 3);
    assert_eq!(
        pass["expected_review_basis_root"],
        pass_read["review_subject"]["review_basis_root"]
    );
    assert_eq!(
        pass["findings"],
        passing_handoff["review_proposal"]["findings"]
    );
    assert_eq!(pass["evidence_selector"], selector);
    let mut wrong_manifest = pass_intent.clone();
    wrong_manifest["review_intent"]["expected_subject"]["evidence_selector"]["manifest_digest"] =
        json!(f.fixture.operation());
    assert_eq!(
        bound_handoff(&wrong_manifest).unwrap_err().code(),
        "implementation_review_subject_mismatch"
    );
    let before_disposition_negatives = f.fixture.cut().view.source.cut().clone();
    for invalid in [
        "missing_blocker",
        "extra",
        "duplicate",
        "wrong_version",
        "wrong_lineage",
    ] {
        let mut wrong = pass.clone();
        match invalid {
            "missing_blocker" => {
                wrong["findings"].as_array_mut().unwrap().pop();
            }
            "extra" => {
                let mut row = wrong["findings"][0].clone();
                row["finding_id"] = json!("F-NOT-APPLICABLE-SET");
                wrong["findings"].as_array_mut().unwrap().insert(1, row);
            }
            "duplicate" => {
                let row = wrong["findings"][0].clone();
                wrong["findings"].as_array_mut().unwrap().push(row);
            }
            "wrong_version" => {
                wrong["findings"][0]["finding_record_root"] = json!(f.fixture.operation());
            }
            _ => {
                wrong["findings"][0]["correction_lineage_root"] = json!(f.fixture.operation());
            }
        }
        let error = mutate("review", &wrong).unwrap_err();
        if invalid == "extra" {
            assert_eq!(error.code(), "upstream_authority", "{error:?}");
            assert_eq!(
                error.detail(),
                "Review adds a non-applicable Finding",
                "{error:?}"
            );
        } else {
            assert!(
                matches!(error.code(), "upstream_authority" | "corrupt_attempt_event"),
                "{invalid}: {error:?}"
            );
        }
        assert_eq!(
            f.fixture.cut().view.source.cut(),
            &before_disposition_negatives
        );
    }
    let before_pass = f.fixture.cut().view.source.cut().clone();
    let runtime_before = runtime();
    let mut supplied_clock = pass.clone();
    supplied_clock["evaluation_time_ms"] = json!(0);
    assert!(
        mutate("review", &supplied_clock).is_err(),
        "caller supplied the decision clock"
    );
    let mut self_review = pass.clone();
    self_review["actor_reference"] = json!("worker");
    self_review["reviewer_reference"] = json!("worker");
    assert!(
        mutate("review", &self_review).is_err(),
        "implementer became independent reviewer"
    );
    self_review["actor_reference"] = json!("correction-contributor");
    self_review["reviewer_reference"] = json!("correction-contributor");
    assert!(
        mutate("review", &self_review).is_err(),
        "recorded contributor became independent reviewer"
    );
    assert_eq!(f.fixture.cut().view.source.cut(), &before_pass);
    assert_eq!(runtime(), runtime_before);
    let pointer_path = root.join(".keelume/current-v3/pointer.json");
    let before_review_pointer = fs::read(&pointer_path).unwrap();
    let accepted_receipt = mutate("review", &pass).unwrap()["receipt"].clone();
    let accepted = current();
    assert_eq!(accepted["state"], json!(AttemptState::Accepted));
    assert_eq!(accepted["delivery_base"], first["delivery_base"]);
    assert_eq!(current_finding(&finding_id)["state"], "open");
    assert_eq!(current_finding(&inapplicable_id)["state"], "open");
    let open_read = read_postreview(
        crate::context::ContextActionV1::ExecutionHandoff,
        &postreview_request(),
    )
    .unwrap();
    assert_eq!(open_read["capsule"]["historical_accepted"], true);
    assert_eq!(
        open_read["capsule"]["release_ready"], false,
        "Accepted erased an open Finding restriction"
    );
    assert_eq!(open_read["evidence"]["evaluations"][0]["satisfied"], true);
    let mut open_overview_request = postreview_request();
    open_overview_request["projection"] = json!("overview");
    let open_overview = read_postreview(
        crate::context::ContextActionV1::Section,
        &open_overview_request,
    )
    .unwrap();
    let open_assessment = open_overview["assessment"].as_array().unwrap();
    for row in open_assessment {
        let pointer = row["pointer"].as_str().unwrap();
        assert_eq!(
            row.get("value").expect("assessment value"),
            open_read
                .pointer(pointer)
                .expect("open Finding assessment original")
        );
    }
    for pointer in [
        "/release/basis/ready",
        "/release/basis/finding_release_allowed",
    ] {
        assert_eq!(
            open_assessment
                .iter()
                .find(|row| row["pointer"] == pointer)
                .unwrap()["value"],
            false
        );
    }
    assert!(
        open_assessment.iter().any(|row| {
            row["pointer"]
                .as_str()
                .unwrap()
                .starts_with("/release/basis/finding_facts/findings/")
                && row["pointer"].as_str().unwrap().ends_with("/status")
                && row["value"] == "applicable"
        }),
        "open Finding owner judgment disappeared from overview"
    );
    let mut active = postreview_request();
    active["schema_version"] = json!(1);
    active["mode"] = json!("active");
    active["role"] = json!("implementer");
    assert!(read_postreview(crate::context::ContextActionV1::Capsule, &active).is_err());
    assert!(serde_json::from_slice::<Value>(&runtime()).unwrap()["lease"].is_null());
    fs::remove_dir_all(f.execution.path().join("corrected")).unwrap();
    let resolution_request = |id: &keelume_model::FindingId| {
        let cut = f.fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let record = owners.attempt.record(&f.attempt).unwrap();
        let qualified = owners
            .work_package
            .qualified_approval(&owners.planning, record.work_package_id())
            .unwrap()
            .unwrap();
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "generation_id":generation,"project_id":"PROJECT","operation_id":f.fixture.operation(),
            "operation_epoch":owners.bootstrap.operation_epoch(),"actor_reference":"implementation-reviewer",
            "work_package_id":record.work_package_id(),"finding_id":id,
            "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
            "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
            "expected_record_root":owners.finding.version_root(id).unwrap(),
            "work_package_qualification_root":qualified.qualification_root(),
            "action":{"kind":"resolve_accepted","attempt_id":f.attempt},
            "note":"Resolve using this exact accepted review and its matching disposition","confirmation":null})
    };
    // Retain another true reading at the existing Finding-version transition;
    // no additional Accepted fixture or synthetic Finding state is needed.
    let before_finding_change = bound_handoff(&pass_read_request).unwrap();
    let finding_change_intent = bound_intent_request(
        &pass_read_request,
        &before_finding_change["review_subject"],
        "pass",
        pass["findings"].clone(),
    );
    let before_finding_version = current_finding(&finding_id)["record_root"].clone();
    let resolve_expected = resolution_request(&finding_id);
    let resolve_input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"finding_read",
        "generation_id":generation,"project_id":"PROJECT",
        "selection":{"mode":"current","finding_id":finding_id,"expected_reading":null,
            "change_intent":{"operation_id":resolve_expected["operation_id"],"actor_reference":resolve_expected["actor_reference"],
                "action":resolve_expected["action"],"note":resolve_expected["note"],"confirmation":resolve_expected["confirmation"]}}});
    let before_resolve_prepare = (f.fixture.cut().view.source.cut().clone(), runtime());
    let resolve_read =
        crate::finding::api::query_current_json(f.fixture.roots(), &Fixture::bytes(&resolve_input))
            .unwrap();
    assert_eq!(resolve_read.as_json()["write_authorized"], false);
    assert_eq!(
        resolve_read.as_json()["proposal_status"]["status"],
        "prepared"
    );
    assert_eq!(resolve_read.as_json()["change_proposal"], resolve_expected);
    assert_eq!(
        (f.fixture.cut().view.source.cut().clone(), runtime()),
        before_resolve_prepare
    );
    let resolve = resolve_read.as_json()["change_proposal"].clone();
    let resolved_receipt = crate::finding::api::execute(
        f.fixture.roots(),
        crate::finding::api::FindingRequestV1::from_json_v1(
            crate::finding::api::FindingActionV1::Resolve,
            &Fixture::bytes(&resolve),
        )
        .unwrap(),
    )
    .unwrap()
    .as_json()["receipt"]
        .clone();
    let resolved = current_finding(&finding_id);
    assert_eq!(resolved["state"], "resolved");
    assert_ne!(resolved["record_root"], before_finding_version);
    assert_eq!(
        bound_handoff(&finding_change_intent).unwrap_err().code(),
        "implementation_review_subject_mismatch",
        "a judged Finding version was silently rebound"
    );
    let not_resolved = resolution_request(&inapplicable_id);
    let before_invalid = f.fixture.cut().view.source.cut().clone();
    assert!(
        crate::finding::api::execute(
            f.fixture.roots(),
            crate::finding::api::FindingRequestV1::from_json_v1(
                crate::finding::api::FindingActionV1::Resolve,
                &Fixture::bytes(&not_resolved),
            )
            .unwrap(),
        )
        .is_err(),
        "NotApplicable was treated as the exact Resolved disposition"
    );
    assert_eq!(f.fixture.cut().view.source.cut(), &before_invalid);
    let invalidate_call = |request: &Value| {
        crate::finding::api::FindingRequestV1::from_json_v1(
            crate::finding::api::FindingActionV1::Disposition,
            &Fixture::bytes(request),
        )
        .and_then(|request| crate::finding::api::execute(f.fixture.roots(), request))
    };
    let mut invalidate = resolution_request(&inapplicable_id);
    invalidate["action"] = json!({"kind":"invalidate"});
    invalidate["work_package_qualification_root"] = Value::Null;
    invalidate["note"] = json!("The exact human declaration invalidates this inapplicable finding");
    assert!(
        invalidate_call(&invalidate).is_err(),
        "Invalidate accepted absent human declaration"
    );
    invalidate["confirmation"] = json!({
        "project_id":invalidate["project_id"],"generation_id":invalidate["generation_id"],"finding_id":invalidate["finding_id"],
        "human_reference":"fixture-human","finding_record_root":invalidate["expected_planning_root"],
        "action":"finding_invalidate","target_plan_ref":null,
        "statement":"Invalidate this exact synthetic Finding",
        "source_reference":"fixture://human-invalidation",
        "original_text":"I authorize invalidating F-INAPPLICABLE at its exact current record root."
    });
    assert!(
        invalidate_call(&invalidate).is_err(),
        "Invalidate accepted a different record-root declaration"
    );
    assert_eq!(f.fixture.cut().view.source.cut(), &before_invalid);
    invalidate["confirmation"]["finding_record_root"] = invalidate["expected_record_root"].clone();
    let invalidated_receipt = invalidate_call(&invalidate).unwrap().as_json()["receipt"].clone();
    let invalidated = current_finding(&inapplicable_id);
    assert_eq!(invalidated["state"], "invalidated");

    // All reads below share the genuine Accepted/Finding lifecycle above.
    let context_request = crate::context::ContextRequestV1::from_json_v1(
        crate::context::ContextActionV1::ExecutionHandoff,
        &Fixture::bytes(&postreview_request()),
    )
    .unwrap();
    let mut demand = context_request.read_demand().unwrap();
    demand.release = Some(crate::read_view::ReleaseReadDemand::Current);
    let preparation = json!({"protocol":"keelume/1","schema_version":2,
        "kind":"evidence_run_preparation","actor_reference":"worker","attempt_id":f.attempt,
        "operation_id":f.fixture.operation(),"manifest_path":"fixtures/manifest.json",
        "selected_verification_ids":["V-A","V-B"]});
    demand.controlled_evidence = Some(crate::read_view::ControlledEvidenceReadDemandV1 {
        current: true,
        verification_plan: Some(
            crate::read_view::EvidenceRunPreparationV1::from_json_v1(&Fixture::bytes(&preparation))
                .unwrap(),
        ),
    });
    let mut app = crate::application::Application::open(f.fixture.roots(), demand).unwrap();
    let held = app.read_view();
    let context = held.batch().postreview_context().unwrap();
    let handoff = context.handoff_output();
    assert_handoff(&handoff);
    let controlled = held.batch().controlled_evidence().unwrap();
    let prepared_plan = controlled.verification_plan().unwrap();
    let prepared_raw = Path::new(
        prepared_plan["request_template"]["raw_output_directory"]
            .as_str()
            .unwrap(),
    );
    assert_eq!(prepared_plan["schema_version"], 2);
    assert_eq!(prepared_plan["request_template"]["schema_version"], 1);
    assert_eq!(
        prepared_plan["raw_output_location"]["selection"],
        "project_default"
    );
    assert_eq!(
        prepared_raw.parent().unwrap(),
        fs::canonicalize(f.roots().canonical_root)
            .unwrap()
            .join(".keelume/materials/evidence/runs")
    );
    let prepared_facts = &prepared_plan["current_facts"];
    let post_facts = &handoff["evidence"]["evaluations"][0];
    let release_facts = &handoff["release"]["observations"]["evidence"][0];
    assert_eq!(prepared_facts["satisfied"], true);
    assert_eq!(
        prepared_facts["evaluation_root"],
        post_facts["evaluation_root"]
    );
    assert_eq!(
        prepared_facts["evaluation_root"],
        release_facts["evaluation_root"]
    );
    assert_eq!(
        prepared_facts["evaluation_time_ms"],
        handoff["evaluation_time_ms"]
    );
    assert_eq!(prepared_facts["source_cut"], post_facts["source_cut"]);
    assert_eq!(
        controlled.current().unwrap()["source_cut"]["sequence"],
        prepared_facts["source_cut"]["sequence"]
    );
    assert!(
        !prepared_raw.exists(),
        "combined held preparation created raw output"
    );

    assert_eq!(handoff["capsule"]["release_ready"], true);
    assert_eq!(
        handoff["attempt"]["active_review"],
        accepted["active_review"]
    );
    let digest = context.context_digest().clone();
    let selectors = vec![
        String::new(),
        "/capsule/lease".into(),
        "/evidence".into(),
        "/checkpoint".into(),
        "/startup".into(),
        "/work_package_qualification".into(),
    ];
    let sections = context.sections_output(&digest, &selectors).unwrap();
    assert_eq!(sections["sections"][0]["value"], handoff);
    for row in sections["sections"].as_array().unwrap().iter().skip(1) {
        assert_eq!(
            &row["value"],
            handoff.pointer(row["pointer"].as_str().unwrap()).unwrap()
        );
    }
    assert!(
        context
            .sections_output(&digest, &["/evidence".into(), "/absent".into()])
            .is_err()
    );
    assert!(context.sections_output(&digest, &["/~2".into()]).is_err());
    let other = keelume_model::Sha256Digest::new(format!("sha256:{}", "f".repeat(64))).unwrap();
    assert!(context.sections_output(&other, &selectors).is_err());
    let overview = context.overview_output();
    assert_eq!(overview["startup"], handoff["startup"]);
    assert_eq!(overview["sections_request"]["role"], "observer");
    let assessment = overview["assessment"].as_array().unwrap();
    for row in assessment {
        let pointer = row["pointer"].as_str().unwrap();
        assert_eq!(row.as_object().unwrap().len(), 2);
        assert_eq!(
            row.get("value").expect("assessment value"),
            handoff.pointer(pointer).expect("assessment original")
        );
        assert!(!["/evidence", "/findings", "/release"].contains(&pointer));
    }
    let assessed = |pointer: &str| {
        &assessment
            .iter()
            .find(|row| row["pointer"] == pointer)
            .unwrap_or_else(|| panic!("missing assessment {pointer}"))["value"]
    };
    assert_eq!(assessed("/attempt/state"), "accepted");
    assert_eq!(assessed("/capsule/historical_accepted"), true);
    assert_eq!(assessed("/capsule/lease/status"), "unknown");
    assert_eq!(
        assessed("/capsule/lease/reason"),
        "runtime was not observed"
    );
    assert_eq!(assessed("/evidence/status"), "evaluated");
    assert!(assessed("/evidence/reason").is_null());
    assert_eq!(
        assessed("/work_package_qualification/same_attempt_approval"),
        true
    );
    assert_eq!(assessed("/release/basis/ready"), true);
    assert_eq!(assessed("/evidence/evaluations/0/satisfied"), true);
    for (i, evaluation) in handoff["evidence"]["evaluations"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        for (j, _) in evaluation["obligations"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            for field in ["status", "reasons"] {
                assessed(&format!(
                    "/evidence/evaluations/{i}/obligations/{j}/{field}"
                ));
            }
        }
    }
    for (i, _) in handoff["release"]["basis"]["work_packages"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        assessed(&format!("/release/basis/work_packages/{i}/block_reasons"));
    }
    for (i, _) in handoff["release"]["basis"]["finding_facts"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        for field in ["status", "reason"] {
            assessed(&format!(
                "/release/basis/finding_facts/findings/{i}/{field}"
            ));
        }
    }
    let fresh_request = overview["sections_request"].clone();
    std::thread::sleep(std::time::Duration::from_millis(2));
    let fresh = read_postreview(crate::context::ContextActionV1::Section, &fresh_request).unwrap();
    assert_eq!(fresh["read_prefix"], overview["read_prefix"]);
    assert!(
        fresh["evaluation_time_ms"].as_u64().unwrap()
            > overview["evaluation_time_ms"].as_u64().unwrap()
    );
    assert_ne!(fresh["context_digest"], overview["context_digest"]);
    assert_eq!(
        context.sections_output(&digest, &selectors).unwrap(),
        sections
    );
    for bad in [
        {
            let mut v = fresh_request.clone();
            v.as_object_mut().unwrap().remove("expected_read_prefix");
            v
        },
        {
            let mut v = fresh_request.clone();
            v["expected_read_prefix"] = Value::Null;
            v
        },
        {
            let mut v = fresh_request.clone();
            v["expected_read_prefix"] = json!({"last_sequence":1});
            v
        },
        {
            let mut v = fresh_request.clone();
            v["expected_read_prefix"]["byte_boundary"] = json!(0);
            v
        },
        {
            let mut v = fresh_request.clone();
            v["expected_context_digest"] = json!(digest);
            v
        },
        {
            let mut v = fresh_request.clone();
            v["evaluation_time_ms"] = json!(0);
            v
        },
    ] {
        assert!(read_postreview(crate::context::ContextActionV1::Section, &bad).is_err());
    }
    let prepare_review = |reviewer: &str| {
        crate::release::review_confirmation_json(f.fixture.roots(),&Fixture::bytes(&json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "kind":"release_review_confirmation_preparation","generation_id":generation,"project_id":"PROJECT",
            "reviewer_reference":reviewer,"statement":"Review this full current Release basis"
        }))).map(|output|output.as_json().clone())
    };
    let before_release = f.fixture.cut().view.source.cut().clone();
    let before_release_runtime = runtime();
    for reviewer in [
        "worker",
        "correction-contributor",
        "implementation-reviewer",
    ] {
        assert!(
            prepare_review(reviewer).is_err(),
            "Release reviewer included an excluded participant"
        );
    }
    let request_for = |proposal: &Value| {
        let cut = f.fixture.cut();
        let owners = cut.view.initialized().unwrap();
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"kind":"release_reconcile",
            "project_id":"PROJECT","generation_id":generation,"operation_epoch":owners.bootstrap.operation_epoch(),
            "operation_id":f.fixture.operation(),"actor_reference":"fixture-human",
            "expected":{"sequence":cut.view.source.cut().last_sequence,
                "event_digest":cut.view.source.cut().last_digest,"owner_roots":owners.roots()},
            "release_basis_root":proposal["review"]["release_basis_root"],"review":proposal["review"],
            "observed_snapshots":[proposal["snapshot"]],
            "human_approval":{"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"human_release_approval",
                "project_id":"PROJECT","generation_id":generation,"issuer_reference":"fixture-human",
                "release_basis_root":proposal["review"]["release_basis_root"],
                "observed_snapshot_root":proposal["review"]["observed_snapshot_root"],
                "review_confirmation_root":proposal["review_confirmation_root"],
                "statement":"Approve this exact synthetic Release","source_reference":"fixture://human-release",
                "original_text":"I approve this exact synthetic Release basis and review."}})
    };
    let reconcile = |request: &Value| {
        crate::release::mutation::ReleaseReconcileRequestV1::from_json_v1(&Fixture::bytes(request))
            .and_then(|request| crate::release::mutation::execute(f.fixture.roots(), request))
            .map(|output| output.as_json().clone())
    };
    let human_review = request_for(&prepare_review("fixture-human").unwrap());
    assert!(
        reconcile(&human_review).is_err(),
        "human approver also became independent Release reviewer"
    );
    let proposal = prepare_review("release-reviewer").unwrap();
    let mut release_request = request_for(&proposal);
    let prepare_reconcile = |request: &Value| {
        crate::release::reconcile_preparation_json(f.fixture.roots(),&Fixture::bytes(&json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"release_reconcile_preparation",
            "operation_id":request["operation_id"],"actor_reference":request["actor_reference"],
            "review":request["review"],"human_approval":request["human_approval"],
            "observed_snapshots":request["observed_snapshots"]
        }))).map(|value|value.as_json()["request"].clone())
    };
    assert_eq!(
        prepare_reconcile(&release_request).unwrap(),
        release_request
    );
    assert!(prepare_reconcile(&human_review).is_err());
    assert_eq!(
        proposal["review"]["observed_snapshot_root"],
        proposal["snapshot"]["snapshot_root"]
    );
    assert_eq!(proposal["snapshot"]["basis"]["ready"], true);
    assert_eq!(proposal["snapshot"]["schema_version"], 2);
    assert_eq!(release_request["review"]["schema_version"], 1);
    assert_eq!(release_request["human_approval"]["schema_version"], 1);
    // Keep all other admission facts valid so these are version refusals,
    // followed below by the unchanged genuine success and Exact witnesses.
    let mut old_request = release_request.clone();
    old_request["schema_version"] = json!(1);
    assert!(reconcile(&old_request).is_err());
    let mut mixed_snapshot = release_request.clone();
    mixed_snapshot["observed_snapshots"][0]["schema_version"] = json!(1);
    assert!(reconcile(&mixed_snapshot).is_err());
    assert_eq!(f.fixture.cut().view.source.cut(), &before_release);
    assert_eq!(runtime(), before_release_runtime);
    let mut wrong_actor = release_request.clone();
    wrong_actor["actor_reference"] = json!("courier");
    assert!(
        reconcile(&wrong_actor).is_err(),
        "final actor was allowed to relay human publication"
    );
    assert!(prepare_reconcile(&wrong_actor).is_err());
    let mut no_approval = release_request.clone();
    no_approval
        .as_object_mut()
        .unwrap()
        .remove("human_approval");
    assert!(reconcile(&no_approval).is_err());
    // Each declaration must resolve its exact original, even when only the
    // human's root changes and the review confirmation remains untouched.
    for declaration in ["review", "human_approval"] {
        let mut wrong_observation = release_request.clone();
        wrong_observation[declaration]["observed_snapshot_root"] = json!(other);
        if declaration == "review" {
            wrong_observation["human_approval"]["review_confirmation_root"] = json!(
                keelume_engine::release::live::ReleaseReviewConfirmationV1::from_json(
                    &Fixture::bytes(&wrong_observation["review"]),
                )
                .unwrap()
                .root()
                .unwrap()
            );
        }
        assert!(reconcile(&wrong_observation).is_err());
        assert!(prepare_reconcile(&wrong_observation).is_err());
    }
    let mut missing_original = release_request.clone();
    missing_original
        .as_object_mut()
        .unwrap()
        .remove("observed_snapshots");
    assert!(reconcile(&missing_original).is_err());
    let mut altered_original = release_request.clone();
    altered_original["observed_snapshots"][0]["evaluation_time_ms"] =
        json!(proposal["snapshot"]["evaluation_time_ms"].as_u64().unwrap() + 1);
    assert!(reconcile(&altered_original).is_err());
    assert!(prepare_reconcile(&altered_original).is_err());
    let mut previous_basis = release_request.clone();
    previous_basis["observed_snapshots"] = json!([open_read["release"]]);
    for declaration in ["review", "human_approval"] {
        previous_basis[declaration]["observed_snapshot_root"] =
            open_read["release"]["snapshot_root"].clone();
    }
    assert_ne!(
        open_read["release"]["release_basis_root"],
        proposal["snapshot"]["release_basis_root"]
    );
    assert!(reconcile(&previous_basis).is_err());
    assert!(prepare_reconcile(&previous_basis).is_err());
    let mut duplicate_original = release_request.clone();
    duplicate_original["observed_snapshots"] = json!([proposal["snapshot"], proposal["snapshot"]]);
    assert!(reconcile(&duplicate_original).is_err());
    assert_eq!(
        prepare_reconcile(&duplicate_original).unwrap(),
        release_request
    );

    // Reviewer and human may observe different clocks with the same semantic
    // basis. Keep both exact originals once; an unreferenced extra is refused.
    std::thread::sleep(std::time::Duration::from_millis(2));
    let human_reading = prepare_review("release-reviewer").unwrap();
    assert_eq!(
        human_reading["snapshot"]["release_basis_root"],
        proposal["snapshot"]["release_basis_root"]
    );
    assert_ne!(
        human_reading["snapshot"]["snapshot_root"],
        proposal["snapshot"]["snapshot_root"]
    );
    let mut originals = vec![
        proposal["snapshot"].clone(),
        human_reading["snapshot"].clone(),
    ];
    originals.sort_by(|a, b| {
        a["snapshot_root"]
            .as_str()
            .cmp(&b["snapshot_root"].as_str())
    });
    let mut extra_original = release_request.clone();
    extra_original["observed_snapshots"] = json!(originals);
    assert!(reconcile(&extra_original).is_err());
    assert!(prepare_reconcile(&extra_original).is_err());
    release_request["observed_snapshots"] = json!(originals);
    release_request["human_approval"]["observed_snapshot_root"] =
        human_reading["snapshot"]["snapshot_root"].clone();
    assert_eq!(f.fixture.cut().view.source.cut(), &before_release);
    assert_eq!(runtime(), before_release_runtime);
    std::thread::sleep(std::time::Duration::from_millis(2));
    let before_prepare = release_request.clone();
    // Reverse caller order: only the producer sorts; each declaration still
    // binds its selected complete snapshot and the old review stays unchanged.
    release_request["observed_snapshots"]
        .as_array_mut()
        .unwrap()
        .reverse();
    release_request = prepare_reconcile(&release_request).unwrap();
    assert_eq!(release_request, before_prepare);
    assert_eq!(f.fixture.cut().view.source.cut(), &before_release);
    assert_eq!(runtime(), before_release_runtime);
    let released = reconcile(&release_request).unwrap();
    assert!(prepare_reconcile(&release_request).is_err());
    let retained_release_record = f
        .fixture
        .cut()
        .view
        .initialized()
        .unwrap()
        .release
        .latest()
        .unwrap()
        .as_json();
    assert_eq!(
        retained_release_record["request"]["observed_snapshots"],
        release_request["observed_snapshots"]
    );
    assert!(
        retained_release_record["snapshot"]["evaluation_time_ms"]
            .as_u64()
            .unwrap()
            > human_reading["snapshot"]["evaluation_time_ms"]
                .as_u64()
                .unwrap()
    );
    assert_eq!(released["commit"], "committed");
    let release_receipt = released["receipt"].clone();
    let after_release_cut = f.fixture.cut().view.source.cut().clone();
    let after_release_runtime = runtime();
    assert!(serde_json::from_slice::<Value>(&after_release_runtime).unwrap()["lease"].is_null());
    let release_exact = crate::planning::api::query_operation_json(
        f.fixture.roots(),
        &Fixture::bytes(&release_request),
    )
    .unwrap();
    assert_eq!(release_exact.as_json()["outcome"], "exact");
    assert_eq!(release_exact.as_json()["receipt"], release_receipt);
    assert_eq!(
        reconcile(&release_request).unwrap()["receipt"],
        release_receipt
    );
    assert_eq!(f.fixture.cut().view.source.cut(), &after_release_cut);
    assert_eq!(
        runtime(),
        after_release_runtime,
        "Release Exact republished runtime"
    );
    let reference_after = issue_current(&reference_id);
    assert_eq!(
        reference_after["facts"]["result"]["item"]["reference_status"][0]["current_status"]["state"],
        "resolved"
    );
    assert_eq!(
        reference_after["facts"]["result"]["item"]["issue"],
        reference_before["facts"]["result"]["item"]["issue"]
    );
    let mut unlink = issue_envelope();
    unlink["route"] = json!("issue_change");
    unlink["issue_id"] = issue_id.clone();
    unlink["change"] = issue_link["change"].clone();
    unlink["change"]["change"]["fields"]["links"] = json!([]);
    unlink["change"]["change"]["note"] =
        json!("Reopen the link obligation without rewriting acceptance");
    issue_call(IssueAction::IssueChange, &unlink).unwrap();
    let blocked_release = read_postreview(
        crate::context::ContextActionV1::ExecutionHandoff,
        &postreview_request(),
    )
    .unwrap();
    assert_eq!(blocked_release["capsule"]["historical_accepted"], true);
    assert_eq!(blocked_release["capsule"]["release_ready"], false);
    assert_eq!(
        blocked_release["evidence"]["evaluations"][0]["satisfied"],
        true
    );
    assert_eq!(blocked_release["issue_gate"]["status"], "blocked");
    assert_eq!(
        blocked_release["release"]["basis"]["issue_gate"]["status"],
        "blocked"
    );
    assert_eq!(
        blocked_release["issue_gate"]["planning_root"],
        blocked_release["release"]["basis"]["issue_gate"]["planning_root"]
    );
    assert!(prepare_review("release-reviewer").is_err());
    let after_issue_cut = f.fixture.cut().view.source.cut().clone();
    assert_eq!(
        reconcile(&release_request).unwrap()["receipt"],
        release_receipt,
        "today's Issue gate replaced original Release Exact"
    );
    assert_eq!(f.fixture.cut().view.source.cut(), &after_issue_cut);

    // An exact human decision closes this new obligation before the existing
    // successor-WorkPackage part of the journey; it cannot alter the old Release event.
    let mut deferred = issue_envelope();
    deferred["route"] = json!("issue_change");
    deferred["issue_id"] = issue_id.clone();
    deferred["change"] = unlink["change"].clone();
    deferred["change"]["change"]["fields"]["decision"] = json!("deferred");
    deferred["change"]["change"]["fields"]["reason"] =
        json!("The original user explicitly defers this follow-up");
    deferred["change"]["change"]["fields"]["revisit_conditions"] = json!(["Next Plan"]);
    let subject = issue_call(IssueAction::IssueDecisionPrepare, &deferred).unwrap();
    deferred["decision"] = json!({"authority":"human","transport":"relayed","original":{
        "decision_id":f.fixture.operation(),"actor_reference":"issue-user",
        "subject_root":subject["preparation"]["subject_root"],"statement":"Defer this exact follow-up",
        "source_reference":"fixture://human-issue-deferral","original_text":"I defer this exact Issue until the next Plan.",
        "permitted_couriers":["issue-courier"]}});
    let deferred_receipt =
        issue_call(IssueAction::IssueChange, &deferred).unwrap()["receipt"].clone();

    // Reverse the decision through a fresh public subject, preserving the
    // original human decision and affecting only future Issue gates.
    let mut reversed = issue_envelope();
    reversed["route"] = json!("issue_change");
    reversed["issue_id"] = issue_id.clone();
    reversed["change"] = deferred["change"].clone();
    reversed["change"]["change"]["fields"]["decision"] = json!("pending");
    reversed["change"]["change"]["fields"]["reason"] = Value::Null;
    reversed["change"]["change"]["fields"]["revisit_conditions"] = json!([]);
    reversed["change"]["change"]["note"] =
        json!("Reopen this deferred follow-up for a new decision");
    let reversal_subject = issue_call(IssueAction::IssueDecisionPrepare, &reversed).unwrap();
    reversed["decision"] = json!({"authority":"human","transport":"relayed","original":{
        "decision_id":f.fixture.operation(),"actor_reference":"issue-user",
        "subject_root":reversal_subject["preparation"]["subject_root"],
        "statement":"Reopen this exact follow-up",
        "source_reference":"fixture://human-issue-reversal",
        "original_text":"I reverse the earlier deferral and reopen this exact Issue for future decisions.",
        "permitted_couriers":["issue-courier"]}});
    let reversed_receipt =
        issue_call(IssueAction::IssueChange, &reversed).unwrap()["receipt"].clone();
    let pending_issue = issue_current(&issue_id)["facts"]["result"]["item"]["issue"].clone();
    assert_eq!(pending_issue["body"]["fields"]["decision"], "pending");
    assert_eq!(pending_issue["source"]["original_proposer"], "issue-user");
    assert_eq!(
        current(),
        accepted,
        "Issue reversal rewrote historical acceptance"
    );
    let reversed_cut = f.fixture.cut().view.source.cut().clone();
    let reversed_runtime = runtime();
    assert_eq!(
        issue_call(IssueAction::IssueChange, &deferred).unwrap()["receipt"],
        deferred_receipt
    );
    assert_eq!(
        issue_current(&issue_id)["facts"]["result"]["item"]["issue"],
        pending_issue
    );
    assert_eq!(f.fixture.cut().view.source.cut(), &reversed_cut);
    assert_eq!(
        runtime(),
        reversed_runtime,
        "old deferral Exact republished runtime"
    );

    let mut redeferred = issue_envelope();
    redeferred["route"] = json!("issue_change");
    redeferred["issue_id"] = issue_id.clone();
    redeferred["change"] = deferred["change"].clone();
    redeferred["change"]["change"]["note"] = json!("Decide again after the retained reversal");
    let renewed_subject = issue_call(IssueAction::IssueDecisionPrepare, &redeferred).unwrap();
    redeferred["decision"] = json!({"authority":"human","transport":"relayed","original":{
        "decision_id":f.fixture.operation(),"actor_reference":"issue-user",
        "subject_root":renewed_subject["preparation"]["subject_root"],
        "statement":"Defer this exact reopened follow-up",
        "source_reference":"fixture://human-issue-renewed-deferral",
        "original_text":"After reopening the Issue, I now defer this exact follow-up until the next Plan.",
        "permitted_couriers":["issue-courier"]}});
    let redeferred_receipt =
        issue_call(IssueAction::IssueChange, &redeferred).unwrap()["receipt"].clone();
    assert_eq!(
        issue_current(&issue_id)["facts"]["result"]["item"]["issue"]["body"]["fields"]["decision"],
        "deferred"
    );
    let renewed_cut = f.fixture.cut().view.source.cut().clone();
    let renewed_runtime = runtime();
    for (original, receipt) in [
        (&deferred, &deferred_receipt),
        (&reversed, &reversed_receipt),
        (&redeferred, &redeferred_receipt),
    ] {
        let exact = crate::planning::api::query_operation_json(
            f.fixture.roots(),
            &Fixture::bytes(original),
        )
        .unwrap();
        assert_eq!(exact.as_json()["outcome"], "exact");
        assert_eq!(&exact.as_json()["receipt"], receipt);
    }
    assert_eq!(f.fixture.cut().view.source.cut(), &renewed_cut);
    assert_eq!(runtime(), renewed_runtime);

    let history = crate::release::current_history_json(
        f.fixture.roots(),
        &Fixture::bytes(&json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"release",
            "generation_id":generation,"project_id":"PROJECT","limit":10,"continuation":null
        })),
    )
    .unwrap();
    assert_eq!(history.as_json()["kind"], "release_current_history");
    assert_eq!(history.as_json()["items"].as_array().unwrap().len(), 1);
    assert!(
        read_postreview(crate::context::ContextActionV1::Section, &fresh_request).is_err(),
        "fresh sections silently rebound an old canonical prefix"
    );
    assert_eq!(
        context.handoff_output(),
        handoff,
        "mutation implicitly changed a held reading"
    );
    let refreshed = app.refresh(&held).unwrap();
    assert_ne!(
        refreshed
            .batch()
            .postreview_context()
            .unwrap()
            .context_digest(),
        &digest
    );
    let refreshed_digest = refreshed
        .batch()
        .postreview_context()
        .unwrap()
        .context_digest()
        .clone();
    fs::rename(root.join(".keelume"), root.join(".keelume-unavailable")).unwrap();
    assert!(app.refresh(&refreshed).is_err());
    fs::rename(root.join(".keelume-unavailable"), root.join(".keelume")).unwrap();
    assert_eq!(
        app.read_view()
            .batch()
            .postreview_context()
            .unwrap()
            .context_digest(),
        &refreshed_digest,
        "failed refresh replaced the previous reading"
    );

    let accepted_pointer = fs::read(&pointer_path).unwrap();
    assert_eq!(
        current(),
        accepted,
        "cold Accepted depends on retired raw output"
    );
    // A saved real predecessor pointer forces ordinary tail reduction at the
    // event's source cut; it is restored before another mutation is attempted.
    fs::write(&pointer_path, before_review_pointer).unwrap();
    assert_eq!(
        current(),
        accepted,
        "tail Review replay differs from cold Accepted"
    );
    assert_eq!(
        current_finding(&finding_id),
        resolved,
        "tail Resolve proof differs from cold state"
    );
    assert_eq!(
        current_finding(&inapplicable_id),
        invalidated,
        "tail Invalidate differs from cold state"
    );
    assert_eq!(
        f.fixture
            .cut()
            .view
            .initialized()
            .unwrap()
            .release
            .latest()
            .unwrap()
            .as_json(),
        retained_release_record,
        "tail Release replay lost or changed a declared snapshot original"
    );
    fs::write(&pointer_path, accepted_pointer).unwrap();
    fs::write(
        root.join("src/work_package-0.rs"),
        b"// later unrelated work\n",
    )
    .unwrap();
    let drifted = read_postreview(
        crate::context::ContextActionV1::ExecutionHandoff,
        &postreview_request(),
    )
    .unwrap();
    assert_eq!(drifted["capsule"]["historical_accepted"], true);
    assert_eq!(drifted["evidence"]["evaluations"][0]["satisfied"], false);
    assert_eq!(drifted["capsule"]["release_ready"], false);
    assert_eq!(
        context.handoff_output(),
        handoff,
        "worktree drift mutated a held reading"
    );
    let accepted_cut = f.fixture.cut().view.source.cut().clone();
    for (request, receipt) in [
        (&cr, &cr_receipt),
        (&pass, &accepted_receipt),
        (&resolve, &resolved_receipt),
        (&invalidate, &invalidated_receipt),
    ] {
        let exact =
            crate::planning::api::query_operation_json(f.fixture.roots(), &Fixture::bytes(request))
                .unwrap();
        assert_eq!(exact.as_json()["outcome"], "exact");
        assert_eq!(&exact.as_json()["receipt"], receipt);
    }
    assert_eq!(
        mutate("review", &pass).unwrap()["receipt"],
        accepted_receipt
    );
    assert_eq!(f.fixture.cut().view.source.cut(), &accepted_cut);
    assert_eq!((f.launches("native"), f.launches("adapter")), (1, 1));
    let history_request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "generation_id":pass["generation_id"],"project_id":"PROJECT","kind":"attempt",
        "limit":100,"continuation":null});
    let history = crate::query::owner_history_json(
        f.fixture.roots(),
        "attempt",
        &Fixture::bytes(&history_request),
    )
    .unwrap();
    for (route, count) in [
        ("attempt_review", 2),
        ("attempt_resume", 1),
        ("attempt_submit", 2),
    ] {
        assert_eq!(
            history.as_json()["items"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row["route"] == route)
                .count(),
            count
        );
    }
    let finding_history = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "generation_id":generation,"project_id":"PROJECT","kind":"finding","limit":100,"continuation":null});
    let history = crate::query::owner_history_json(
        f.fixture.roots(),
        "finding",
        &Fixture::bytes(&finding_history),
    )
    .unwrap();
    for route in ["finding_resolve", "finding_invalidate"] {
        assert_eq!(
            history.as_json()["items"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row["route"] == route)
                .count(),
            1
        );
    }

    // A real successor WorkPackage approval changes current qualification without
    // rewriting this Attempt's Accepted history or its full Approved original.
    let mut successor = f.fixture.next_work_package(false);
    successor["candidate"]["verifications"][0]["procedure"] =
        json!("Compare the same controlled result with its exact retained original");
    f.fixture.work_package("save", &successor).unwrap();
    f.fixture
        .work_package("freeze", &f.fixture.next_work_package(true))
        .unwrap();
    let work_package_id =
        keelume_model::WorkPackageId::new(accepted["work_package_id"].as_str().unwrap()).unwrap();
    f.fixture.pass_work_package_reviews_for(&work_package_id);
    let approval = f.fixture.work_package_approval(
        "human-work_package-owner",
        f.fixture
            .human_work_package_decision("human-work_package-owner", "direct", Value::Null),
    );
    f.fixture.work_package("approve", &approval).unwrap();
    let historical = read_postreview(
        crate::context::ContextActionV1::ExecutionHandoff,
        &postreview_request(),
    )
    .unwrap();
    assert_handoff(&historical);
    assert_eq!(historical["attempt"], accepted);
    assert_eq!(
        historical["approved_work_package"],
        handoff["approved_work_package"]
    );
    assert_eq!(historical["capsule"]["historical_accepted"], true);
    assert_eq!(
        historical["work_package_qualification"]["same_attempt_approval"],
        false
    );
    assert_ne!(
        historical["work_package_qualification"]["approved_ref"],
        historical["approved_work_package"]["reference"],
    );
    assert_eq!(historical["evidence"]["status"], "not_evaluated");
    assert_eq!(historical["evidence"]["evaluations"], json!([]));
    assert_eq!(historical["capsule"]["release_ready"], false);
    assert_eq!(
        historical["findings"].get("attempt_facts"),
        Some(&Value::Null)
    );
    assert_eq!(
        historical["findings"]["attempt_facts_status"],
        "not_evaluated"
    );
    let mut historical_overview_request = postreview_request();
    historical_overview_request["projection"] = json!("overview");
    let historical_overview = read_postreview(
        crate::context::ContextActionV1::Section,
        &historical_overview_request,
    )
    .unwrap();
    let historical_assessment = historical_overview["assessment"].as_array().unwrap();
    for row in historical_assessment {
        let pointer = row["pointer"].as_str().unwrap();
        assert_eq!(
            row.get("value").expect("assessment value"),
            historical
                .pointer(pointer)
                .expect("historical assessment original")
        );
    }
    for (pointer, expected) in [
        (
            "/work_package_qualification/same_attempt_approval",
            json!(false),
        ),
        ("/evidence/status", json!("not_evaluated")),
        (
            "/evidence/reason",
            json!("Attempt no longer has the same current qualified approval"),
        ),
        ("/findings/attempt_facts", Value::Null),
        ("/findings/attempt_facts_status", json!("not_evaluated")),
        ("/release/basis/ready", json!(false)),
        ("/capsule/lease/status", json!("unknown")),
    ] {
        assert_eq!(
            historical_assessment
                .iter()
                .find(|row| row["pointer"] == pointer)
                .unwrap_or_else(|| panic!("missing historical assessment {pointer}"))["value"],
            expected
        );
    }
    assert!(
        historical_assessment.iter().any(|row| {
            row["pointer"].as_str().unwrap().ends_with("/block_reasons")
                && !row["value"].as_array().unwrap().is_empty()
        }),
        "successor approval lost the Release owner's blocking reasons"
    );
    assert_eq!(
        context.overview_output(),
        overview,
        "successor approval changed held assessment"
    );

    // Missing or changed required canonical source is a refusal, distinct
    // from the ordinary worktree drift evaluated as unsatisfied above.
    let original_path = root.join(
        historical["approved_work_package"]["artifact"]["path"]
            .as_str()
            .unwrap(),
    );
    let original_bytes = fs::read(&original_path).unwrap();
    let mut corrupted = original_bytes.clone();
    corrupted.extend_from_slice(b"\nChanged synthetic original\n");
    fs::write(&original_path, corrupted).unwrap();
    assert!(
        read_postreview(
            crate::context::ContextActionV1::ExecutionHandoff,
            &postreview_request(),
        )
        .is_err(),
        "changed necessary Approved original was accepted"
    );
    fs::write(&original_path, &original_bytes).unwrap();
    fs::remove_file(&original_path).unwrap();
    assert!(
        read_postreview(
            crate::context::ContextActionV1::ExecutionHandoff,
            &postreview_request(),
        )
        .is_err(),
        "missing historical Approved original was silently reconstructed"
    );
    assert!(
        read_postreview(
            crate::context::ContextActionV1::Section,
            &historical_overview_request,
        )
        .is_err(),
        "overview silently reconstructed a missing necessary original"
    );
    assert_eq!(
        context.overview_output(),
        overview,
        "missing live source changed held assessment"
    );
    fs::write(&original_path, original_bytes).unwrap();
    assert_eq!(
        read_postreview(
            crate::context::ContextActionV1::ExecutionHandoff,
            &postreview_request()
        )
        .unwrap()["approved_work_package"],
        handoff["approved_work_package"],
    );
    assert_eq!(context.handoff_output(), handoff);
    assert_eq!(current(), accepted);
    assert_no_native_raw(&root.join(".keelume"));

    // NG-005 reuses this complete public journey for actual cleanup and
    // portable recovery. The human Issue decision and original Finding link
    // remain canonical even after their operation receipts are retired.
    let issue_history_request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "kind":"issue_read","project_id":"PROJECT","generation_id":generation,
        "expected_planning_root":null,
        "selection":{"mode":"history","issue_id":issue_id,"limit":64,"after_sequence":null}});
    let expected_issue = issue_current(&issue_id)["facts"]["result"]["item"]["issue"].clone();
    let expected_reference =
        issue_current(&reference_id)["facts"]["result"]["item"]["issue"].clone();
    let expected_history =
        issue_call(IssueAction::IssueHistory, &issue_history_request).unwrap()["facts"]["result"]
            .clone();
    assert_eq!(expected_issue["body"]["fields"]["decision"], "deferred");
    for original in [&deferred, &reversed, &redeferred] {
        assert!(
            expected_history["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| &row["request"] == original),
            "Issue history lost a complete human decision or its reversal"
        );
    }
    let before_retirement_release =
        crate::release::read(f.fixture.roots(), crate::release::ReleaseReadV1::Snapshot).unwrap();
    let expected_issue_gate = before_retirement_release.as_json()["basis"]["issue_gate"].clone();
    assert_eq!(expected_issue_gate["status"], "clear");
    assert_eq!(before_retirement_release.as_json()["basis"]["ready"], false);
    crate::work_package_spec::live_candidate_contract::retire_current_attempt_segment(
        f.fixture.roots(),
        f.fixture.operation(),
        None,
    );
    assert_eq!(
        issue_current(&issue_id)["facts"]["result"]["item"]["issue"],
        expected_issue
    );
    assert_eq!(
        issue_call(IssueAction::IssueHistory, &issue_history_request).unwrap()["facts"]["result"],
        expected_history
    );
    let clone = journey_clone_retired(root);
    let clone_roots = crate::OpenRequest {
        canonical_root: clone.path().to_owned(),
        implementation_root: clone.path().to_owned(),
    };
    use std::os::unix::fs::MetadataExt;
    for relative in ["", ".git", ".keelume"] {
        let original = fs::metadata(root.join(relative)).unwrap();
        let copied = fs::metadata(clone.path().join(relative)).unwrap();
        assert_ne!(
            (original.dev(), original.ino()),
            (copied.dev(), copied.ino())
        );
    }
    // Make the original workspace genuinely unavailable during fresh reads;
    // --no-local and canonical-only transport supply no host runtime or raw.
    let unavailable = root.with_extension("ng005-unavailable");
    assert!(!unavailable.exists());
    fs::rename(root, &unavailable).unwrap();
    assert!(!root.exists());
    let clone_issue = |action, request: &Value| {
        let typed =
            crate::planning::api::PlanningRequestV1::from_json_v1(action, &Fixture::bytes(request))
                .unwrap();
        crate::planning::api::execute(clone_roots.clone(), typed)
            .map(|output| output.as_json().clone())
    };
    let current_request = |id: &Value| {
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "kind":"issue_read","project_id":"PROJECT","generation_id":generation,
        "expected_planning_root":null,"selection":{"mode":"current","issue_id":id}})
    };
    assert_eq!(
        clone_issue(IssueAction::IssueCurrent, &current_request(&issue_id)).unwrap()["facts"]["result"]
            ["item"]["issue"],
        expected_issue
    );
    let cloned_reference =
        clone_issue(IssueAction::IssueCurrent, &current_request(&reference_id)).unwrap();
    assert_eq!(
        cloned_reference["facts"]["result"]["item"]["issue"],
        expected_reference
    );
    assert_eq!(
        cloned_reference["facts"]["result"]["item"]["reference_status"][0]["current_status"]["state"],
        "resolved"
    );
    assert_eq!(
        clone_issue(IssueAction::IssueHistory, &issue_history_request).unwrap()["facts"]["result"],
        expected_history
    );
    let cloned_release =
        crate::release::read(clone_roots.clone(), crate::release::ReleaseReadV1::Snapshot).unwrap();
    assert_eq!(
        cloned_release.as_json()["basis"]["issue_gate"],
        expected_issue_gate
    );
    assert_eq!(
        cloned_release.as_json()["basis"]["issue_gate"]["status"],
        "clear"
    );
    assert_eq!(cloned_release.as_json()["basis"]["ready"], false);
    for original in [
        &issue_record,
        &issue_link,
        &unlink,
        &deferred,
        &reversed,
        &redeferred,
        &reference_record,
    ] {
        let recovered = crate::planning::api::query_operation_json(
            clone_roots.clone(),
            &Fixture::bytes(original),
        )
        .unwrap();
        assert_eq!(recovered.as_json()["outcome"], "operation_retired");
        assert!(recovered.as_json()["receipt"].is_null());
    }
    assert!(!clone.path().join(".keelume/.runtime").exists());
    assert_no_native_raw(&clone.path().join(".keelume"));
    assert_eq!(context.handoff_output(), handoff);
    fs::rename(&unavailable, root).unwrap();

    // Delete the actual required Planning owner content selected by the
    // retained base, then cold-read through the public Issue route. A summary
    // or retained Issue ID cannot reconstruct its missing canonical history.
    let pointer: Value = serde_json::from_slice(
        &fs::read(clone.path().join(".keelume/current-v3/pointer.json")).unwrap(),
    )
    .unwrap();
    let base: Value = serde_json::from_slice(
        &fs::read(
            clone
                .path()
                .join(pointer["body"]["current"]["path"].as_str().unwrap()),
        )
        .unwrap(),
    )
    .unwrap();
    let planning_index = base["body"]["profile"]["enabled_owners"]
        .as_array()
        .unwrap()
        .iter()
        .position(|owner| owner == "planning")
        .unwrap();
    let reference = &base["body"]["owners"][planning_index];
    let required = clone
        .path()
        .join(".keelume/content-v1")
        .join(&reference["digest"].as_str().unwrap()[7..])
        .join("00000000000000000000.raw");
    let original = fs::read(&required).unwrap();
    let retained_owner: Value = serde_json::from_slice(&original).unwrap();
    assert_eq!(retained_owner["owner"], "planning");
    assert!(
        !retained_owner["payload"]["issues"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    fs::remove_file(&required).unwrap();
    assert!(
        clone_issue(IssueAction::IssueCurrent, &current_request(&issue_id)).is_err(),
        "missing necessary Issue history was reconstructed from display or receipts"
    );
    fs::write(&required, original).unwrap();
    assert_eq!(
        clone_issue(IssueAction::IssueCurrent, &current_request(&issue_id)).unwrap()["facts"]["result"]
            ["item"]["issue"],
        expected_issue
    );
    assert_eq!((f.launches("native"), f.launches("adapter")), (1, 1));
    assert!(!clone.path().join(".keelume/.runtime").exists());
}

#[test]
fn fresh_nonblocking_review_resolve_and_accepted_successor_keep_one_current_attempt() {
    let mut f = ControlledFixture::with_fixture_kind(
        false,
        "// implemented\n",
        3,
        usize::MAX,
        None,
        ControlledFixtureKind::SuccessorJourney,
        (true, false),
    );
    let predecessor = journey_d_accepted_predecessor(&f);
    let clone = journey_d_retired_clone(&mut f, &predecessor);
    let started = journey_d_start_and_submit(&f, &predecessor, &clone);
    let linked_blocker = journey_d_fail_recheck_and_abort(&f, &predecessor, &clone);
    journey_d_retained_start(&f, &clone, &started);
    journey_d_complete_lineage(&f, &predecessor, &clone, &linked_blocker);
}

// These witnesses preserve exact earlier observations across sequential phases.
// No current owner/source or prepared mutation survives a phase return.
struct DPredecessorWitness {
    generation: Value,
    initial_start: Value,
    checkpoint: Value,
    submitted: Value,
    accepted_json: Value,
    optional: keelume_model::FindingId,
    explicit_open: keelume_model::FindingId,
    reopened: keelume_model::FindingId,
    superseded_proof: keelume_model::FindingId,
    superseded_version: keelume_model::Sha256Digest,
}

struct DCloneWitness {
    _original_repository: tempfile::TempDir,
    successor_id: AttemptId,
    blocker: keelume_model::FindingId,
    start: Value,
    exact_link: Value,
    target_findings: Value,
}

struct DStartWitness {
    start_receipt: Value,
    started_record: Value,
}

// Keep this actual result boundary out of its caller's stack frame.
#[inline(never)]
fn journey_d_accepted_predecessor(f: &ControlledFixture) -> DPredecessorWitness {
    use keelume_engine::attempt::live::AttemptCurrentCutV1;
    use keelume_model::{AttemptState, FindingId};
    journey_scenario(
        f.fixture.root.path(),
        "D-accepted-successor",
        json!({"work_package_count":2}),
    );
    fs::write(f.execution.path().join("native.release"), b"release").unwrap();
    let generation = f.fixture.cut().store.generation_id().clone();
    let expected = |cut: &crate::planning::service::CurrentPlanSourceV2| {
        AttemptCurrentCutV1::from_roots(
            cut.view.source.profile(),
            cut.view.source.cut().last_sequence,
            cut.view.source.cut().last_digest.clone().unwrap(),
            &cut.view.initialized().unwrap().roots(),
        )
        .unwrap()
    };
    let mutate = |action: &str, request: &Value| {
        journey_app(
            f.fixture.root.path(),
            &format!("attempt.{action}"),
            Some(request),
            |bytes| {
                crate::attempt::mutation::execute_current_json(f.fixture.roots(), action, bytes)
            },
        )
        .map(|output| output.as_json().clone())
    };
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let work_package_id = crate::test_support::review::work_package_id(0);
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, &work_package_id)
        .unwrap()
        .unwrap();
    let initial_start = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"action":"start",
        "operation_epoch":owners.bootstrap.operation_epoch(),"project_id":"PROJECT","generation_id":generation,
        "operation_id":f.fixture.operation(),"attempt_id":f.attempt,"actor_reference":"worker","implementer_reference":"worker",
        "work_package_spec_ref":qualified.approved_ref(),"expected":expected(&cut),"workspace_binding":cut.authority.binding(),
        "expected_delivery_base":cut.authority.binding().base_commit,"continue_from":null,"implementation_successor_from":null,
        "statement":"Implement the complete controlled candidate"});
    drop(cut);
    mutate("start", &initial_start).unwrap();
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let record = owners.attempt.record(&f.attempt).unwrap();
    let checkpoint_operation = f.fixture.operation();
    let checkpoint = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"action":"checkpoint",
        "operation_epoch":owners.bootstrap.operation_epoch(),"project_id":"PROJECT","generation_id":generation,
        "operation_id":checkpoint_operation,"attempt_id":f.attempt,"actor_reference":"worker","expected":expected(&cut),
        "expected_record_root":record.root(),"expected_binding_root":record.binding_root(),"workspace_binding":cut.authority.binding(),
        "summary":"Retain the original lineage responsibilities","unfinished_responsibilities":["Review any successor under its new contract"],
        "evidence_limits":["This checkpoint makes no acceptance claim"],
        "contributions":[{"declared_reference":"checkpoint-contributor","role":"contributor",
            "source_operation_epoch":owners.bootstrap.operation_epoch(),"source_operation_id":checkpoint_operation,
            "target":{"kind":"attempt","attempt_id":f.attempt}}]});
    drop(cut);
    mutate("checkpoint", &checkpoint).unwrap();
    fs::write(
        f.fixture.root.path().join("src/work_package-0.rs"),
        b"// implemented\n",
    )
    .unwrap();
    crate::test_support::planning::git(
        f.fixture.root.path(),
        &["add", "--", "src/work_package-0.rs"],
    );
    crate::test_support::planning::git(
        f.fixture.root.path(),
        &[
            "commit",
            "-qm",
            "Implement the real D predecessor candidate",
        ],
    );
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let record = owners.attempt.record(&f.attempt).unwrap();
    let initial_submit = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"action":"submit",
        "operation_epoch":owners.bootstrap.operation_epoch(),"project_id":"PROJECT","generation_id":generation,
        "operation_id":f.fixture.operation(),"attempt_id":f.attempt,"actor_reference":"worker","expected":expected(&cut),
        "expected_record_root":record.root(),"expected_binding_root":record.binding_root(),"workspace_binding":cut.authority.binding(),
        "statement":"Submit the original-base implementation with its checkpoint"});
    drop(cut);
    mutate("submit", &initial_submit).unwrap();
    let corrected = FindingId::new("F-NONBLOCK-RESOLVED").unwrap();
    let optional = FindingId::new("F-NONBLOCK-OMITTED").unwrap();
    let explicit_open = FindingId::new("F-NONBLOCK-OPEN").unwrap();
    let reopened = FindingId::new("F-NONBLOCK-REOPENED").unwrap();
    let superseded_proof = FindingId::new("F-UNCHANGED-ACCEPTED-PROOF").unwrap();
    let submitted = f
        .fixture
        .cut()
        .view
        .initialized()
        .unwrap()
        .attempt
        .record(&f.attempt)
        .unwrap()
        .as_json();
    for id in [
        &corrected,
        &optional,
        &explicit_open,
        &reopened,
        &superseded_proof,
    ] {
        let cut = f.fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "generation_id":generation,"project_id":"PROJECT","operation_id":f.fixture.operation(),
            "operation_epoch":owners.bootstrap.operation_epoch(),"actor_reference":"implementation-reviewer",
            "work_package_id":submitted["work_package_id"],"finding_id":id,
            "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
            "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
            "work_package_qualification_root":submitted["binding"]["work_package_source"]["qualification_root"],
            "origin":{"attempt_id":f.attempt,"attempt_record_root":submitted["record_root"],
                "binding_root":submitted["binding"]["root"],"candidate_root":submitted["candidate"]["root"]},
            "origin_role":"reviewer","category":"optimization","acceptance_ids":[],
            "source_reference":"fixture://post-submit-nonblocking","source_excerpt":"A bounded improvement observed after Submit.",
            "source_digest":null,"summary":"Preserve the nonblocking issue without inventing a blocker"});
        drop(cut);
        crate::finding::api::record_current_json(f.fixture.roots(), &Fixture::bytes(&request))
            .unwrap();
    }
    let evidence = f.prepare_observed("nonblocking-d")["request_template"].clone();
    journey_run(f, "evidence.run.initial", &evidence);
    let mut cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap().clone();
    let record = owners.attempt.record(&f.attempt).unwrap();
    let facts = crate::attempt::current::qualified_facts(
        &cut.store,
        &mut cut.view,
        &owners,
        record.work_package_id(),
        Some(&f.attempt),
    )
    .unwrap();
    let findings = json!(facts.findings);
    assert_eq!(findings["schema_version"], 2);
    assert_eq!(findings["applicable"].as_array().unwrap().len(), 5);
    assert!(
        findings["applicable"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["pass_disposition_required"] == false)
    );
    let fixed = findings["applicable"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["finding_id"] == json!(corrected))
        .unwrap();
    let open = findings["applicable"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["finding_id"] == json!(explicit_open))
        .unwrap();
    let review = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"action":"review",
        "project_id":"PROJECT","generation_id":generation,"operation_epoch":owners.bootstrap.operation_epoch(),
        "operation_id":f.fixture.operation(),"attempt_id":f.attempt,"actor_reference":"implementation-reviewer",
        "reviewer_reference":"implementation-reviewer","expected":expected(&cut),
        "expected_record_root":record.root(),"expected_binding_root":record.binding_root(),
        "expected_submission_root":record.submission_record().unwrap().root(),"expected_candidate_root":record.fixed_candidate().unwrap().root(),
        "expected_review_basis_root":record.review_basis_root().unwrap().unwrap(),"expected_evidence_root":owners.evidence.root(),
        "evidence_selector":{"manifest_path":evidence["manifest_path"],"manifest_digest":evidence["manifest_digest"]},
        "verdict":"pass","findings":[{"finding_id":explicit_open,"finding_record_root":open["record_root"],
            "correction_lineage_root":open["correction_lineage_root"],"disposition":"open"},
            {"finding_id":corrected,"finding_record_root":fixed["record_root"],
            "correction_lineage_root":fixed["correction_lineage_root"],"disposition":"resolved"}],
        "statement":"Review this real candidate; the other nonblocking issue remains open"});
    let pointer = f
        .fixture
        .root
        .path()
        .join(".keelume/current-v3/pointer.json");
    let before_review = fs::read(&pointer).unwrap();
    drop(cut);
    let handoff = journey_handoff(
        &f.fixture,
        &f.attempt,
        "pass",
        json!([
            {"finding_id":explicit_open,"disposition":"open"},
            {"finding_id":reopened,"disposition":"resolved"},
            {"finding_id":corrected,"disposition":"resolved"},
            {"finding_id":superseded_proof,"disposition":"resolved"}
        ]),
        Some("fixtures/manifest.json"),
    );
    assert_eq!(handoff["applicable_findings"].as_array().unwrap().len(), 5);
    assert_eq!(handoff["required_pass_finding_ids"], json!([]));
    let discovered = crate::finding::api::query_current_json(
        f.fixture.roots(),
        &Fixture::bytes(&handoff["postreview_handoff"]["finding_read_request"]),
    )
    .unwrap();
    assert_eq!(discovered.as_json()["records"].as_array().unwrap().len(), 5);

    assert_eq!(handoff["gaps"], json!([]));
    assert_eq!(
        handoff["postreview_handoff"]["attempt"]["submission"],
        submitted["submission"]
    );
    assert_eq!(
        handoff["review_proposal"]["expected_candidate_root"],
        review["expected_candidate_root"]
    );
    let review = handoff["review_proposal"].clone();
    let mut old_review = review.clone();
    old_review["schema_version"] = json!(2);
    assert!(
        keelume_engine::attempt::live::AttemptCurrentRequestV1::from_json(&Fixture::bytes(
            &old_review
        ))
        .is_err()
    );
    mutate("review", &review).unwrap();
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let accepted = owners.attempt.record(&f.attempt).unwrap();
    assert_eq!(accepted.state(), AttemptState::Accepted);
    assert_eq!(accepted.as_json()["submission"], submitted["submission"]);
    let accepted_json = accepted.as_json();
    let superseded_version = owners
        .finding
        .version_root(&superseded_proof)
        .unwrap()
        .clone();
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, accepted.work_package_id())
        .unwrap()
        .unwrap();
    let resolve = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "generation_id":generation,"project_id":"PROJECT","operation_id":f.fixture.operation(),
        "operation_epoch":owners.bootstrap.operation_epoch(),"actor_reference":"implementation-reviewer",
        "work_package_id":accepted.work_package_id(),"finding_id":corrected,
        "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
        "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
        "expected_record_root":owners.finding.version_root(&corrected).unwrap(),"work_package_qualification_root":qualified.qualification_root(),
        "action":{"kind":"resolve_accepted","attempt_id":f.attempt},"note":"Resolve the exact fresh post-Submit finding disposition","confirmation":null});
    drop(cut);
    let finding_read = |id: &FindingId| {
        crate::query::current_owner_json(f.fixture.roots(), "finding", &Fixture::bytes(&json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"generation_id":generation,"project_id":"PROJECT","finding_id":id
        }))).unwrap().as_json()["facts"]["finding"].clone()
    };
    assert_eq!(
        finding_read(&corrected)["state"],
        "open",
        "Accepted did not Resolve the Finding"
    );
    assert_eq!(finding_read(&optional)["state"], "open");
    assert_eq!(finding_read(&explicit_open)["state"], "open");
    let formerly_available =
        journey_resolve_reading(&f.fixture, &f.attempt, superseded_proof.as_str(), true);
    assert_eq!(formerly_available["proof_status"]["status"], "available");
    assert_eq!(
        formerly_available["change_proposal"]["expected_record_root"],
        json!(superseded_version)
    );
    // Do not Resolve, Close or Reopen this exact reviewed Finding version.
    // Its later refusal must name D's current selection, not a changed version.
    crate::finding::api::execute(
        f.fixture.roots(),
        crate::finding::api::FindingRequestV1::from_json_v1(
            crate::finding::api::FindingActionV1::Resolve,
            &Fixture::bytes(&resolve),
        )
        .unwrap(),
    )
    .unwrap();
    let resolved = finding_read(&corrected);
    assert_eq!(resolved["state"], "resolved");
    let proof = &resolved["last_change"]["source"]["proof"];
    let submission_sequence = proof["submission_sequence"].as_u64().unwrap();
    let finding_sequence = proof["finding_version_sequence"].as_u64().unwrap();
    let review_sequence = proof["review_sequence"].as_u64().unwrap();
    let resolve_sequence = resolved["last_change"]["sequence"].as_u64().unwrap();
    assert!(
        submission_sequence < finding_sequence
            && finding_sequence < review_sequence
            && review_sequence < resolve_sequence
    );
    // Omitted/open Review dispositions do not become exact Resolve authority.
    for id in [&optional, &explicit_open] {
        let cut = f.fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let mut no_proof = resolve.clone();
        no_proof["operation_id"] = json!(f.fixture.operation());
        no_proof["finding_id"] = json!(id);
        no_proof["expected_finding_root"] = json!(owners.finding.root());
        no_proof["expected_record_root"] = json!(owners.finding.version_root(id).unwrap());
        let unchanged = cut.view.source.cut().clone();
        drop(cut);
        assert!(
            crate::finding::api::execute(
                f.fixture.roots(),
                crate::finding::api::FindingRequestV1::from_json_v1(
                    crate::finding::api::FindingActionV1::Resolve,
                    &Fixture::bytes(&no_proof)
                )
                .unwrap()
            )
            .is_err()
        );
        assert_eq!(f.fixture.cut().view.source.cut(), &unchanged);
    }
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let resolved_version = owners.finding.version_root(&corrected).unwrap();
    let close_resolved = keelume_engine::finding::live::FindingChangeRequestV1::from_value(json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"generation_id":generation,"project_id":"PROJECT",
        "operation_id":f.fixture.operation(),"operation_epoch":owners.bootstrap.operation_epoch(),"actor_reference":"human-courier",
        "work_package_id":work_package_id,"finding_id":corrected,"expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
        "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),"expected_record_root":resolved_version,
        "work_package_qualification_root":null,"action":{"kind":"close_by_human"},"note":"Reject replacing a formal resolution",
        "confirmation":{"project_id":"PROJECT","generation_id":generation,"finding_id":corrected,"human_reference":"human-owner",
            "finding_record_root":resolved_version,"action":"finding_close_by_human","target_plan_ref":null,
            "statement":"This decision cannot replace Resolved","source_reference":"fixture://resolved-close",
            "original_text":"Attempt an exact decision against the already Resolved version."}})).unwrap();
    assert!(
        owners
            .finding
            .prepare_change(
                cut.view.source.profile(),
                &owners.roots(),
                &close_resolved,
                &owners.planning,
                &owners.work_package,
                None,
                None,
                &owners.attempt,
                cut.view.source.cut().last_sequence + 1
            )
            .is_err()
    );
    drop(cut);

    // Accepted leaves the nonblocking origin Open. A neutral human close is
    // legal even with an exact Resolved reference; reopening changes version
    // and cannot reuse that old disposition as repair proof.
    let plain_reading = journey_resolve_reading(&f.fixture, &f.attempt, reopened.as_str(), false);
    assert_eq!(plain_reading["current_original"]["state"], "open");
    assert_eq!(plain_reading["proof_status"]["status"], "not_evaluated");
    assert_eq!(
        plain_reading["accepted_review_reference"]["finding_disposition"]["disposition"],
        "resolved"
    );
    assert_eq!(
        journey_resolve_reading(&f.fixture, &f.attempt, reopened.as_str(), true)["proof_status"]["status"],
        "available"
    );
    let old_reopened_proof = journey_resolve_request(&f.fixture, &f.attempt, reopened.as_str());
    let (close, closed) = journey_human_change(&f.fixture, reopened.as_str(), "close_by_human");
    let (_, _) = journey_human_change(&f.fixture, reopened.as_str(), "reopen_by_human");
    let same_close = journey_app(
        f.fixture.root.path(),
        "operation.query.close",
        Some(&close),
        |bytes| crate::planning::api::query_operation_json(f.fixture.roots(), bytes),
    )
    .unwrap();
    assert_eq!(same_close.as_json()["receipt"], closed["receipt"]);
    let stale = journey_resolve_request(&f.fixture, &f.attempt, reopened.as_str());
    let before_stale = f.fixture.cut().view.source.cut().clone();
    for invalid in [&old_reopened_proof, &stale] {
        assert!(
            crate::finding::api::execute(
                f.fixture.roots(),
                crate::finding::api::FindingRequestV1::from_json_v1(
                    crate::finding::api::FindingActionV1::Resolve,
                    &Fixture::bytes(invalid),
                )
                .unwrap()
            )
            .is_err(),
            "old Accepted Resolved disposition cannot match the reopened version"
        );
    }
    assert_eq!(f.fixture.cut().view.source.cut(), &before_stale);
    assert_eq!(finding_read(&reopened)["state"], "open");
    let unavailable = journey_resolve_reading(&f.fixture, &f.attempt, reopened.as_str(), true);
    assert_eq!(unavailable["proof_status"]["status"], "unavailable");
    assert!(unavailable["change_proposal"].is_null());
    assert!(!unavailable["accepted_review_reference"].is_null());

    let after_resolve = fs::read(&pointer).unwrap();
    fs::write(&pointer, &before_review).unwrap();
    assert_eq!(
        finding_read(&corrected),
        resolved,
        "tail must preserve post-Submit nonblocking Resolve proof"
    );
    fs::write(&pointer, &after_resolve).unwrap();
    DPredecessorWitness {
        generation: json!(generation),
        initial_start,
        checkpoint,
        submitted,
        accepted_json,
        optional,
        explicit_open,
        reopened,
        superseded_proof,
        superseded_version,
    }
}

// Keep this actual result boundary out of its caller's stack frame.
#[inline(never)]
fn journey_d_retired_clone(
    f: &mut ControlledFixture,
    predecessor: &DPredecessorWitness,
) -> DCloneWitness {
    use crate::test_support::planning;
    use keelume_model::FindingId;
    let accepted_json = &predecessor.accepted_json;
    let explicit_open = predecessor.explicit_open.clone();
    let generation = &predecessor.generation;
    let optional = predecessor.optional.clone();
    let reopened = predecessor.reopened.clone();
    let superseded_proof = predecessor.superseded_proof.clone();
    let work_package_id = crate::test_support::review::work_package_id(0);
    let expected = journey_expected;
    let mutate = |action: &str, request: &Value| {
        journey_app(
            f.fixture.root.path(),
            &format!("attempt.{action}"),
            Some(request),
            |bytes| {
                crate::attempt::mutation::execute_current_json(f.fixture.roots(), action, bytes)
            },
        )
        .map(|output| output.as_json().clone())
    };
    // A same-cut request for the same Approved remains a protocol violation.
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let accepted = owners.attempt.record(&f.attempt).unwrap();
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, accepted.work_package_id())
        .unwrap()
        .unwrap();
    let same_approved = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"action":"start",
        "operation_epoch":owners.bootstrap.operation_epoch(),"project_id":"PROJECT","generation_id":generation,
        "operation_id":f.fixture.operation(),"attempt_id":"D-SAME-APPROVED","actor_reference":"successor-worker","implementer_reference":"successor-worker",
        "work_package_spec_ref":qualified.approved_ref(),"expected":expected(&cut),"workspace_binding":cut.authority.binding(),
        "expected_delivery_base":accepted.original_delivery_base(),"continue_from":null,
        "implementation_successor_from":{"predecessor_id":accepted.id(),"predecessor_record_root":accepted.root()},
        "statement":"Reject a successor without a new Approved contract"});
    let unchanged = cut.view.source.cut().clone();
    drop(cut);
    assert!(mutate("start", &same_approved).is_err());
    assert_eq!(f.fixture.cut().view.source.cut(), &unchanged);
    let blocker = FindingId::new("F-D-BLOCKING").unwrap();
    journey_work_package_blocker(&f.fixture, blocker.as_str());
    crate::work_package_spec::live_candidate_contract::approve_reviewed_method_successor(
        &f.fixture,
        "Accepted successor method",
    );
    let successor_id = AttemptId::new("D-SUCCESSOR").unwrap();
    let assert_d_findings = |facts: &Value, expected_actions: Value| {
        let rows = facts["applicable"].as_array().unwrap();
        let mut required_ids = vec![
            blocker.as_str(),
            optional.as_str(),
            explicit_open.as_str(),
            reopened.as_str(),
            superseded_proof.as_str(),
        ];
        required_ids.sort();
        assert_eq!(
            rows.iter()
                .map(|row| row["finding_id"].as_str().unwrap())
                .collect::<Vec<_>>(),
            required_ids
        );
        assert_eq!(
            rows.iter()
                .filter(|row| row["pass_disposition_required"] == true)
                .map(|row| row["finding_id"].clone())
                .collect::<Vec<_>>(),
            vec![json!(blocker)]
        );
        let blocking = rows
            .iter()
            .find(|row| row["finding_id"] == json!(blocker))
            .unwrap();
        assert_eq!(blocking["blocked_actions"], expected_actions);
        assert!(
            rows.iter()
                .filter(|row| row["finding_id"] != json!(blocker))
                .all(|row| row["blocked_actions"] == json!([]))
        );
    };
    let unlinked_actions = json!([
        "start",
        "checkpoint",
        "submit",
        "continue",
        "write_lease",
        "evidence_native_claim",
        "evidence_adapter_claim",
        "resume"
    ]);
    let assert_d_refused = |request: &Value| {
        let before = f.fixture.authority_bytes();
        let cut = f.fixture.cut().view.source.cut().clone();
        let failure = json!(mutate("start", request).unwrap_err());
        assert!(failure["committed"].is_null());
        assert!(
            failure.to_string().contains("Finding facts block"),
            "{failure}"
        );
        assert_eq!(f.fixture.cut().view.source.cut(), &cut);
        assert_eq!(
            f.fixture.authority_bytes(),
            before,
            "refused D Start must not change canonical originals, events, receipts or runtime"
        );
    };
    let missing_link = journey_d_start(&f.fixture, &successor_id, &f.attempt);
    assert_d_findings(
        &journey_d_findings(&f.fixture, &f.attempt),
        unlinked_actions.clone(),
    );
    assert_d_refused(&missing_link);
    let first_link = journey_link_blocker(&f.fixture, blocker.as_str());
    // The stored link is real and valid for A1. A later genuine Approved A2
    // makes that link wrong for D; rejecting an invalid Link request alone
    // would leave only a second missing-link test.
    crate::work_package_spec::live_candidate_contract::approve_reviewed_method_successor(
        &f.fixture,
        "Exact linked Accepted successor method",
    );
    let wrong_link = journey_d_start(&f.fixture, &successor_id, &f.attempt);
    assert_ne!(
        wrong_link["work_package_spec_ref"],
        first_link["action"]["work_package_spec_ref"]
    );
    assert_d_findings(
        &journey_d_findings(&f.fixture, &f.attempt),
        unlinked_actions,
    );
    assert_d_refused(&wrong_link);
    let exact_link = journey_link_blocker(&f.fixture, blocker.as_str());
    let target_findings = journey_d_findings(&f.fixture, &f.attempt);
    // Ordinary linked_correction clears Start and evidence-claim restrictions.
    // D retains the complete V/B and every remaining ordinary restriction.
    assert_d_findings(
        &target_findings,
        json!(["checkpoint", "submit", "continue", "write_lease", "resume"]),
    );
    // Retire the Accepted predecessor's old receipts and delete the old segment
    // before transferring the retained canonical material to a real clone.
    // D is the mode that permits a new implementer and workspace.
    crate::work_package_spec::live_candidate_contract::retire_current_attempt_segment(
        f.fixture.roots(),
        f.fixture.operation(),
        None,
    );
    let clone = journey_clone_retired(f.fixture.root.path());
    let _original_repository = std::mem::replace(&mut f.fixture.root, clone);
    planning::git(
        f.fixture.root.path(),
        &["config", "--local", "user.name", "CPB Test"],
    );
    planning::git(
        f.fixture.root.path(),
        &[
            "config",
            "--local",
            "user.email",
            "keelume-test@example.invalid",
        ],
    );
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    assert_eq!(
        owners
            .attempt
            .current_for_work_package(&work_package_id)
            .unwrap()
            .id(),
        &f.attempt
    );
    assert_eq!(
        owners.attempt.record(&f.attempt).unwrap().as_json(),
        *accepted_json
    );
    assert!(owners.attempt.record(&successor_id).is_none());
    // WorkPackage closure is a real required input on the new repository. Removing
    // one declared current WorkPackage content must fail closed, then the original
    // bytes are restored before continuing this same legal fixture.
    let previous = owners.attempt.record(&f.attempt).unwrap();
    let required_base = previous.original_delivery_base().clone();
    let required_ancestry = previous
        .required_ancestry_commits()
        .into_iter()
        .find(|commit| commit != &required_base)
        .expect("the real Accepted predecessor retains ancestry beyond its original base");
    let required = owners
        .work_package
        .latest(&work_package_id)
        .unwrap()
        .artifact()
        .reference
        .path
        .clone();
    drop(cut);
    // Current reads need no host runtime. Before a new Start on this
    // canonical-only clone, restore the derived locator by public recovery.
    assert!(!f.fixture.root.path().join(".keelume/.runtime").exists());
    let canonical_before_rebuild = f.fixture.authority_bytes();
    let inspection = journey_app(
        f.fixture.root.path(),
        "recovery.inspect.clone",
        None,
        |_| crate::recovery::inspect(f.fixture.root.path()),
    )
    .unwrap();
    assert_eq!(
        inspection.as_json()["locator"]["state"],
        "recovery_required"
    );
    assert_eq!(
        inspection.as_json()["recoverable_action"],
        "recover cache-rebuild"
    );
    assert!(!f.fixture.root.path().join(".keelume/.runtime").exists());
    let proposal = &inspection.as_json()["cache_rebuild_proposal"];
    assert_eq!(proposal["kind"], "cache_rebuild_proposal");
    let mut rebuild = proposal["request"].clone();
    assert!(rebuild["confirmation"].is_null());
    rebuild["confirmation"] = json!("rebuild_cache");
    let rebuilt = journey_app(
        f.fixture.root.path(),
        "recovery.cache-rebuild.clone",
        Some(&rebuild),
        |bytes| {
            crate::recovery::mutation::RecoverySessionV1::open(f.fixture.root.path())?.execute(
                crate::recovery::mutation::RecoveryMutationV1::CacheRebuild,
                bytes,
            )
        },
    )
    .unwrap();
    assert_eq!(rebuilt.as_json()["locator"], "rebuilt");
    assert_eq!(rebuilt.as_json()["domain_mutation"], false);
    assert_eq!(rebuilt.as_json()["write_authorized"], false);
    assert_eq!(
        rebuilt.as_json()["read_prefix"],
        inspection.as_json()["authority"]
    );
    assert_eq!(
        f.fixture
            .authority_bytes()
            .into_iter()
            .filter(|(path, _)| !path.starts_with(".keelume/.runtime"))
            .collect::<std::collections::BTreeMap<_, _>>(),
        canonical_before_rebuild,
        "cache rebuild changed canonical originals or restored retired material"
    );
    assert!(
        !f.fixture
            .root
            .path()
            .join(".keelume/.runtime/codex")
            .exists()
    );
    let start = journey_d_start(&f.fixture, &successor_id, &f.attempt);
    assert_eq!(
        start["work_package_spec_ref"],
        exact_link["action"]["work_package_spec_ref"]
    );
    // Transfer commits canonical material, but must not invent a product edit.
    // Equal blob identities prove the known product file has identical bytes.
    assert_eq!(
        planning::git_text(
            f.fixture.root.path(),
            &[
                "rev-parse",
                &format!(
                    "{}:src/work_package-0.rs",
                    accepted_json["candidate"]["commit"].as_str().unwrap()
                )
            ]
        ),
        planning::git_text(
            f.fixture.root.path(),
            &[
                "rev-parse",
                &format!(
                    "{}:src/work_package-0.rs",
                    start["workspace_binding"]["head"]["commit"]
                        .as_str()
                        .unwrap()
                )
            ]
        )
    );
    let before_loss_controls = f.fixture.cut().view.source.cut().clone();

    // V06's two Git-loss controls use this actual clone, not an owner-only
    // seed witness. A --no-local clone may pack objects, so expose its same
    // objects as loose originals before removing exactly one required commit.
    // The original packs are outside Git's object database during both cases;
    // otherwise deleting a loose copy would leave a hidden successful fallback.
    {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let root = f.fixture.root.path();
        let objects = root.join(".git/objects");
        assert!(!objects.join("info/alternates").exists());
        let packs = objects.join("pack");
        let held_packs = root.join(".git/v06-held-original-packs");
        fs::rename(&packs, &held_packs).unwrap();
        fs::create_dir(&packs).unwrap();
        let mut originals = fs::read_dir(&held_packs)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "pack"))
            .collect::<Vec<_>>();
        originals.sort();
        for path in originals {
            let bytes = fs::read(path).unwrap();
            let mut child = Command::new("git")
                .arg("-C")
                .arg(root)
                .arg("unpack-objects")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(&bytes).unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        // Internal read-only preparation on the intact unpacked clone,
        // before either missing-input control. This is no public Start receipt.
        // Keep the full prepared owner inside this closure, not the caller.
        let before = journey_observe(
            root,
            "internal.intact-clone-d-start-preparation",
            Some(&start),
            |bytes| {
                let mut cut = f.fixture.cut();
                let request =
                    keelume_engine::attempt::live::AttemptCurrentRequestV1::from_json(bytes)?;
                let result = crate::attempt::current::prepare(
                    &cut.store,
                    &mut cut.view,
                    &cut.authority,
                    &request,
                );
                let prepared = cut.finish_read(result)?;
                assert_eq!(prepared.request(), &request);
                Ok(cut.view.source.cut().clone())
            },
            |_| None,
        )
        .expect("intact clone must admit the exact Accepted successor before loss controls");
        for (kind, commit) in [
            ("delivery base", &required_base),
            ("ancestry", &required_ancestry),
        ] {
            let oid = commit.as_str();
            assert_eq!(planning::git_text(root, &["cat-file", "-t", oid]), "commit");
            let path = objects.join(&oid[..2]).join(&oid[2..]);
            let original = fs::read(&path).unwrap();
            fs::remove_file(&path).unwrap();
            let missing = Command::new("git")
                .arg("-C")
                .arg(root)
                .args(["cat-file", "-e", &format!("{oid}^{{commit}}")])
                .output()
                .unwrap();
            assert!(
                !missing.status.success(),
                "missing {kind} still resolves through another object source"
            );
            let failure = crate::attempt::mutation::execute_current_json(
                f.fixture.roots(),
                "start",
                &Fixture::bytes(&start),
            )
            .unwrap_err();
            let diagnostic = json!(failure);
            assert!(
                diagnostic["committed"].is_null(),
                "missing {kind} must not commit: {diagnostic}"
            );
            let mut cause = &diagnostic;
            let mut reports_loss = false;
            while cause.is_object() {
                reports_loss |= cause["source"] == "git"
                    && cause["detail"]
                        .as_str()
                        .is_some_and(|detail| detail.contains(oid));
                cause = &cause["cause"];
            }
            assert!(
                reports_loss,
                "public Start must report the missing {kind} {oid}: {diagnostic}"
            );
            fs::write(&path, &original).unwrap();
            assert_eq!(planning::git_text(root, &["cat-file", "-t", oid]), "commit");
            let cut = f.fixture.cut();
            let owners = cut.view.initialized().unwrap();
            assert_eq!(cut.view.source.cut(), &before);
            assert_eq!(
                owners
                    .attempt
                    .current_for_work_package(&work_package_id)
                    .unwrap()
                    .id(),
                &f.attempt
            );
            assert_eq!(
                owners.attempt.record(&f.attempt).unwrap().as_json(),
                *accepted_json
            );
            assert!(owners.attempt.record(&successor_id).is_none());
        }
        fs::remove_dir(&packs).unwrap();
        fs::rename(&held_packs, &packs).unwrap();
    }
    let chunk = f.fixture.root.path().join(&required);
    let original_chunk = fs::read(&chunk).unwrap();
    fs::remove_file(&chunk).unwrap();
    let failure = crate::attempt::mutation::execute_current_json(
        f.fixture.roots(),
        "start",
        &Fixture::bytes(&start),
    )
    .unwrap_err();
    let diagnostic = json!(failure);
    assert!(diagnostic["committed"].is_null());
    assert!(
        diagnostic.to_string().contains(required.as_str()),
        "public Start must identify the missing required Approved original: {diagnostic}"
    );
    fs::write(&chunk, original_chunk).unwrap();
    crate::project::status(f.fixture.roots()).unwrap();
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    assert_eq!(cut.view.source.cut(), &before_loss_controls);
    assert_eq!(
        owners
            .attempt
            .current_for_work_package(&work_package_id)
            .unwrap()
            .id(),
        &f.attempt
    );
    assert_eq!(
        owners.attempt.record(&f.attempt).unwrap().as_json(),
        *accepted_json
    );
    assert!(owners.attempt.record(&successor_id).is_none());
    drop(cut);

    DCloneWitness {
        _original_repository,
        successor_id,
        blocker,
        start,
        exact_link,
        target_findings,
    }
}

// Keep this actual result boundary out of its caller's stack frame.
#[inline(never)]
fn journey_d_start_and_submit(
    f: &ControlledFixture,
    predecessor: &DPredecessorWitness,
    clone: &DCloneWitness,
) -> DStartWitness {
    use keelume_engine::attempt::live::{AttemptCurrentV2, AttemptHistoryFactsV1};
    use keelume_model::AttemptState;
    let accepted_json = &predecessor.accepted_json;
    let checkpoint = &predecessor.checkpoint;
    let generation = &predecessor.generation;
    let submitted = &predecessor.submitted;
    let superseded_proof = predecessor.superseded_proof.clone();
    let superseded_version = predecessor.superseded_version.clone();
    let start = &clone.start;
    let successor_id = clone.successor_id.clone();
    let expected = journey_expected;
    let pointer = f
        .fixture
        .root
        .path()
        .join(".keelume/current-v3/pointer.json");
    let mutate = |action: &str, request: &Value| {
        journey_app(
            f.fixture.root.path(),
            &format!("attempt.{action}"),
            Some(request),
            |bytes| {
                crate::attempt::mutation::execute_current_json(f.fixture.roots(), action, bytes)
            },
        )
        .map(|output| output.as_json().clone())
    };
    let before_start = fs::read(&pointer).unwrap();
    let mut wrong_mode = (*start).clone();
    wrong_mode["continue_from"] = wrong_mode["implementation_successor_from"].take();
    assert!(
        mutate("start", &wrong_mode).is_err(),
        "Accepted cannot use the Aborted mode"
    );
    let mut wrong_root = (*start).clone();
    wrong_root["implementation_successor_from"]["predecessor_record_root"] =
        start["expected"]["attempt_root"].clone();
    assert!(
        mutate("start", &wrong_root).is_err(),
        "the exact Accepted record root is required"
    );
    crate::runtime::fail_next_at("runtime_before_bundle_staging");
    let failed = json!(mutate("start", start).unwrap_err());
    assert_eq!(failed["committed"]["publication"], "recovery_required");
    let start_receipt = failed["committed"]["receipt"].clone();
    let committed_cut = f.fixture.cut().view.source.cut().clone();
    journey_d_assert_current_reading(f, generation, &successor_id, AttemptState::InProgress);
    // All four consumers observe this one durable D switch. This Finding's
    // formerly valid Resolved disposition is still the exact same version;
    // fresh roots must fail specifically because old Accepted is no longer current.
    let unchanged_version = f
        .fixture
        .cut()
        .view
        .initialized()
        .unwrap()
        .finding
        .version_root(&superseded_proof)
        .unwrap()
        .clone();
    assert_eq!(unchanged_version, superseded_version);
    let before_consumers = f.fixture.authority_bytes();
    let unavailable =
        journey_resolve_reading(&f.fixture, &f.attempt, superseded_proof.as_str(), true);
    assert_eq!(unavailable["proof_status"]["status"], "unavailable");
    assert_eq!(
        unavailable["proof_status"]["detail"],
        "Finding resolution requires its unique current Attempt"
    );
    assert!(unavailable["change_proposal"].is_null());
    assert!(unavailable["accepted_review_reference"].is_null());
    assert_eq!(journey_record(&f.fixture, &f.attempt), *accepted_json);
    let fresh_old_accepted =
        journey_resolve_request(&f.fixture, &f.attempt, superseded_proof.as_str());
    assert_eq!(
        fresh_old_accepted["expected_record_root"],
        json!(superseded_version)
    );
    let refused_resolve = crate::finding::api::execute(
        f.fixture.roots(),
        crate::finding::api::FindingRequestV1::from_json_v1(
            crate::finding::api::FindingActionV1::Resolve,
            &Fixture::bytes(&fresh_old_accepted),
        )
        .unwrap(),
    )
    .unwrap_err();
    let refused_resolve = json!(refused_resolve);
    assert!(refused_resolve["committed"].is_null());
    assert!(
        refused_resolve
            .to_string()
            .contains("Finding resolution requires its unique current Attempt")
    );
    let downstream_id = AttemptId::new("D-DOWNSTREAM").unwrap();
    let dependency_start =
        journey_start_for_work_package(&f.fixture, &downstream_id, "consumer-worker", 1, None);
    let dependency_failure = json!(mutate("start", &dependency_start).unwrap_err());
    assert!(dependency_failure["committed"].is_null());
    assert!(
        dependency_failure
            .to_string()
            .contains("dependency_not_accepted"),
        "{dependency_failure}"
    );
    assert!(
        dependency_failure
            .to_string()
            .contains("no Accepted Attempt for required upstream"),
        "{dependency_failure}"
    );
    assert_eq!(f.fixture.cut().view.source.cut(), &committed_cut);
    assert_eq!(f.fixture.authority_bytes(), before_consumers);
    let runtime_paths = crate::runtime::runtime_paths(f.fixture.root.path());
    let runtime_before_exact = (
        fs::read(&runtime_paths.0).ok(),
        fs::read(&runtime_paths.1).ok(),
    );
    let queried = journey_app(
        f.fixture.root.path(),
        "operation.query.start",
        Some(start),
        |bytes| crate::planning::api::query_operation_json(f.fixture.roots(), bytes),
    )
    .unwrap();
    assert_eq!(queried.as_json()["receipt"], start_receipt);
    assert_eq!(mutate("start", start).unwrap()["receipt"], start_receipt);
    let mut conflict = (*start).clone();
    conflict["statement"] = json!("Different successor intent");
    assert!(mutate("start", &conflict).is_err());
    assert_eq!(f.fixture.cut().view.source.cut(), &committed_cut);
    assert_eq!(
        (
            fs::read(&runtime_paths.0).ok(),
            fs::read(&runtime_paths.1).ok()
        ),
        runtime_before_exact,
        "retained Exact cannot repair publication or return the old Accepted runtime"
    );
    let after_start = fs::read(&pointer).unwrap();
    fs::write(&pointer, &before_start).unwrap();
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let successor = owners
        .attempt
        .current_for_work_package(
            &keelume_model::WorkPackageId::new(submitted["work_package_id"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
    assert_eq!(successor.id(), &successor_id);
    assert_eq!(successor.state(), AttemptState::InProgress);
    assert_eq!(
        json!(successor.original_delivery_base()),
        submitted["delivery_base"]
    );
    assert!(successor.lineage_attempt_ids().contains(&f.attempt));
    assert_eq!(
        successor.as_json()["baseline_root"],
        submitted["baseline_root"]
    );
    assert_eq!(
        json!(
            owners
                .attempt
                .latest_lineage_checkpoint(&successor_id)
                .unwrap()
        )["request"],
        *checkpoint
    );
    assert!(
        successor.as_json()["participant_basis"]["participants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["declared_reference"] == "checkpoint-contributor")
    );
    assert!(successor.fixed_candidate().is_none());
    assert!(successor.submission_record().is_none());
    assert_eq!(
        owners.attempt.record(&f.attempt).unwrap().as_json(),
        *accepted_json
    );
    let (state, contents) = owners.attempt.owner_state_with_contents().unwrap();
    let restored = AttemptCurrentV2::from_owner_state(
        cut.view.source.profile(),
        owners.bootstrap.project(),
        cut.store.generation_id(),
        cut.view.source.cut().last_sequence,
        &state,
        &contents,
        AttemptHistoryFactsV1::new(&owners.work_package),
    )
    .unwrap();
    assert_eq!(
        restored
            .current_for_work_package(successor.work_package_id())
            .unwrap()
            .id(),
        &successor_id
    );
    let started_record = successor.as_json();
    drop(cut);
    fs::write(&pointer, &after_start).unwrap();
    crate::workspace_edit::issue_lease(f.fixture.roots(), &Fixture::bytes(&json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"project_id":"PROJECT","generation_id":generation,
        "actor_reference":"successor-worker","attempt_id":successor_id,"ttl_ms":60_000}))).unwrap();
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let successor = owners.attempt.record(&successor_id).unwrap();
    let submit = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"action":"submit",
        "operation_epoch":owners.bootstrap.operation_epoch(),"project_id":"PROJECT","generation_id":generation,
        "operation_id":f.fixture.operation(),"attempt_id":successor_id,"actor_reference":"successor-worker","expected":expected(&cut),
        "expected_record_root":successor.root(),"expected_binding_root":successor.binding_root(),"workspace_binding":cut.authority.binding(),
        "statement":"Submit the unchanged clone Start HEAD using the new contract and complete original-base diff"});
    drop(cut);
    mutate("submit", &submit).unwrap();
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let successor = owners.attempt.record(&successor_id).unwrap();
    assert_eq!(successor.state(), AttemptState::ReviewPending);
    assert!(
        !successor.as_json()["candidate"]["changed_paths"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        json!(successor.fixed_candidate().unwrap().commit()),
        start["workspace_binding"]["head"]["commit"]
    );
    journey_d_assert_current_reading(f, generation, &successor_id, AttemptState::ReviewPending);

    drop(cut);
    DStartWitness {
        start_receipt,
        started_record,
    }
}

// Keep this actual result boundary out of its caller's stack frame.
#[inline(never)]
fn journey_d_fail_recheck_and_abort(
    f: &ControlledFixture,
    predecessor: &DPredecessorWitness,
    clone: &DCloneWitness,
) -> Value {
    use keelume_model::AttemptState;
    let generation = &predecessor.generation;
    let submitted = &predecessor.submitted;
    let blocker = clone.blocker.clone();
    let start = &clone.start;
    let successor_id = clone.successor_id.clone();
    let target_findings = &clone.target_findings;
    let expected = journey_expected;
    let mutate = |action: &str, request: &Value| {
        journey_app(
            f.fixture.root.path(),
            &format!("attempt.{action}"),
            Some(request),
            |bytes| {
                crate::attempt::mutation::execute_current_json(f.fixture.roots(), action, bytes)
            },
        )
        .map(|output| output.as_json().clone())
    };
    // The fixed fixture's real second native execution fails. A newer run is
    // then observed while its original process is still pending at the barrier.
    let failed_run =
        journey_evidence(f, &successor_id, "successor-worker", "d-failed")["request_template"]
            .clone();
    journey_run(f, "evidence.run.failure", &failed_run);
    assert_eq!(f.observed(&failed_run)["native"]["process"]["exit_code"], 7);
    let after_failure = journey_evidence(f, &successor_id, "successor-worker", "d-failure-reading");
    assert_eq!(after_failure["current_facts"]["satisfied"], false);
    assert!(
        obligations(&after_failure)
            .iter()
            .all(|row| row["status"] == "unsatisfied")
    );
    journey_d_assert_current_reading(f, generation, &successor_id, AttemptState::ReviewPending);
    let unavailable = journey_handoff(
        &f.fixture,
        &successor_id,
        "pass",
        json!([]),
        Some("fixtures/manifest.json"),
    );
    assert!(
        unavailable["review_proposal"].is_null(),
        "old Accepted cannot cover the new FAIL"
    );

    fs::remove_file(f.execution.path().join("native.release")).unwrap();
    fs::remove_file(f.execution.path().join("native.ready")).unwrap();
    let unknown_run =
        journey_evidence(f, &successor_id, "successor-worker", "d-pending")["request_template"]
            .clone();
    let roots = f.fixture.roots();
    let worker_request = unknown_run.clone();
    std::thread::scope(|scope| {
        let worker = scope.spawn(move || {
            journey_app(
                &roots.canonical_root,
                "evidence.run.pending-worker-includes-barrier",
                Some(&worker_request),
                |bytes| {
                    run::execute(
                        roots.clone(),
                        VerificationRunRequestV1::from_json_v1(bytes)?,
                        &EvidenceRunCancellation::new(),
                    )
                },
            )
        });
        struct ReleaseOnDrop(PathBuf);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                let _ = fs::write(&self.0, b"release");
            }
        }
        let release = ReleaseOnDrop(f.execution.path().join("native.release"));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !f.execution.path().join("native.ready").exists() {
            assert!(
                !worker.is_finished(),
                "the actual native process exited before its pending observation"
            );
            assert!(
                std::time::Instant::now() < deadline,
                "bounded fixture barrier not reached"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let observation = f.observed(&unknown_run);
        assert_eq!(observation["completion"], "unknown");
        assert_eq!(observation["phase"], "native_claimed");
        assert_eq!(observation["pending"], true);
        let pending = journey_evidence(f, &successor_id, "successor-worker", "d-pending-reading");
        assert_eq!(pending["current_facts"]["satisfied"], false);
        assert!(
            obligations(&pending)
                .iter()
                .all(|row| row["status"] == "unknown")
        );
        journey_d_assert_current_reading(f, generation, &successor_id, AttemptState::ReviewPending);
        assert!(
            journey_handoff(
                &f.fixture,
                &successor_id,
                "pass",
                json!([]),
                Some("fixtures/manifest.json")
            )["review_proposal"]
                .is_null()
        );
        drop(release);
        worker.join().unwrap().unwrap();
    });
    let launches = (f.launches("native"), f.launches("adapter"));
    assert_eq!(launches, (3, 3));
    let before_exact = f.fixture.cut().view.source.cut().clone();
    journey_run(f, "evidence.run.exact", &unknown_run);
    assert_eq!(f.fixture.cut().view.source.cut(), &before_exact);
    assert_eq!((f.launches("native"), f.launches("adapter")), launches);

    journey_nonblocking(&f.fixture, &successor_id, "F-D-RECHECK");
    // A formal corrective link does not make this human Finding a current
    // reviewer-origin CR Finding. Keep the real failed request as a negative
    // control, then ask CR only for the actual current reviewer concern.
    let invalid_cr = journey_handoff(
        &f.fixture,
        &successor_id,
        "changes_requested",
        json!([
            {"finding_id":"F-D-RECHECK","disposition":"open"},
            {"finding_id":blocker,"disposition":"open"}
        ]),
        None,
    );
    assert_eq!(
        invalid_cr["gaps"],
        json!([{"source":"attempt","error":{
            "schema_version":1,"code":"upstream_authority","object":null,
            "detail":"Review Finding version/disposition/lineage differs"
        }}])
    );
    assert!(invalid_cr["review_proposal"].is_null());
    let linked_blocker = invalid_cr["applicable_findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["finding_id"] == json!(blocker))
        .unwrap();
    let original_linked_blocker = target_findings["applicable"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["finding_id"] == json!(blocker))
        .unwrap();
    assert_eq!(
        linked_blocker["record_root"],
        original_linked_blocker["record_root"]
    );
    assert_eq!(linked_blocker["pass_disposition_required"], true);
    assert_eq!(linked_blocker["review_reference_required"], false);
    assert!(linked_blocker["reviewer_origin"].is_null());
    assert!(linked_blocker["correction_lineage_root"].is_null());
    let cr = journey_handoff(
        &f.fixture,
        &successor_id,
        "changes_requested",
        json!([{"finding_id":"F-D-RECHECK","disposition":"open"}]),
        None,
    );
    assert_eq!(cr["applicable_findings"], invalid_cr["applicable_findings"]);
    assert_eq!(cr["required_pass_finding_ids"], json!([blocker]));
    assert_eq!(cr["gaps"], json!([]));
    journey_mutate(&f.fixture, "review", &cr["review_proposal"]);
    journey_d_assert_current_reading(f, generation, &successor_id, AttemptState::ChangesRequested);
    journey_mutate(
        &f.fixture,
        "resume",
        &journey_resume(&f.fixture, &successor_id, "successor-worker"),
    );
    assert!(
        crate::runtime::acquire_snapshot(&f.fixture.roots())
            .unwrap()
            .lease
            .is_some()
    );
    // This request asks for a new independent verification decision after the
    // actual environmental failure. It does not require a meaningless product
    // commit; the original-base diff is still real and nonempty.
    journey_mutate(
        &f.fixture,
        "checkpoint",
        &journey_progress(&f.fixture, &successor_id, "successor-worker", "checkpoint"),
    );
    journey_mutate(
        &f.fixture,
        "submit",
        &journey_progress(&f.fixture, &successor_id, "successor-worker", "submit"),
    );
    journey_d_assert_current_reading(f, generation, &successor_id, AttemptState::ReviewPending);
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let successor = owners.attempt.record(&successor_id).unwrap();

    let abort = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"action":"abort",
        "operation_epoch":owners.bootstrap.operation_epoch(),"project_id":"PROJECT","generation_id":generation,
        "operation_id":f.fixture.operation(),"attempt_id":successor_id,"actor_reference":"successor-worker","expected":expected(&cut),
        "expected_record_root":successor.root(),"mode":"canonical_only_recovery","reason":"Preserve the unaccepted successor without falling back"});
    drop(cut);
    mutate("recover", &abort).unwrap();
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let current = owners
        .attempt
        .current_for_work_package(
            &keelume_model::WorkPackageId::new(submitted["work_package_id"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
    assert_eq!(current.id(), &successor_id);
    assert_eq!(current.state(), AttemptState::Aborted);
    journey_d_assert_current_reading(f, generation, &successor_id, AttemptState::Aborted);
    assert_eq!(
        owners.attempt.record(&f.attempt).unwrap().state(),
        AttemptState::Accepted
    );
    let mut historical_predecessor = (*start).clone();
    historical_predecessor["operation_id"] = json!(f.fixture.operation());
    historical_predecessor["attempt_id"] = json!("D-NONCURRENT");
    historical_predecessor["expected"] = json!(expected(&cut));
    historical_predecessor["workspace_binding"] = json!(cut.authority.binding());
    let unchanged = cut.view.source.cut().clone();
    drop(cut);
    assert!(
        mutate("start", &historical_predecessor).is_err(),
        "historical Accepted cannot replace the current Aborted successor"
    );
    assert_eq!(f.fixture.cut().view.source.cut(), &unchanged);
    linked_blocker.clone()
}

// Keep this actual result boundary out of its caller's stack frame.
#[inline(never)]
fn journey_d_retained_start(f: &ControlledFixture, clone: &DCloneWitness, started: &DStartWitness) {
    use keelume_engine::attempt::live::{AttemptCurrentV2, AttemptHistoryFactsV1};
    use keelume_model::AttemptState;
    let start = &clone.start;
    let successor_id = clone.successor_id.clone();
    let start_receipt = &started.start_receipt;
    let started_record = &started.started_record;
    let mutate = |action: &str, request: &Value| {
        journey_app(
            f.fixture.root.path(),
            &format!("attempt.{action}"),
            Some(request),
            |bytes| {
                crate::attempt::mutation::execute_current_json(f.fixture.roots(), action, bytes)
            },
        )
        .map(|output| output.as_json().clone())
    };
    // A real public retirement keeps this original operation in its Exact range.
    // Its D record must be reconstructed from the retained event and the same B WorkPackage closure.
    crate::work_package_spec::live_candidate_contract::retire_current_attempt_segment(
        f.fixture.roots(),
        f.fixture.operation(),
        Some(start["operation_epoch"].as_u64().unwrap() - 1),
    );
    let retained_cut = f.fixture.cut().view.source.cut().clone();
    assert_eq!(mutate("start", start).unwrap()["receipt"], *start_receipt);
    let queried = journey_app(
        f.fixture.root.path(),
        "operation.query.start",
        Some(start),
        |bytes| crate::planning::api::query_operation_json(f.fixture.roots(), bytes),
    )
    .unwrap();
    assert_eq!(queried.as_json()["receipt"], *start_receipt);
    assert_eq!(f.fixture.cut().view.source.cut(), &retained_cut);
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let owner = &owners.attempt;
    let profile = cut.view.source.profile();
    let key =
        keelume_engine::attempt::live::AttemptCurrentRequestV1::from_json(&Fixture::bytes(start))
            .unwrap()
            .operation_key();
    let event = cut
        .store
        .lookup_current_operation_v2(
            &cut.view.source,
            &keelume_model::event::OperationAddress::Public(key),
        )
        .unwrap()
        .unwrap();
    let mut originals = crate::attempt::originals::AttemptOriginalsV1::default();
    let basis = crate::read_view::acquisition::prepare_attempt_retirement_boundary_v1(
        &cut.store,
        &cut.view.source,
        owner,
        &event,
        &mut originals,
    )
    .unwrap();
    let (_, historical) = originals
        .reconstruct(
            &cut.store,
            &cut.view.source,
            owner,
            &event,
            &basis,
            &owners.work_package,
        )
        .unwrap();
    assert_eq!(historical.record().as_json(), *started_record);
    let (seed_state, seed_contents) = owner.record_seed_state(profile, historical.seed()).unwrap();
    let restore_seed = |contents: &[keelume_engine::attempt::live::AttemptContentV1]| {
        AttemptCurrentV2::restore_record_seed(
            profile,
            owner.project(),
            owner.generation_id(),
            cut.view.source.cut().last_sequence,
            &historical.link(),
            &seed_state,
            contents,
            AttemptHistoryFactsV1::new(&owners.work_package),
        )
    };
    assert_eq!(
        restore_seed(&seed_contents).unwrap().record().as_json(),
        *started_record
    );
    assert!(!seed_contents.is_empty());
    assert!(
        restore_seed(&seed_contents[1..]).is_err(),
        "a D seed cannot lose required original lineage contents"
    );
    assert_eq!(
        json!(owner.retirement_delivery_bases_v1()),
        json!([start["expected_delivery_base"]])
    );
    assert_eq!(
        owner
            .current_for_work_package(historical.record().work_package_id())
            .unwrap()
            .id(),
        &successor_id
    );
    assert_eq!(
        owner
            .current_for_work_package(historical.record().work_package_id())
            .unwrap()
            .state(),
        AttemptState::Aborted
    );
    originals.check(&cut.store, &cut.view.source).unwrap();
    assert_eq!(f.launches("native"), 3);
    assert_eq!(f.launches("adapter"), 3);

    drop(cut);
}

// Keep this actual result boundary out of its caller's stack frame.
#[inline(never)]
fn journey_d_complete_lineage(
    f: &ControlledFixture,
    predecessor: &DPredecessorWitness,
    clone: &DCloneWitness,
    linked_blocker: &Value,
) {
    use crate::test_support::planning;
    use keelume_model::AttemptState;
    let accepted_json = &predecessor.accepted_json;
    let initial_start = &predecessor.initial_start;
    let optional = predecessor.optional.clone();
    let superseded_proof = predecessor.superseded_proof.clone();
    let blocker = clone.blocker.clone();
    let exact_link = &clone.exact_link;
    let successor_id = clone.successor_id.clone();
    let work_package_id = crate::test_support::review::work_package_id(0);
    let downstream_id = AttemptId::new("D-DOWNSTREAM").unwrap();
    // Continue the Aborted D on its own clone with the same implementer.
    // D's Start remains in the retained Exact range checked above.
    let aborted = journey_record(&f.fixture, &successor_id);
    let prior_launches = (f.launches("native"), f.launches("adapter"));
    assert_eq!(prior_launches, (3, 3));
    // The prior diagnosis has consumed these synthetic outputs. Remove their
    // entire execution directory, including counters and barrier inodes. The
    // current canonical clone must remain readable without any host run state.
    fs::remove_dir_all(f.execution.path()).unwrap();
    fs::create_dir(f.execution.path()).unwrap();
    assert!(!f.execution.path().join("native.launches").exists());

    assert_eq!(journey_record(&f.fixture, &successor_id), aborted);
    assert_eq!(journey_record(&f.fixture, &f.attempt), *accepted_json);
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    assert_eq!(
        json!(owners.attempt.retirement_delivery_bases_v1()),
        json!([initial_start["expected_delivery_base"]])
    );
    let bases = owners.attempt.retirement_delivery_bases_v1();
    journey_scenario(
        f.fixture.root.path(),
        "D-aborted-retained-dimensions",
        json!({
            "work_package_scope_rules":owners.work_package.latest(&work_package_id).unwrap().candidate().allowed_paths.len(),
            "retained_delivery_bases":bases.len(),
            "required_ancestry_commits":owners.attempt.record(&successor_id).unwrap().required_ancestry_commits().len(),
            "participants":aborted["participant_basis"]["participants"].as_array().map(Vec::len),
            "read_prefix":cut.view.source.cut()
        }),
    );
    assert_eq!(
        bases
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        bases.len()
    );
    drop(cut);
    let final_id = AttemptId::new("D-RECOVERED").unwrap();
    let restarted = journey_start(
        &f.fixture,
        &final_id,
        "successor-worker",
        Some(&successor_id),
    );

    journey_mutate(&f.fixture, "start", &restarted);
    let initial = journey_record(&f.fixture, &final_id);
    assert!(
        initial["candidate"].is_null()
            && initial["submission"].is_null()
            && initial["active_review"].is_null()
    );
    assert_eq!(initial["delivery_base"], accepted_json["delivery_base"]);
    for row in aborted["participant_basis"]["participants"]
        .as_array()
        .unwrap()
    {
        assert!(
            initial["participant_basis"]["participants"]
                .as_array()
                .unwrap()
                .contains(row)
        );
    }
    journey_mutate(
        &f.fixture,
        "submit",
        &journey_progress(&f.fixture, &final_id, "successor-worker", "submit"),
    );
    let judgments = json!([
        {"finding_id":"F-D-RECHECK","disposition":"resolved"},
        {"finding_id":"F-NONBLOCK-REOPENED","disposition":"resolved"},
        {"finding_id":blocker,"disposition":"resolved"},
        {"finding_id":superseded_proof,"disposition":"resolved"}
    ]);
    let missing = journey_handoff(
        &f.fixture,
        &final_id,
        "pass",
        judgments.clone(),
        Some("fixtures/manifest.json"),
    );
    assert!(
        missing["review_proposal"].is_null(),
        "a D/Aborted lineage cannot transfer the old run or review"
    );
    fs::write(
        f.execution.path().join("native.release"),
        b"release fresh child",
    )
    .unwrap();
    let new_evidence = journey_evidence(f, &final_id, "successor-worker", "d-clone-new-evidence")
        ["request_template"]
        .clone();
    journey_run(f, "evidence.run.clone-successor", &new_evidence);
    let pass = journey_handoff(
        &f.fixture,
        &final_id,
        "pass",
        judgments,
        Some("fixtures/manifest.json"),
    );
    assert_eq!(pass["gaps"], json!([]));
    assert_eq!(pass["required_pass_finding_ids"], json!([blocker]));
    // PASS must still resolve the exact linked Blocking version. The later
    // Resolve needs that WorkPackage link plus new Accepted proof, not a CR lineage.
    assert_eq!(
        restarted["work_package_spec_ref"],
        exact_link["action"]["work_package_spec_ref"]
    );
    let blocker_disposition = pass["review_proposal"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["finding_id"] == json!(blocker))
        .unwrap();
    assert_eq!(
        blocker_disposition["finding_record_root"],
        linked_blocker["record_root"]
    );
    assert_eq!(blocker_disposition["disposition"], "resolved");
    assert!(blocker_disposition["correction_lineage_root"].is_null());
    journey_mutate(&f.fixture, "review", &pass["review_proposal"]);
    let current_accepted = journey_record(&f.fixture, &final_id);
    assert_eq!(current_accepted["state"], json!(AttemptState::Accepted));
    assert_ne!(
        current_accepted["candidate"]["root"],
        accepted_json["candidate"]["root"]
    );
    assert_eq!(
        current_accepted["delivery_base"],
        accepted_json["delivery_base"]
    );
    journey_resolve(&f.fixture, &final_id, "F-D-RECHECK");
    journey_resolve(&f.fixture, &final_id, "F-NONBLOCK-REOPENED");
    let blocker_resolution = journey_resolve(&f.fixture, &final_id, blocker.as_str());
    assert_eq!(
        blocker_resolution["expected_record_root"],
        linked_blocker["record_root"]
    );
    journey_resolve(&f.fixture, &final_id, superseded_proof.as_str());
    assert_eq!(
        (
            prior_launches.0 + f.launches("native"),
            prior_launches.1 + f.launches("adapter")
        ),
        (4, 4)
    );

    // The real downstream now consumes D-RECOVERED as the only Accepted source.
    // It submits its own nonempty original-base diff and receives a fresh run
    // and independent PASS, so the complete Plan can still reach Release.
    let downstream_start =
        journey_start_for_work_package(&f.fixture, &downstream_id, "consumer-worker", 1, None);
    assert_ne!(
        downstream_start["work_package_spec_ref"],
        restarted["work_package_spec_ref"]
    );
    journey_mutate(&f.fixture, "start", &downstream_start);
    fs::write(
        f.fixture.root.path().join("src/work_package-1.rs"),
        b"// implemented\n",
    )
    .unwrap();
    planning::git(
        f.fixture.root.path(),
        &["add", "--", "src/work_package-1.rs"],
    );
    planning::git(
        f.fixture.root.path(),
        &["commit", "-qm", "Deliver the real downstream consumer"],
    );
    journey_mutate(
        &f.fixture,
        "submit",
        &journey_progress(&f.fixture, &downstream_id, "consumer-worker", "submit"),
    );
    let downstream_submitted = journey_record(&f.fixture, &downstream_id);
    assert_eq!(
        downstream_submitted["delivery_base"],
        downstream_start["expected_delivery_base"]
    );
    assert!(
        !downstream_submitted["candidate"]["changed_paths"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_ne!(
        downstream_submitted["candidate"]["root"],
        current_accepted["candidate"]["root"]
    );
    assert_ne!(
        downstream_submitted["submission"]["root"],
        current_accepted["submission"]["root"]
    );
    let manifest_path = "fixtures/downstream-manifest.json";
    let manifest: Value =
        serde_json::from_slice(&fs::read(f.fixture.root.path().join(manifest_path)).unwrap())
            .unwrap();
    for input in manifest["read_set"].as_array().unwrap() {
        let bytes = fs::read(f.fixture.root.path().join(input["path"].as_str().unwrap())).unwrap();
        assert_eq!(input["digest"], json!(hash(&bytes)));
        assert_eq!(input["byte_length"], json!(bytes.len()));
    }
    let missing_downstream = journey_handoff(
        &f.fixture,
        &downstream_id,
        "pass",
        json!([]),
        Some(manifest_path),
    );
    assert!(
        missing_downstream["review_proposal"].is_null(),
        "upstream run/PASS cannot satisfy the downstream"
    );
    let request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "kind":"evidence_run_preparation","actor_reference":"consumer-worker","attempt_id":downstream_id,
        "operation_id":f.fixture.operation(),"manifest_path":manifest_path,
        "selected_verification_ids":["V-A","V-B"],"raw_output_directory":f.execution.path().join("d-downstream")});
    let downstream_evidence = run::prepare(f.fixture.roots(), &Fixture::bytes(&request))
        .unwrap()
        .as_json()["request_template"]
        .clone();
    assert_ne!(
        downstream_evidence["operation_id"],
        new_evidence["operation_id"]
    );
    f.execute(&downstream_evidence);
    let downstream_pass = journey_handoff(
        &f.fixture,
        &downstream_id,
        "pass",
        json!([]),
        Some(manifest_path),
    );
    assert_eq!(downstream_pass["gaps"], json!([]));
    journey_mutate(&f.fixture, "review", &downstream_pass["review_proposal"]);
    assert_eq!(
        journey_record(&f.fixture, &downstream_id)["state"],
        json!(AttemptState::Accepted)
    );
    let snapshot = journey_release(&f.fixture);
    assert_eq!(
        snapshot["basis"]["work_packages"].as_array().unwrap().len(),
        2
    );
    assert_eq!(
        snapshot["basis"]["work_packages"][1]["accepted"]["attempt_id"],
        json!(downstream_id)
    );
    assert_eq!(snapshot["basis"]["work_packages"][1]["ready"], true);
    assert_eq!(
        snapshot["basis"]["work_packages"][0]["accepted"]["attempt_id"],
        json!(final_id)
    );
    assert_eq!(snapshot["basis"]["ready"], true);

    let original_release = journey_reconcile(&f.fixture);
    let accepted_before_decisions = journey_record(&f.fixture, &final_id);
    let snapshot_before_decisions = journey_release(&f.fixture);
    journey_human_change(&f.fixture, optional.as_str(), "close_by_human");
    journey_human_change(&f.fixture, optional.as_str(), "reopen_by_human");
    assert_eq!(
        journey_record(&f.fixture, &final_id),
        accepted_before_decisions
    );
    assert_eq!(
        (
            prior_launches.0 + f.launches("native"),
            prior_launches.1 + f.launches("adapter")
        ),
        (5, 5)
    );
    let snapshot_after_decisions = journey_release(&f.fixture);
    assert_ne!(
        snapshot_before_decisions["release_basis_root"],
        snapshot_after_decisions["release_basis_root"]
    );
    assert_eq!(
        snapshot_after_decisions["basis"]["work_packages"][0]["accepted"]["attempt_id"],
        json!(final_id)
    );
    let current_release = journey_app(
        f.fixture.root.path(),
        "release.current.after-decisions",
        None,
        |_| crate::release::read(f.fixture.roots(), crate::release::ReleaseReadV1::Current),
    )
    .unwrap();
    assert_eq!(current_release.as_json()["current_reconciliation"], false);
    assert_eq!(
        current_release.as_json()["latest"]["request"],
        original_release
    );
    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let mut stale_release = original_release.clone();
    stale_release["operation_id"] = json!(f.fixture.operation());
    stale_release["expected"] = json!({"sequence":cut.view.source.cut().last_sequence,
        "event_digest":cut.view.source.cut().last_digest,"owner_roots":owners.roots()});
    let before_refused_release = cut.view.source.cut().clone();
    drop(cut);
    assert!(
        crate::release::mutation::execute(
            f.fixture.roots(),
            crate::release::mutation::ReleaseReconcileRequestV1::from_json_v1(&Fixture::bytes(
                &stale_release
            ))
            .unwrap(),
        )
        .is_err(),
        "old review and approval cannot bind the changed global Finding basis"
    );
    assert_eq!(f.fixture.cut().view.source.cut(), &before_refused_release);
    journey_reconcile(&f.fixture);

    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    assert_eq!(
        owners
            .attempt
            .current_for_work_package(&work_package_id)
            .unwrap()
            .id(),
        &final_id
    );
    assert_eq!(
        owners.attempt.record(&f.attempt).unwrap().as_json(),
        *accepted_json
    );
    assert_eq!(
        owners.attempt.record(&successor_id).unwrap().state(),
        AttemptState::Aborted
    );
    assert_eq!(
        (
            prior_launches.0 + f.launches("native"),
            prior_launches.1 + f.launches("adapter")
        ),
        (5, 5)
    );
}

fn journey_d_assert_current_reading(
    f: &ControlledFixture,
    generation: &Value,
    current_id: &AttemptId,
    state: keelume_model::AttemptState,
) {
    let work_package_id = crate::test_support::review::work_package_id(0);
    let request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "generation_id":generation,"project_id":"PROJECT","actor_reference":"reading-observer",
        "attempt_id":f.attempt,"mode":"postreview","role":"observer"});
    let output = journey_app(
        f.fixture.root.path(),
        &format!("postreview.current.{state:?}"),
        Some(&request),
        |bytes| {
            let decoded = crate::context::ContextRequestV1::from_json_v1(
                crate::context::ContextActionV1::ExecutionHandoff,
                bytes,
            )?;
            crate::context::execute(f.fixture.roots(), decoded)
        },
    )
    .unwrap();
    let reading = output.as_json();
    assert_eq!(reading["capsule"]["historical_accepted"], true);
    assert_eq!(
        reading["capsule"]["current_source"]["attempt_id"],
        json!(current_id)
    );
    assert_eq!(reading["capsule"]["current_source"]["state"], json!(state));
    assert_eq!(
        reading["capsule"]["current_source"]["is_requested_attempt"],
        false
    );
    let release = reading["release"]["basis"]["work_packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["work_package_id"] == json!(work_package_id))
        .unwrap();
    assert!(release["accepted"].is_null());
    assert_eq!(release["ready"], false);
    assert!(
        release["block_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reason| {
                reason
                    .as_str()
                    .unwrap()
                    .starts_with("current_attempt_not_accepted:")
            })
    );
}

#[test]
fn accepted_successor_starts_with_untracked_release_tail_contents() {
    use crate::test_support::planning;
    use keelume_engine::release::live::ReleaseEventReadV1;
    use keelume_model::AttemptState;

    let f = ControlledFixture::new(false);
    let root = f.fixture.root.path();
    let head = planning::head(root);
    let source = fs::read(root.join("src/work_package-0.rs")).unwrap();
    let evidence = f.prepare("release-tail-successor")["request_template"].clone();
    f.execute(&evidence);
    let review = journey_handoff(
        &f.fixture,
        &f.attempt,
        "pass",
        json!([]),
        Some("fixtures/manifest.json"),
    );
    assert_eq!(review["gaps"], json!([]));
    journey_mutate(&f.fixture, "review", &review["review_proposal"]);
    let accepted = journey_record(&f.fixture, &f.attempt);
    assert_eq!(accepted["state"], json!(AttemptState::Accepted));
    journey_reconcile(&f.fixture);

    // Keep the actual Release after the snapshot base and outside Git. A
    // canonical commit or retired clone would hide the missing tail demand.
    let (release_sequence, release_record, release_contents) = {
        let cut = f.fixture.cut();
        let release = cut.view.initialized().unwrap().release.latest().unwrap();
        let sequence = release.sequence();
        assert!(
            cut.view
                .source
                .base_event()
                .is_none_or(|base| base.sequence < sequence)
        );
        let (_, payload) = cut
            .view
            .source
            .checked_tail()
            .find(|(event, _)| event.sequence == sequence)
            .expect("this witness must exercise a Release in the current tail");
        let demand = ReleaseEventReadV1::from_payload(cut.view.source.profile(), payload).unwrap();
        let references = demand.content_references();
        assert_eq!(references.len(), 2, "actual Release request and snapshot");
        let contents = references
            .iter()
            .flat_map(|reference| {
                (0..reference.chunk_count()).map(move |ordinal| {
                    let path = format!(
                        ".keelume/content-v1/{}/{ordinal:020}.raw",
                        &reference.digest().as_str()[7..]
                    );
                    assert_eq!(
                        planning::git_text(
                            root,
                            &["ls-files", "--others", "--exclude-standard", "--", &path]
                        ),
                        path,
                        "Release content must remain untracked"
                    );
                    let bytes = fs::read(root.join(&path)).unwrap();
                    (path, bytes)
                })
            })
            .collect::<Vec<_>>();
        assert!(!contents.is_empty());
        (sequence, release.as_json(), contents)
    };
    crate::work_package_spec::live_candidate_contract::approve_reviewed_method_successor(
        &f.fixture,
        "Unchanged implementation after Release",
    );
    let successor = AttemptId::new("RELEASE-TAIL-D").unwrap();
    let selector = {
        let cut = f.fixture.cut();
        assert!(
            cut.view
                .source
                .checked_tail()
                .any(|(event, _)| event.sequence == release_sequence),
            "method approval must not move Release into the snapshot base"
        );
        let owners = cut.view.initialized().unwrap();
        let predecessor = owners.attempt.record(&f.attempt).unwrap();
        let qualified = owners
            .work_package
            .qualified_approval(&owners.planning, predecessor.work_package_id())
            .unwrap()
            .unwrap();
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "kind":"attempt_operation_preparation","operation_id":f.fixture.operation(),
            "actor_reference":"successor-worker","intent":{"action":"start",
                "attempt_id":successor,"work_package_spec_ref":qualified.approved_ref(),
                "implementer_reference":"successor-worker",
                "predecessor":{"kind":"accepted","attempt_id":f.attempt},
                "statement":"Start the same implementation with its retained Release originals"}})
    };
    let prepare = || {
        crate::attempt::mutation::operation_prepare(
            f.fixture.roots(),
            "start",
            &Fixture::bytes(&selector),
        )
    };
    let before_prepare = f.fixture.authority_bytes();
    let prepared = prepare().unwrap().as_json().clone();
    assert_eq!(f.fixture.authority_bytes(), before_prepare);
    assert_eq!(
        prepared["request"]["expected_delivery_base"],
        accepted["delivery_base"]
    );

    // An unrelated content-shaped file is still dirty; typed Release demand
    // must not become a blanket exception for the canonical namespace.
    let orphan_bytes = b"unowned Release-tail regression content\n";
    let orphan_digest = hash(orphan_bytes);
    let orphan = root.join(format!(
        ".keelume/content-v1/{}/00000000000000000000.raw",
        &orphan_digest[7..]
    ));
    fs::create_dir_all(orphan.parent().unwrap()).unwrap();
    fs::write(&orphan, orphan_bytes).unwrap();
    assert_eq!(prepare().unwrap_err().code(), "workset_changed");
    fs::remove_file(&orphan).unwrap();
    fs::remove_dir(orphan.parent().unwrap()).unwrap();
    let request = prepare().unwrap().as_json()["request"].clone();
    assert_eq!(request, prepared["request"]);
    journey_mutate(&f.fixture, "start", &request);

    let cut = f.fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let started = owners.attempt.record(&successor).unwrap();
    assert_eq!(
        owners
            .attempt
            .current_for_work_package(started.work_package_id())
            .unwrap()
            .id(),
        &successor
    );
    assert_eq!(
        json!(started.original_delivery_base()),
        accepted["delivery_base"]
    );
    assert!(started.lineage_attempt_ids().contains(&f.attempt));
    assert_eq!(
        owners.attempt.record(&f.attempt).unwrap().as_json(),
        accepted
    );
    assert_eq!(owners.release.latest().unwrap().as_json(), release_record);
    assert_eq!(planning::head(root), head);
    assert_eq!(
        fs::read(root.join("src/work_package-0.rs")).unwrap(),
        source
    );
    for (path, bytes) in release_contents {
        assert_eq!(fs::read(root.join(&path)).unwrap(), bytes);
        assert_eq!(
            planning::git_text(
                root,
                &["ls-files", "--others", "--exclude-standard", "--", &path]
            ),
            path
        );
    }
    assert_eq!(f.launches("native"), 1);
    assert_eq!(f.launches("adapter"), 1);
}

#[test]
fn postreview_same_cut_rechecks_real_expiration_without_changing_held_accepted() {
    use crate::context::{ContextActionV1, ContextRequestV1};
    use keelume_engine::attempt::live::AttemptCurrentCutV1;

    // Allow the complete public Accepted/read path before the real expiry.
    // This is synthetic evidence policy, not a product latency budget; no
    // request supplies the admission/evaluation clock.
    let max_age_ms = 120_000_u64;
    let f = ControlledFixture::with_contract(false, "// implemented\n", 3, 1, Some(max_age_ms));
    let evidence = f.prepare("expiring")["request_template"].clone();
    f.execute(&evidence);
    let review = {
        let cut = f.fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let record = owners.attempt.record(&f.attempt).unwrap();
        let expected = AttemptCurrentCutV1::from_roots(
            cut.view.source.profile(),
            cut.view.source.cut().last_sequence,
            cut.view.source.cut().last_digest.clone().unwrap(),
            &owners.roots(),
        )
        .unwrap();
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"action":"review",
            "project_id":"PROJECT","generation_id":cut.store.generation_id(),
            "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":f.fixture.operation(),
            "attempt_id":f.attempt,"actor_reference":"implementation-reviewer",
            "reviewer_reference":"implementation-reviewer","expected":expected,
            "expected_record_root":record.root(),"expected_binding_root":record.binding_root(),
            "expected_submission_root":record.submission_record().unwrap().root(),
            "expected_candidate_root":record.fixed_candidate().unwrap().root(),
            "expected_review_basis_root":record.review_basis_root().unwrap().unwrap(),
            "expected_evidence_root":owners.evidence.root(),
            "evidence_selector":{"manifest_path":evidence["manifest_path"],"manifest_digest":evidence["manifest_digest"]},
            "verdict":"pass","findings":[],"statement":"Review the actual controlled result before its expiry"})
    };
    crate::attempt::mutation::execute_current_json(
        f.fixture.roots(),
        "review",
        &Fixture::bytes(&review),
    )
    .unwrap();
    let selector = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "generation_id":review["generation_id"],"project_id":"PROJECT","actor_reference":"reading-observer",
        "attempt_id":f.attempt,"mode":"postreview","role":"observer"});
    let request = ContextRequestV1::from_json_v1(
        ContextActionV1::ExecutionHandoff,
        &Fixture::bytes(&selector),
    )
    .unwrap();
    let app =
        crate::application::Application::open(f.fixture.roots(), request.read_demand().unwrap())
            .unwrap();
    let held = app.read_view();
    let context = held.batch().postreview_context().unwrap();
    let before = context.handoff_output();
    let digest = context.context_digest().clone();
    let held_sections = context.sections_output(&digest, &[String::new()]).unwrap();
    let adapter_ended = f.observed(&evidence)["adapter"]["ended_unix_ms"]
        .as_u64()
        .unwrap();
    let held_age_ms = before["evaluation_time_ms"]
        .as_u64()
        .unwrap()
        .saturating_sub(adapter_ended);
    assert_eq!(before["capsule"]["historical_accepted"], true);
    assert_eq!(
        before["evidence"]["evaluations"][0]["satisfied"], true,
        "initial held Evidence age={held_age_ms}ms, policy max_age={max_age_ms}ms, evaluations={}",
        before["evidence"]["evaluations"],
    );
    assert_eq!(before["capsule"]["release_ready"], true);
    let mut fresh_request = context.overview_output()["sections_request"].clone();
    fresh_request["selectors"] = json!([""]);
    let canonical_cut = f.fixture.cut().view.source.cut().clone();
    let runtime_path = crate::runtime::runtime_paths(f.fixture.root.path()).1;
    let runtime_before = fs::read(&runtime_path).unwrap();
    let release_review=crate::release::review_confirmation_json(f.fixture.roots(),&Fixture::bytes(&json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"release_review_confirmation_preparation",
        "generation_id":review["generation_id"],"project_id":"PROJECT","reviewer_reference":"expiry-release-reviewer",
        "statement":"Inspect the complete synthetic Release snapshot before expiry"
    }))).unwrap();
    let release_review = release_review.as_json();
    assert_eq!(
        release_review["review"]["observed_snapshot_root"],
        release_review["snapshot"]["snapshot_root"]
    );
    let release_input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "kind":"release_reconcile_preparation","operation_id":f.fixture.operation(),"actor_reference":"expiry-fixture-human",
        "review":release_review["review"],"observed_snapshots":[release_review["snapshot"]],
        "human_approval":{"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"human_release_approval",
            "project_id":"PROJECT","generation_id":review["generation_id"],"issuer_reference":"expiry-fixture-human",
            "release_basis_root":release_review["review"]["release_basis_root"],
            "observed_snapshot_root":release_review["review"]["observed_snapshot_root"],
            "review_confirmation_root":release_review["review_confirmation_root"],
            "statement":"Approve the exact synthetic fixture subject","source_reference":"fixture://expiry-human",
            "original_text":"Synthetic fixture approval only."}});
    let prepared_release = crate::release::reconcile_preparation_json(
        f.fixture.roots(),
        &Fixture::bytes(&release_input),
    )
    .unwrap();
    let prepared_release = prepared_release.as_json()["request"].clone();
    let expired_at = adapter_ended + max_age_ms + 1;
    loop {
        let now = crate::mutation::current_admission_time().unwrap();
        if now >= expired_at {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(
            (expired_at - now).min(1000),
        ));
    }
    let fresh = crate::context::execute(
        f.fixture.roots(),
        ContextRequestV1::from_json_v1(ContextActionV1::Section, &Fixture::bytes(&fresh_request))
            .unwrap(),
    )
    .unwrap();
    let fresh = fresh.as_json();
    let after = &fresh["sections"][0]["value"];
    assert_eq!(fresh["read_prefix"], before["read_prefix"]);
    assert!(fresh["evaluation_time_ms"].as_u64().unwrap() >= expired_at);
    assert_ne!(fresh["context_digest"], before["context_digest"]);
    assert_eq!(after["capsule"]["historical_accepted"], true);
    assert_eq!(after["attempt"], before["attempt"]);
    assert_eq!(
        after["approved_work_package"],
        before["approved_work_package"]
    );
    assert_eq!(after["evidence"]["evaluations"][0]["satisfied"], false);
    assert!(
        after["evidence"]["evaluations"][0]["obligations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|reason| reason == "evidence has expired at this evaluation time"))
    );
    assert_eq!(after["capsule"]["release_ready"], false);
    // Clock-only equality cannot waive fresh Evidence. Both prepare and the
    // unchanged writer reject, while the prior proposal retains its old pins.
    assert!(
        crate::release::reconcile_preparation_json(
            f.fixture.roots(),
            &Fixture::bytes(&release_input)
        )
        .is_err()
    );
    assert!(
        crate::release::mutation::execute(
            f.fixture.roots(),
            crate::release::mutation::ReleaseReconcileRequestV1::from_json_v1(&Fixture::bytes(
                &prepared_release
            ))
            .unwrap()
        )
        .is_err()
    );
    assert_eq!(context.handoff_output(), before);
    assert_eq!(
        context.sections_output(&digest, &[String::new()]).unwrap(),
        held_sections
    );
    assert_eq!(f.fixture.cut().view.source.cut(), &canonical_cut);
    assert_eq!(fs::read(runtime_path).unwrap(), runtime_before);
    assert_eq!((f.launches("native"), f.launches("adapter")), (1, 1));
}

#[test]
fn completed_evidence_survives_real_retirement_clone_and_requires_each_original() {
    use crate::test_support::planning;
    use crate::work_package_spec::live_candidate_contract::retire_current_attempt_segment;
    use keelume_engine::evidence::live::EvidenceCurrentV1;
    use std::os::unix::fs::MetadataExt;

    let f = ControlledFixture::new(false);
    let request = f.prepare("retired-run")["request_template"].clone();
    let first = f.execute(&request);
    let expected = f.observed(&request);
    assert_eq!(expected["phase"], "final");
    assert_eq!(expected["completion"], "known");
    assert_eq!(expected["pending"], false);
    let mut canonical = request.clone();
    canonical
        .as_object_mut()
        .unwrap()
        .remove("raw_output_directory");
    let key = keelume_engine::evidence::live_wire::VerificationRunRequestV1::from_value(
        canonical.clone(),
    )
    .unwrap()
    .operation_key();
    let query = |roots| {
        crate::planning::api::query_operation_json(roots, &Fixture::bytes(&canonical))
            .unwrap()
            .as_json()
            .clone()
    };
    let observation = |roots: &crate::OpenRequest| {
        let (_, view) =
            crate::read_view::acquisition::open_current_source(&roots.canonical_root).unwrap();
        view.initialized()
            .unwrap()
            .evidence
            .run(&key)
            .unwrap()
            .as_json()
            .unwrap()
    };

    // H drops the actual old segment while the public final remains in the
    // retained catalog. Its original receipt must remain Exact without raw.
    fs::remove_dir_all(f.execution.path().join("retired-run")).unwrap();
    let original_epoch = request["operation_epoch"].as_u64().unwrap();
    retire_current_attempt_segment(
        f.fixture.roots(),
        f.fixture.operation(),
        Some(original_epoch - 1),
    );
    assert_eq!(observation(&f.fixture.roots()), expected);
    let retained = query(f.fixture.roots());
    assert_eq!(retained["outcome"], "exact");
    assert_eq!(retained["receipt"], first["receipt"]);
    assert_eq!(f.execute(&request)["receipt"], first["receipt"]);
    assert!(!f.execution.path().join("retired-run").exists());
    assert_eq!((f.launches("native"), f.launches("adapter")), (1, 1));

    // The next real cleanup retires that catalog original. Complete current
    // facts survive; they cannot manufacture the now-retired final receipt.
    retire_current_attempt_segment(f.fixture.roots(), f.fixture.operation(), None);
    assert_eq!(observation(&f.fixture.roots()), expected);
    let retired = query(f.fixture.roots());
    assert_eq!(retired["outcome"], "operation_retired");
    assert!(retired["receipt"].is_null());
    let cut = f.fixture.cut();
    assert!(
        cut.store
            .lookup_current_operation_v2(&cut.view.source, &OperationAddress::Public(key.clone()),)
            .unwrap()
            .is_none(),
        "retired final remained a located original"
    );
    drop(cut);
    let error = run::execute(
        f.fixture.roots(),
        VerificationRunRequestV1::from_json_v1(&Fixture::bytes(&request)).unwrap(),
        &EvidenceRunCancellation::new(),
    )
    .unwrap_err();
    assert_eq!(error.code(), "operation_retired");
    assert_eq!((f.launches("native"), f.launches("adapter")), (1, 1));
    assert!(!f.execution.path().join("retired-run").exists());

    // A true Git handoff includes canonical originals, never host runtime or
    // the raw execution directory. --no-local prevents shared inode evidence.
    let root = f.fixture.root.path();
    assert_no_native_raw(&root.join(".keelume"));
    assert!(planning::git_text(root, &["ls-files", "--", ".keelume/.runtime"]).is_empty());
    planning::git(
        root,
        &[
            "add",
            "-A",
            "-f",
            "--",
            ".keelume/project.md",
            ".keelume/plans",
            ".keelume/work_packages",
            ".keelume/current-v3",
            ".keelume/content-v1",
            ".keelume/segments-v1",
        ],
    );
    planning::git(
        root,
        &["commit", "-qm", "Retain Evidence after actual cleanup"],
    );
    let clone_parent = tempfile::tempdir().unwrap();
    let clone = clone_parent.path().join("consumer");
    planning::git(
        root,
        &[
            "clone",
            "--no-local",
            "-q",
            root.to_str().unwrap(),
            clone.to_str().unwrap(),
        ],
    );
    for relative in ["", ".git", ".keelume"] {
        let old = fs::metadata(root.join(relative)).unwrap();
        let new = fs::metadata(clone.join(relative)).unwrap();
        assert_ne!((old.dev(), old.ino()), (new.dev(), new.ino()));
    }
    let clone_roots = crate::OpenRequest {
        canonical_root: clone.clone(),
        implementation_root: clone.clone(),
    };
    assert!(!clone.join(".keelume/.runtime").exists());
    assert_no_native_raw(&clone.join(".keelume"));
    assert_eq!(observation(&clone_roots), expected);
    let retired = query(clone_roots.clone());
    assert_eq!(retired["outcome"], "operation_retired");
    assert!(retired["receipt"].is_null());
    assert!(!clone.join(".keelume/.runtime").exists());

    // The request, manifest and each compact phase are independently needed.
    // Remove only synthetic clone content, open from scratch, then restore
    // the exact bytes before checking the next distinct input.
    let references = {
        let (_, view) = crate::read_view::acquisition::open_current_source(&clone).unwrap();
        let state = view.initialized().unwrap().evidence.owner_state().unwrap();
        let references = EvidenceCurrentV1::owner_content_references(&state).unwrap();
        assert_eq!(references.len(), 5);
        references
    };
    crate::project::status(clone_roots.clone()).unwrap();
    for reference in references {
        let chunk = clone
            .join(".keelume/content-v1")
            .join(&reference.digest().as_str()[7..])
            .join("00000000000000000000.raw");
        let original = fs::read(&chunk).unwrap();
        fs::remove_file(&chunk).unwrap();
        assert!(
            crate::project::status(clone_roots.clone()).is_err(),
            "missing necessary Evidence content was accepted: {}",
            reference.digest().as_str(),
        );
        fs::write(&chunk, original).unwrap();
        crate::project::status(clone_roots.clone()).unwrap();
    }
    assert_eq!(observation(&clone_roots), expected);
    assert_eq!((f.launches("native"), f.launches("adapter")), (1, 1));
    assert!(!f.execution.path().join("retired-run").exists());
    assert!(!clone.join(".keelume/.runtime").exists());
}

// Shared public request plumbing for the C/B/D journeys below. These helpers
// read actual owners and call public producers; none constructs an owner state,
// Approved, Evidence observation, Accepted event or PASS result.
// One existing public call per sample. Probes are optional: a surrounding
// observer keeps ownership and is never reset. No source is opened for metrics.
pub(crate) fn journey_app(
    root: &Path,
    phase: &str,
    input: Option<&Value>,
    call: impl FnOnce(&[u8]) -> Result<crate::AppOutput, crate::error::AppError>,
) -> Result<crate::AppOutput, crate::error::AppError> {
    journey_observe(root, phase, input, call, |output| {
        Some(serde_json::to_vec(output.as_json()).unwrap())
    })
}

pub(crate) fn journey_observe<T>(
    root: &Path,
    phase: &str,
    input: Option<&Value>,
    call: impl FnOnce(&[u8]) -> Result<T, crate::error::AppError>,
    encode: impl FnOnce(&T) -> Option<Vec<u8>>,
) -> Result<T, crate::error::AppError> {
    let bytes = input.map(Fixture::bytes);
    let io = keelume_store::fsops::StoreIoProbe::start(&root.join(".keelume/.runtime"));
    let artifacts = keelume_store::artifact::ArtifactDecodeProbe::start();
    let replay = keelume_store::replay::ReplayCostProbe::start();
    let started = std::time::Instant::now();
    let result = call(bytes.as_deref().unwrap_or_default());
    let app_call_ns = started.elapsed().as_nanos();
    let encoding = std::time::Instant::now();
    let wire = match &result {
        Ok(output) => encode(output),
        Err(error) => Some(serde_json::to_vec(error).unwrap()),
    };
    let encoding_ns = wire.as_ref().map(|_| encoding.elapsed().as_nanos());
    let endpoint_ns = started.elapsed().as_nanos();
    let store_io = io.as_ref().map(|probe| probe.snapshot());
    let artifact_decode = artifacts.as_ref().map(|probe| probe.snapshot());
    let store_replay = replay.as_ref().map(|probe| probe.snapshot());
    drop((io, artifacts, replay));
    // Inspection, dimensions and emission are outside every timing interval.
    let output = wire
        .as_ref()
        .map(|wire| serde_json::from_slice::<Value>(wire).unwrap());
    let null = Value::Null;
    let output = output.as_ref().unwrap_or(&null);
    let input = input.unwrap_or(&null);
    eprintln!(
        "NG006_PUBLIC_COST {}",
        json!({
            "fixture_root":root,"phase":phase,"surface":"app",
            "operation_id":input.get("operation_id")
                .or_else(|| input.pointer("/review_intent/operation_id"))
                .or_else(|| input.pointer("/request/operation_id")),
            "attempt_id":input.get("attempt_id").or_else(|| input.pointer("/request/attempt_id")),
            "finding_id":input.get("finding_id").or_else(|| input.pointer("/selection/finding_id")),
            "verdict":input.get("verdict").or_else(|| input.pointer("/review_intent/verdict")),
            "selection_mode":input.pointer("/selection/mode"),
            "intent_action_kind":input.pointer("/selection/change_intent/action/kind"),
            "action_kind":input.get("action").and_then(|action| action.as_str()
                .or_else(|| action.get("kind").and_then(Value::as_str))),
            "read_prefix":output.get("read_prefix").or_else(|| output.pointer("/reading_binding/read_prefix")),
            "request_bytes":bytes.as_ref().map(Vec::len),
            "output_bytes":wire.as_ref().map(Vec::len),
            "success":result.is_ok(),"error_code":result.as_ref().err().map(|error|error.code()),
            "outcome":output.get("outcome"),"publication":output.get("publication"),
            "committed_publication":output.pointer("/committed/publication"),
            "proposal_status":output.get("proposal_status"),"proof_status":output.get("proof_status"),
            "review_proposal_present":output.get("review_proposal").map(|value|!value.is_null()),
            "gaps":output.get("gaps").and_then(Value::as_array).map(Vec::len),
            "dimensions":{"applicable_findings":output.get("applicable_findings").and_then(Value::as_array).map(Vec::len),
                "required_pass_findings":output.get("required_pass_finding_ids").and_then(Value::as_array).map(Vec::len),
                "output_records":output.get("records").and_then(Value::as_array).map(Vec::len),
                "change_index":output.get("change_index").and_then(Value::as_array).map(Vec::len),
                "participants":output.pointer("/facts/record/participant_basis/participants").and_then(Value::as_array).map(Vec::len),
                "changed_paths":output.pointer("/facts/record/candidate/changed_paths").and_then(Value::as_array).map(Vec::len)},
            "app_call_ns":app_call_ns,"encoding_ns":encoding_ns,"endpoint_ns":endpoint_ns,
            "store_io":store_io,"artifact_decode":artifact_decode,"store_replay":store_replay,
            "scope":"One existing call including decoder, internal open/acquisition/final guard and any durability/publication. Complete App result/error encoding is inside endpoint_ns. Do not add nested intervals. Fixture construction, request authoring/encoding, assertions, inspection and emission are outside. Held phases have no fresh open; initial/refresh opaque results have no wire until the separately observed existing held output.",
            "limitations":"One instrumented fixture sample, no RF comparison/PASS, noise, p95 or RSS. Probe null means unavailable, never zero. Counters are same-thread Store observations, not physical I/O or all hashes. Engine/Git CPU, hash phases and waiting split remain unknown; calls spanning native barriers include their real wait. No CLI or other-thread cost is inferred. Runner binds actual source/build/toolchain.",
            "authority":false
        })
    );
    result
}

pub(crate) fn journey_scenario(root: &Path, scenario: &str, dimensions: Value) {
    eprintln!(
        "NG006_JOURNEY {}",
        json!({
            "fixture_root":root,"scenario":scenario,"dimensions":dimensions,
            "scope":"Existing fixture only; dimensions use already-held values, not an extra acquisition.",
            "finding_state_bytes":null,"tail_bytes":null,"cpu_ns":null,"wait_ns":null,
            "limitations":"Unobserved dimensions remain unknown. These samples do not establish AC08 comparison PASS.",
            "authority":false
        })
    );
}

fn journey_run(f: &ControlledFixture, phase: &str, request: &Value) -> Value {
    journey_app(f.fixture.root.path(), phase, Some(request), |bytes| {
        run::execute(
            f.fixture.roots(),
            VerificationRunRequestV1::from_json_v1(bytes)?,
            &EvidenceRunCancellation::new(),
        )
    })
    .unwrap()
    .as_json()
    .clone()
}

fn journey_expected(
    cut: &crate::planning::service::CurrentPlanSourceV2,
) -> keelume_engine::attempt::live::AttemptCurrentCutV1 {
    keelume_engine::attempt::live::AttemptCurrentCutV1::from_roots(
        cut.view.source.profile(),
        cut.view.source.cut().last_sequence,
        cut.view.source.cut().last_digest.clone().unwrap(),
        &cut.view.initialized().unwrap().roots(),
    )
    .unwrap()
}

fn journey_mutate(fixture: &Fixture, action: &str, input: &Value) -> Value {
    journey_app(
        fixture.root.path(),
        &format!("attempt.{action}"),
        Some(input),
        |bytes| crate::attempt::mutation::execute_current_json(fixture.roots(), action, bytes),
    )
    .unwrap()
    .as_json()
    .clone()
}

fn journey_record(fixture: &Fixture, attempt: &AttemptId) -> Value {
    let cut = fixture.cut();
    let request = json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"project_id":"PROJECT",
        "generation_id":cut.store.generation_id(),"attempt_id":attempt,
    });
    journey_app(
        fixture.root.path(),
        "attempt.current",
        Some(&request),
        |bytes| crate::query::current_owner_json(fixture.roots(), "attempt", bytes),
    )
    .unwrap()
    .as_json()["facts"]["record"]
        .clone()
}

// Acquire the same real originals used by the public D Start producer. The
// wrapper is constructed only by Finding and compared whole against ordinary
// target facts; no JSON is decoded into authority or supplied to the mutation.
fn journey_d_findings(fixture: &Fixture, predecessor: &AttemptId) -> Value {
    let mut cut = fixture.cut();
    let owners = cut.view.initialized().unwrap().clone();
    let previous = owners.attempt.record(predecessor).unwrap();
    let ordinary = crate::attempt::current::qualified_facts(
        &cut.store,
        &mut cut.view,
        &owners,
        previous.work_package_id(),
        None,
    )
    .unwrap();
    let locator = previous.effective_work_package_approval_original();
    let before = cut
        .view
        .acquire_historical_work_package_approval_original(
            &cut.store,
            locator.provenance(),
            locator.approval_coordinate(),
            locator.source_cut(),
        )
        .unwrap();
    let ancestry = owners
        .work_package
        .approved_ancestry_originals(&before, &ordinary.original)
        .unwrap()
        .unwrap();
    let produced = owners
        .finding
        .accepted_successor_start_facts(
            cut.view.source.profile(),
            &journey_expected(&cut),
            &owners.planning,
            &ordinary.qualified,
            &ordinary.original,
            &owners.attempt,
            previous,
            &before,
            &ancestry,
        )
        .unwrap();
    assert_eq!(json!(produced.findings()), json!(ordinary.findings));
    json!(produced.findings())
}

fn journey_d_start(fixture: &Fixture, attempt: &AttemptId, predecessor: &AttemptId) -> Value {
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let previous = owners.attempt.record(predecessor).unwrap();
    assert_eq!(
        owners
            .attempt
            .current_for_work_package(previous.work_package_id())
            .unwrap()
            .id(),
        predecessor
    );
    assert_eq!(previous.state(), keelume_model::AttemptState::Accepted);
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, previous.work_package_id())
        .unwrap()
        .unwrap();
    json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"action":"start",
        "operation_epoch":owners.bootstrap.operation_epoch(),"project_id":"PROJECT","generation_id":cut.store.generation_id(),
        "operation_id":fixture.operation(),"attempt_id":attempt,"actor_reference":"successor-worker","implementer_reference":"successor-worker",
        "work_package_spec_ref":qualified.approved_ref(),"expected":journey_expected(&cut),"workspace_binding":cut.authority.binding(),
        "expected_delivery_base":previous.original_delivery_base(),"continue_from":null,
        "implementation_successor_from":{"predecessor_id":previous.id(),"predecessor_record_root":previous.root()},
        "statement":"Start the explicitly authorized implementation successor on the original base"})
}

fn journey_work_package_blocker(fixture: &Fixture, id: &str) {
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let work_package = crate::test_support::review::work_package_id(0);
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, &work_package)
        .unwrap()
        .unwrap();
    let input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "project_id":"PROJECT","generation_id":cut.store.generation_id(),
        "operation_id":fixture.operation(),"operation_epoch":owners.bootstrap.operation_epoch(),
        "actor_reference":"human-work_package-observer","work_package_id":work_package,"finding_id":id,
        "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
        "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
        "work_package_qualification_root":qualified.qualification_root(),
        "origin":null,"origin_role":"human","category":"current_ac_blocker","acceptance_ids":["AC-1"],
        "source_reference":"fixture://d-exact-corrective-link",
        "source_excerpt":"The successor must repair this unchanged AC through its exact Approved corrective WorkPackage.",
        "source_digest":null,"summary":"Block the unlinked successor while preserving the complete applicable Finding set"});
    let intent = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "kind":"finding_record_preparation","operation_id":input["operation_id"],"actor_reference":input["actor_reference"],
        "subject":{"mode":"work_package","work_package_spec_ref":qualified.approved_ref()},
        "finding_id":id,"origin_role":"human","category":input["category"],"acceptance_ids":input["acceptance_ids"],
        "source_reference":input["source_reference"],"source_excerpt":input["source_excerpt"],
        "source_digest":input["source_digest"],"summary":input["summary"]});
    drop(cut);
    let prepared =
        crate::finding::api::record_prepare_json(fixture.roots(), &Fixture::bytes(&intent))
            .unwrap();
    assert_eq!(prepared.as_json()["request"], input);
    assert!(prepared.as_json()["request"]["origin"].is_null());
    crate::finding::api::record_current_json(
        fixture.roots(),
        &Fixture::bytes(&prepared.as_json()["request"]),
    )
    .unwrap();
}

fn journey_link_blocker(fixture: &Fixture, id: &str) -> Value {
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let work_package = crate::test_support::review::work_package_id(0);
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, &work_package)
        .unwrap()
        .unwrap();
    let input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "project_id":"PROJECT","generation_id":cut.store.generation_id(),
        "operation_id":fixture.operation(),"operation_epoch":owners.bootstrap.operation_epoch(),
        "actor_reference":"human-work_package-observer","work_package_id":work_package,"finding_id":id,
        "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
        "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
        "expected_record_root":owners.finding.version_root(&keelume_model::FindingId::new(id).unwrap()).unwrap(),
        "work_package_qualification_root":qualified.qualification_root(),
        "action":{"kind":"link_work_package","work_package_spec_ref":qualified.approved_ref()},
        "note":"Link the actual current Approved successor.","confirmation":null});
    drop(cut);
    crate::finding::api::execute(
        fixture.roots(),
        crate::finding::api::FindingRequestV1::from_json_v1(
            crate::finding::api::FindingActionV1::LinkCorrective,
            &Fixture::bytes(&input),
        )
        .unwrap(),
    )
    .unwrap();
    input
}

fn journey_start(
    fixture: &Fixture,
    attempt: &AttemptId,
    actor: &str,
    aborted: Option<&AttemptId>,
) -> Value {
    journey_start_for_work_package(fixture, attempt, actor, 0, aborted)
}

fn journey_start_for_work_package(
    fixture: &Fixture,
    attempt: &AttemptId,
    actor: &str,
    work_package_index: usize,
    aborted: Option<&AttemptId>,
) -> Value {
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let qualified = owners
        .work_package
        .qualified_approval(
            &owners.planning,
            &crate::test_support::review::work_package_id(work_package_index),
        )
        .unwrap()
        .unwrap();
    let previous = aborted.map(|id| owners.attempt.record(id).unwrap());
    json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"action":"start",
        "project_id":"PROJECT","generation_id":cut.store.generation_id(),
        "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":fixture.operation(),
        "attempt_id":attempt,"actor_reference":actor,"implementer_reference":actor,
        "work_package_spec_ref":qualified.approved_ref(),"expected":journey_expected(&cut),
        "workspace_binding":cut.authority.binding(),
        "expected_delivery_base":previous.map(|r| json!(r.original_delivery_base()))
            .unwrap_or_else(|| json!(cut.authority.binding().base_commit)),
        "continue_from":previous.map(|r| json!({"predecessor_id":r.id(),"predecessor_record_root":r.root()})),
        "implementation_successor_from":null,
        "statement":"Implement the real cumulative fixture within its current approved contract"})
}

fn journey_progress(fixture: &Fixture, attempt: &AttemptId, actor: &str, action: &str) -> Value {
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let record = owners.attempt.record(attempt).unwrap();
    let mut request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "action":action,"project_id":"PROJECT","generation_id":cut.store.generation_id(),
        "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":fixture.operation(),
        "attempt_id":attempt,"actor_reference":actor,"expected":journey_expected(&cut),
        "expected_record_root":record.root(),"expected_binding_root":record.binding_root(),
        "workspace_binding":cut.authority.binding()});
    if action == "checkpoint" {
        request["summary"] =
            json!("Retain the complete cumulative work and actual unresolved evidence");
        request["unfinished_responsibilities"] =
            json!(["Complete current independent review and Release"]);
        request["evidence_limits"] =
            json!(["A checkpoint neither transfers an old run nor creates acceptance"]);
        request["contributions"] = json!([{"declared_reference":"journey-contributor","role":"contributor",
            "source_operation_epoch":request["operation_epoch"],"source_operation_id":request["operation_id"],
            "target":{"kind":"attempt","attempt_id":attempt}}]);
    } else {
        request["statement"] =
            json!("Submit the complete original-base candidate for a new decision");
    }
    request
}

fn journey_resume(fixture: &Fixture, attempt: &AttemptId, actor: &str) -> Value {
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let record = owners.attempt.record(attempt).unwrap();
    json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"action":"resume",
        "project_id":"PROJECT","generation_id":cut.store.generation_id(),
        "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":fixture.operation(),
        "attempt_id":attempt,"actor_reference":actor,"expected":journey_expected(&cut),
        "expected_record_root":record.root(),"expected_binding_root":record.binding_root(),
        "expected_review_root":record.as_json()["active_review"]["root"],
        "statement":"Resume this exact requested correction without discarding earlier evidence"})
}

fn journey_handoff(
    fixture: &Fixture,
    attempt: &AttemptId,
    verdict: &str,
    findings: Value,
    manifest: Option<&str>,
) -> Value {
    let cut = fixture.cut();
    let generation = cut.store.generation_id().clone();
    let before = cut.view.source.cut().clone();
    let record = cut.view.initialized().unwrap().attempt.record(attempt);
    eprintln!(
        "NG006_HANDOFF_INPUT {}",
        json!({
            "attempt_id":attempt,"cut":&before,
            "tail_events":cut.view.source.tail().len(),
            "tail_body_bytes":null,
            "record_root":record.map(|record| record.root()),
            "record_state":record.map(|record| record.state()),
            "record_serialized_bytes":null,
            "contribution_step_count":null,
            "participant_count":record.map(|record| record.participant_basis().participants().len()),
            "lineage_attempt_count":record.map(|record| record.lineage_attempt_ids().len()),
            "allowed_path_count":record.map(|record| record.allowed_paths().len())
        })
    );
    drop(cut);
    let request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "kind":"implementation","generation_id":generation,"project_id":"PROJECT",
        "attempt_id":attempt,"reviewer_reference":"implementation-reviewer",
        "review_intent":{"operation_id":fixture.operation(),"verdict":verdict,
            "findings":findings,"statement":"Review the actual public journey and these explicit judgments",
            "evidence_manifest_path":manifest}});
    let output = journey_app(
        fixture.root.path(),
        "review.handoff",
        Some(&request),
        |bytes| {
            let typed = crate::context::ContextRequestV1::from_json_v1(
                crate::context::ContextActionV1::ReviewHandoff,
                bytes,
            )?;
            crate::context::execute(fixture.roots(), typed)
        },
    )
    .unwrap()
    .as_json()
    .clone();
    assert_eq!(fixture.cut().view.source.cut(), &before);
    assert_eq!(output["kind"], "implementation_review_handoff");
    assert_eq!(output["write_authorized"], false);
    output
}

fn journey_nonblocking(fixture: &Fixture, attempt: &AttemptId, id: &str) {
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let record = owners.attempt.record(attempt).unwrap();
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, record.work_package_id())
        .unwrap()
        .unwrap();
    let input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "project_id":"PROJECT","generation_id":cut.store.generation_id(),
        "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":fixture.operation(),
        "actor_reference":"implementation-reviewer","work_package_id":record.work_package_id(),"finding_id":id,
        "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
        "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
        "work_package_qualification_root":qualified.qualification_root(),
        "origin":{"attempt_id":attempt,"attempt_record_root":record.root(),
            "binding_root":record.binding_root(),"candidate_root":record.candidate_root()},
        "origin_role":"reviewer","category":"optimization","acceptance_ids":[],
        "source_reference":"fixture://complete-journey-review",
        "source_excerpt":"Review the retained candidate and the next actual verification after the correction.",
        "source_digest":null,"summary":"Retain the bounded reviewer concern without inventing a blocker"});
    drop(cut);
    journey_app(
        fixture.root.path(),
        "finding.record",
        Some(&input),
        |bytes| crate::finding::api::record_current_json(fixture.roots(), bytes),
    )
    .unwrap();
}

fn journey_resolve_request(fixture: &Fixture, attempt: &AttemptId, id: &str) -> Value {
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let record = owners.attempt.record(attempt).unwrap();
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, record.work_package_id())
        .unwrap()
        .unwrap();
    json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "project_id":"PROJECT","generation_id":cut.store.generation_id(),
        "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":fixture.operation(),
        "actor_reference":"implementation-reviewer","work_package_id":record.work_package_id(),"finding_id":id,
        "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
        "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
        "expected_record_root":owners.finding.version_root(&keelume_model::FindingId::new(id).unwrap()).unwrap(),
        "work_package_qualification_root":qualified.qualification_root(),
        "action":{"kind":"resolve_accepted","attempt_id":attempt},
        "note":"Resolve only this current Accepted review's exact version and disposition","confirmation":null})
}

fn journey_resolve(fixture: &Fixture, attempt: &AttemptId, id: &str) -> Value {
    let reading = journey_resolve_reading(fixture, attempt, id, true);
    assert_eq!(reading["proof_status"]["status"], "available");
    assert_eq!(reading["proposal_status"]["status"], "prepared");
    let input = reading["change_proposal"].clone();
    let output = journey_app(
        fixture.root.path(),
        "finding.resolve",
        Some(&input),
        |bytes| {
            let typed = crate::finding::api::FindingRequestV1::from_json_v1(
                crate::finding::api::FindingActionV1::Resolve,
                bytes,
            )?;
            crate::finding::api::execute(fixture.roots(), typed)
        },
    )
    .unwrap()
    .as_json()
    .clone();
    let before = fixture.cut().view.source.cut().clone();
    let recovered = journey_app(
        fixture.root.path(),
        "operation.query.resolve",
        Some(&input),
        |bytes| crate::planning::api::query_operation_json(fixture.roots(), bytes),
    )
    .unwrap();
    assert_eq!(recovered.as_json()["outcome"], "exact");
    assert_eq!(recovered.as_json()["receipt"], output["receipt"]);
    assert_eq!(fixture.cut().view.source.cut(), &before);
    input
}

fn journey_evidence(f: &ControlledFixture, attempt: &AttemptId, actor: &str, name: &str) -> Value {
    let request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "kind":"evidence_run_preparation","actor_reference":actor,"attempt_id":attempt,
        "operation_id":f.fixture.operation(),"manifest_path":"fixtures/manifest.json",
        "selected_verification_ids":["V-A","V-B"],"raw_output_directory":f.execution.path().join(name)});
    journey_app(
        f.fixture.root.path(),
        &format!("evidence.prepare.{name}"),
        Some(&request),
        |bytes| run::prepare(f.fixture.roots(), bytes),
    )
    .unwrap()
    .as_json()
    .clone()
}

fn journey_release(fixture: &Fixture) -> Value {
    journey_app(fixture.root.path(), "release.snapshot", None, |_| {
        crate::release::read(fixture.roots(), crate::release::ReleaseReadV1::Snapshot)
    })
    .unwrap()
    .as_json()
    .clone()
}

fn journey_reconcile(fixture: &Fixture) -> Value {
    let generation = fixture.cut().store.generation_id().clone();
    let request = json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"release_review_confirmation_preparation",
        "generation_id":generation,"project_id":"PROJECT","reviewer_reference":"release-reviewer",
        "statement":"Review the complete current lineage and its actual evidence"
    });
    let proposal = journey_app(
        fixture.root.path(),
        "release.review-confirmation",
        Some(&request),
        |bytes| crate::release::review_confirmation_json(fixture.roots(), bytes),
    )
    .unwrap()
    .as_json()
    .clone();
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"kind":"release_reconcile",
        "generation_id":generation,"project_id":"PROJECT","operation_epoch":owners.bootstrap.operation_epoch(),
        "operation_id":fixture.operation(),"actor_reference":"fixture-human",
        "expected":{"sequence":cut.view.source.cut().last_sequence,"event_digest":cut.view.source.cut().last_digest,
            "owner_roots":owners.roots()},
        "release_basis_root":proposal["review"]["release_basis_root"],"review":proposal["review"],
        "observed_snapshots":[proposal["snapshot"]],
        "human_approval":{"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"human_release_approval",
            "project_id":"PROJECT","generation_id":generation,"issuer_reference":"fixture-human",
            "release_basis_root":proposal["review"]["release_basis_root"],
            "observed_snapshot_root":proposal["review"]["observed_snapshot_root"],
            "review_confirmation_root":proposal["review_confirmation_root"],
            "statement":"Approve this exact synthetic Release","source_reference":"fixture://journey-release",
            "original_text":"Approve this synthetic Release's current basis and exact independent review."}});
    drop(cut);
    journey_app(
        fixture.root.path(),
        "release.reconcile",
        Some(&input),
        |bytes| {
            let typed = crate::release::mutation::ReleaseReconcileRequestV1::from_json_v1(bytes)?;
            crate::release::mutation::execute(fixture.roots(), typed)
        },
    )
    .unwrap();
    input
}

/// The caller has already obtained public retirement/cleanup. This helper
/// commits only the canonical product material and makes a distinct Git clone.
pub(crate) fn journey_clone_retired(root: &Path) -> tempfile::TempDir {
    use crate::test_support::planning;
    let started = std::time::Instant::now();
    planning::git(
        root,
        &[
            "add",
            "-A",
            "-f",
            "--",
            ".keelume/project.md",
            ".keelume/plans",
            ".keelume/work_packages",
            ".keelume/current-v3",
            ".keelume/content-v1",
            ".keelume/segments-v1",
        ],
    );
    planning::git(
        root,
        &[
            "commit",
            "-qm",
            "Transfer the actually retained canonical product",
        ],
    );
    let clone = tempfile::tempdir().unwrap();
    planning::git(
        root,
        &[
            "clone",
            "--no-local",
            "-q",
            root.to_str().unwrap(),
            clone.path().to_str().unwrap(),
        ],
    );
    let transfer_ns = started.elapsed().as_nanos();
    assert!(!clone.path().join(".keelume/.runtime").exists());
    eprintln!(
        "NG006_FIXTURE_TRANSFER {}",
        json!({
            "source_fixture_root":root,"fixture_root":clone.path(),"transfer_ns":transfer_ns,
            "scope":"Existing Git add/commit, temporary destination and actual --no-local clone. Fixture transfer, not an App/CLI endpoint; never add to nested endpoint samples.",
            "authority":false
        })
    );
    clone
}

pub(crate) fn journey_human_change(fixture: &Fixture, id: &str, kind: &str) -> (Value, Value) {
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let finding_id = keelume_model::FindingId::new(id).unwrap();
    let current = owners.finding.current_finding_json(&finding_id).unwrap();
    let version = owners.finding.version_root(&finding_id).unwrap();
    let route = format!("finding_{kind}");
    let input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "project_id":"PROJECT","generation_id":cut.store.generation_id(),
        "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":fixture.operation(),
        "actor_reference":"human-courier","work_package_id":current["record"]["request"]["work_package_id"],
        "finding_id":id,"expected_planning_root":owners.planning.root(),
        "expected_work_package_root":owners.work_package.root(),"expected_attempt_root":owners.attempt.root(),
        "expected_finding_root":owners.finding.root(),"expected_record_root":version,
        "work_package_qualification_root":null,"action":{"kind":kind},
        "note":format!("Human decision for {kind}, without claiming the issue is fixed"),
        "confirmation":{"project_id":"PROJECT","generation_id":cut.store.generation_id(),
            "finding_id":id,"human_reference":"fixture-human","finding_record_root":version,
            "action":route,"target_plan_ref":null,
            "statement":format!("Authorize {kind} for this exact version"),
            "source_reference":format!("fixture://journey/{kind}"),
            "original_text":format!("Human original: apply {kind} to this exact Finding version.")}});
    drop(cut);
    let action = if kind == "close_by_human" {
        crate::finding::api::FindingActionV1::CloseByHuman
    } else {
        crate::finding::api::FindingActionV1::ReopenByHuman
    };
    let output = journey_app(
        fixture.root.path(),
        &format!("finding.{kind}"),
        Some(&input),
        |bytes| {
            let typed = crate::finding::api::FindingRequestV1::from_json_v1(action, bytes)?;
            crate::finding::api::execute(fixture.roots(), typed)
        },
    )
    .unwrap()
    .as_json()
    .clone();
    (input, output)
}

fn journey_saved_original(value: &Value) -> Option<&Value> {
    if value["proposal"]["schema_version"] == 2 && value["authority_originals"].is_object() {
        return Some(&value["authority_originals"]);
    }
    match value {
        Value::Object(rows) => rows.values().find_map(journey_saved_original),
        Value::Array(rows) => rows.iter().find_map(journey_saved_original),
        _ => None,
    }
}

#[test]
fn four_public_c_entries_reach_fresh_review_resolve_and_release() {
    use crate::test_support::planning;
    use keelume_model::AttemptState;
    for basis in ["mechanical_scope_only", "direct_reviewed_method"] {
        for dirty in [false, true] {
            // Four mandated inputs, four completed journeys. Negative requests
            // share each legal setup instead of constructing a fault matrix.
            let mut f = ControlledFixture::unsubmitted_contract("// corrected\n", 3, 1, 1);
            journey_scenario(
                f.fixture.root.path(),
                "C",
                json!({"basis":basis,"dirty":dirty,"work_package_count":1}),
            );
            let start = journey_start(&f.fixture, &f.attempt, "worker", None);
            journey_mutate(&f.fixture, "start", &start);
            journey_mutate(
                &f.fixture,
                "checkpoint",
                &journey_progress(&f.fixture, &f.attempt, "worker", "checkpoint"),
            );
            let original = journey_record(&f.fixture, &f.attempt);
            fs::write(
                f.fixture.root.path().join("src/work_package-0.rs"),
                b"// implemented\n",
            )
            .unwrap();
            if !dirty {
                planning::git(
                    f.fixture.root.path(),
                    &["add", "--", "src/work_package-0.rs"],
                );
                planning::git(
                    f.fixture.root.path(),
                    &["commit", "-qm", "Preserve real work before clean Continue"],
                );
            }
            if basis == "direct_reviewed_method" {
                crate::work_package_spec::live_candidate_contract::approve_reviewed_method_successor(
                    &f.fixture,
                    "C consumer method",
                );
            } else {
                let mut draft = f.fixture.next_work_package(false);
                draft["candidate"]["allowed_paths"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!("tests/c-extra.rs"));
                f.fixture.work_package("save", &draft).unwrap();
                f.fixture
                    .work_package("freeze", &f.fixture.next_work_package(true))
                    .unwrap();
                f.fixture.pass_work_package_reviews_for(
                    &crate::test_support::review::work_package_id(0),
                );
                let approval = f.fixture.work_package_approval(
                    "human-work_package-owner",
                    f.fixture.human_work_package_decision(
                        "human-work_package-owner",
                        "direct",
                        Value::Null,
                    ),
                );
                if let Err(error) = f.fixture.work_package("approve", &approval) {
                    let failure = json!(error);
                    assert_eq!(failure["committed"]["publication"], "recovery_required");
                    assert_eq!(
                        crate::planning::api::query_operation_json(
                            f.fixture.roots(),
                            &Fixture::bytes(&approval),
                        )
                        .unwrap()
                        .as_json()["receipt"],
                        failure["committed"]["receipt"]
                    );
                }
            }
            let prepare_continue = || {
                let cut = f.fixture.cut();
                let owners = cut.view.initialized().unwrap();
                let request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,
                    "project_id":"PROJECT","generation_id":cut.store.generation_id(),
                    "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":f.fixture.operation(),
                    "attempt_id":f.attempt,"actor_reference":"worker",
                    "target_work_package_spec_ref":owners.work_package.latest(&crate::test_support::review::work_package_id(0)).unwrap().reference(),
                    "statement":"Continue the public producer's exact approved relation"});
                drop(cut);
                journey_app(
                    f.fixture.root.path(),
                    "continue.prepare",
                    Some(&request),
                    |bytes| {
                        crate::attempt::mutation::continuation_prepare(f.fixture.roots(), bytes)
                    },
                )
            };
            let mut saved_original = None;
            let mut saved_request = None;
            if dirty {
                assert!(
                    prepare_continue().is_err(),
                    "dirty Continue must first preserve actual bytes"
                );
                let cut = f.fixture.cut();
                let owners = cut.view.initialized().unwrap();
                let input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,
                    "project_id":"PROJECT","generation_id":cut.store.generation_id(),
                    "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":f.fixture.operation(),
                    "attempt_id":f.attempt,"actor_reference":"worker",
                    "target_work_package_spec_ref":owners.work_package.latest(&crate::test_support::review::work_package_id(0)).unwrap().reference(),
                    "paths":["src/work_package-0.rs"],"metadata":{
                        "author":{"name":"C fixture","email":"c@example.invalid","seconds_since_epoch":1700000000,"utc_offset_minutes":0},
                        "committer":{"name":"C fixture","email":"c@example.invalid","seconds_since_epoch":1700000000,"utc_offset_minutes":0},
                        "message":"Save observed original-scope work","intent_digest":{"kind":"intent_digest"}}});
                drop(cut);
                let prepared = journey_app(
                    f.fixture.root.path(),
                    "save.prepare",
                    Some(&input),
                    |bytes| crate::attempt::mutation::save_prepare(f.fixture.roots(), bytes),
                )
                .unwrap();
                assert_eq!(prepared.as_json()["schema_version"], 1);
                let mut save = prepared.as_json()["save_input"].clone();
                assert_eq!(save["request"]["schema_version"], 3);
                assert_eq!(save["request"]["proposal"]["schema_version"], 2);
                assert_eq!(save["request"]["proposal"]["basis"]["kind"], basis);
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis() as u64;
                let auth = &mut save["request"]["save_authorization"];
                auth["original_text"] = json!("Save these observed original-scope bytes only.");
                auth["source_locator"] = json!("fixture://c-save");
                auth["issuer_reference"] = json!("human");
                auth["restrictions"]["original_text"] =
                    json!("No editing, expanded scope or ordinary writing rights.");
                auth["valid_from_ms"] = json!(now - 1000);
                auth["expires_at_ms"] = json!(now + 300000);
                let guard_dir = tempfile::tempdir().unwrap();
                let guard = guard_dir.path().join("prohibitions.json");
                fs::write(&guard, b"[]").unwrap();
                save["prohibition_sources"] = json!([guard]);
                let before = f.fixture.cut().view.source.cut().clone();
                for field in ["old_request", "wrong_basis"] {
                    let mut wrong = save.clone();
                    if field == "old_request" {
                        wrong["request"]["schema_version"] = json!(2);
                    } else {
                        wrong["request"]["proposal"]["basis"]["kind"] =
                            json!(if basis == "direct_reviewed_method" {
                                "mechanical_scope_only"
                            } else {
                                "direct_reviewed_method"
                            });
                    }
                    assert!(
                        crate::attempt::mutation::execute_current_json(
                            f.fixture.roots(),
                            "save",
                            &Fixture::bytes(&wrong),
                        )
                        .is_err(),
                        "{field}"
                    );
                }
                assert_eq!(f.fixture.cut().view.source.cut(), &before);
                journey_mutate(&f.fixture, "save", &save);
                assert!(
                    crate::runtime::acquire_snapshot(&f.fixture.roots())
                        .unwrap()
                        .lease
                        .is_none(),
                    "Save is preservation, not an ordinary write permit"
                );
                let cut = f.fixture.cut();
                let (state, contents) = cut
                    .view
                    .initialized()
                    .unwrap()
                    .attempt
                    .owner_state_with_contents()
                    .unwrap();
                assert_eq!(state.payload.as_value()["pending_saves"], json!([]));
                let saved = contents
                    .iter()
                    .find_map(|c| journey_saved_original(c.payload().as_value()))
                    .unwrap()
                    .clone();
                assert_eq!(saved["successor"]["basis"]["kind"], basis);
                assert!(saved["before"]["receipt"].is_object());
                assert!(saved["target"]["receipt"].is_object());
                saved_original = Some(saved);
                saved_request = Some(save["request"].clone());
            }
            let continued = prepare_continue().unwrap().as_json()["request"].clone();
            assert_eq!(continued["schema_version"], 3);
            let before = f.fixture.cut().view.source.cut().clone();
            let mut old = continued.clone();
            old["schema_version"] = json!(2);
            assert!(
                crate::attempt::mutation::execute_current_json(
                    f.fixture.roots(),
                    "continue",
                    &Fixture::bytes(&old),
                )
                .is_err()
            );
            assert_eq!(f.fixture.cut().view.source.cut(), &before);
            journey_mutate(&f.fixture, "continue", &continued);

            let cut = f.fixture.cut();
            let active_input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                "generation_id":cut.store.generation_id(),"project_id":"PROJECT","actor_reference":"worker",
                "attempt_id":f.attempt,"mode":"active","role":"implementer"});
            let before_navigation = cut.view.source.cut().clone();
            drop(cut);
            let active = crate::context::execute(
                f.fixture.roots(),
                crate::context::ContextRequestV1::from_json_v1(
                    crate::context::ContextActionV1::ExecutionHandoff,
                    &Fixture::bytes(&active_input),
                )
                .unwrap(),
            )
            .unwrap();
            let navigation = &active.as_json()["finding_navigation"];
            assert_eq!(navigation["reading"], "fresh_on_follow");
            assert_eq!(navigation["included_in_execution_context"], false);
            assert_eq!(
                crate::finding::api::query_current_json(
                    f.fixture.roots(),
                    &Fixture::bytes(&navigation["request"])
                )
                .unwrap()
                .as_json()["records"],
                json!([])
            );
            let issue_navigation = &active.as_json()["issue_navigation"];
            assert_eq!(issue_navigation["reading"], "fresh_on_follow");
            assert_eq!(issue_navigation["included_in_execution_context"], false);
            let issue_read = crate::planning::api::PlanningRequestV1::from_json_v1(
                crate::planning::api::PlanningActionV1::IssueList,
                &Fixture::bytes(&issue_navigation["read_request"]),
            )
            .unwrap();
            let runtime_before_issue_read =
                fs::read(crate::runtime::runtime_paths(f.fixture.root.path()).1).unwrap();
            let issues = crate::planning::api::execute(f.fixture.roots(), issue_read).unwrap();
            assert_eq!(issues.as_json()["write_authorized"], false);
            assert_eq!(issues.as_json()["facts"]["result"]["items"], json!([]));
            let mut overview_input = active_input.clone();
            overview_input["projection"] = json!("overview");
            let overview = crate::context::execute(
                f.fixture.roots(),
                crate::context::ContextRequestV1::from_json_v1(
                    crate::context::ContextActionV1::Section,
                    &Fixture::bytes(&overview_input),
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(overview.as_json()["issue_navigation"], *issue_navigation);
            assert_eq!(
                overview.as_json()["context_digest"],
                active.as_json()["context_digest"]
            );
            assert_eq!(
                fs::read(crate::runtime::runtime_paths(f.fixture.root.path()).1).unwrap(),
                runtime_before_issue_read
            );
            assert_eq!(f.fixture.cut().view.source.cut(), &before_navigation);

            let continued_record = journey_record(&f.fixture, &f.attempt);
            assert_eq!(continued_record["delivery_base"], original["delivery_base"]);
            assert!(continued_record["candidate"].is_null());
            let relation = &continued_record["binding"]["continuation"]["authority_originals"];
            assert_eq!(relation["successor"]["basis"]["kind"], basis);
            assert_eq!(relation["source_cut"], continued["expected"]["sequence"]);
            for prior in original["participant_basis"]["participants"]
                .as_array()
                .unwrap()
            {
                assert!(
                    continued_record["participant_basis"]["participants"]
                        .as_array()
                        .unwrap()
                        .contains(prior)
                );
            }
            journey_mutate(
                &f.fixture,
                "submit",
                &journey_progress(&f.fixture, &f.attempt, "worker", "submit"),
            );
            journey_nonblocking(&f.fixture, &f.attempt, "F-C-REVIEW");
            let cr = journey_handoff(
                &f.fixture,
                &f.attempt,
                "changes_requested",
                json!([{"finding_id":"F-C-REVIEW","disposition":"open"}]),
                None,
            );
            assert_eq!(cr["gaps"], json!([]));
            assert_eq!(cr["applicable_findings"].as_array().unwrap().len(), 1);
            journey_mutate(&f.fixture, "review", &cr["review_proposal"]);
            assert_eq!(
                journey_record(&f.fixture, &f.attempt)["state"],
                json!(AttemptState::ChangesRequested)
            );
            journey_mutate(
                &f.fixture,
                "resume",
                &journey_resume(&f.fixture, &f.attempt, "worker"),
            );
            assert!(
                crate::runtime::acquire_snapshot(&f.fixture.roots())
                    .unwrap()
                    .lease
                    .is_some()
            );
            fs::write(
                f.fixture.root.path().join("src/work_package-0.rs"),
                b"// corrected\n",
            )
            .unwrap();
            planning::git(
                f.fixture.root.path(),
                &["add", "--", "src/work_package-0.rs"],
            );
            planning::git(
                f.fixture.root.path(),
                &["commit", "-qm", "Deliver the real reviewed correction"],
            );
            journey_mutate(
                &f.fixture,
                "checkpoint",
                &journey_progress(&f.fixture, &f.attempt, "worker", "checkpoint"),
            );
            journey_mutate(
                &f.fixture,
                "submit",
                &journey_progress(&f.fixture, &f.attempt, "worker", "submit"),
            );
            let dispositions = json!([{"finding_id":"F-C-REVIEW","disposition":"resolved"}]);
            let missing = journey_handoff(
                &f.fixture,
                &f.attempt,
                "pass",
                dispositions.clone(),
                Some("fixtures/manifest.json"),
            );
            assert!(
                missing["review_proposal"].is_null(),
                "Continue did not transfer an Evidence result"
            );
            let evidence = f.prepare_observed("c-corrected")["request_template"].clone();
            journey_run(&f, "evidence.run", &evidence);
            let pass = journey_handoff(
                &f.fixture,
                &f.attempt,
                "pass",
                dispositions,
                Some("fixtures/manifest.json"),
            );
            assert_eq!(pass["gaps"], json!([]));
            assert_eq!(pass["review_proposal"]["schema_version"], 3);
            journey_mutate(&f.fixture, "review", &pass["review_proposal"]);
            let accepted = journey_record(&f.fixture, &f.attempt);
            assert_eq!(accepted["state"], json!(AttemptState::Accepted));
            assert_eq!(accepted["delivery_base"], original["delivery_base"]);
            assert!(
                !accepted["candidate"]["changed_paths"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
            journey_resolve(&f.fixture, &f.attempt, "F-C-REVIEW");
            let snapshot = journey_release(&f.fixture);
            assert_eq!(
                snapshot["basis"]["work_packages"][0]["accepted"]["attempt_id"],
                json!(f.attempt)
            );
            assert_eq!(snapshot["basis"]["ready"], true);
            journey_reconcile(&f.fixture);
            assert_eq!((f.launches("native"), f.launches("adapter")), (1, 1));

            if dirty {
                // Both basis payloads remain after pending removal and full review.
                let cut = f.fixture.cut();
                let (_, contents) = cut
                    .view
                    .initialized()
                    .unwrap()
                    .attempt
                    .owner_state_with_contents()
                    .unwrap();
                let retained = contents
                    .iter()
                    .find_map(|c| journey_saved_original(c.payload().as_value()))
                    .unwrap();
                assert_eq!(Some(retained), saved_original.as_ref());
            }
            if dirty && basis == "direct_reviewed_method" {
                // One representative complete C fixture covers actual cleanup
                // and clone. Provider-level seed/tail matrices remain upstream.
                crate::work_package_spec::live_candidate_contract::retire_current_attempt_segment(
                    f.fixture.roots(),
                    f.fixture.operation(),
                    None,
                );
                let clone = journey_clone_retired(f.fixture.root.path());
                let _original_repository = std::mem::replace(&mut f.fixture.root, clone);
                crate::project::status(f.fixture.roots()).unwrap();
                assert_eq!(journey_record(&f.fixture, &f.attempt), accepted);
                let cut = f.fixture.cut();
                let (_, contents) = cut
                    .view
                    .initialized()
                    .unwrap()
                    .attempt
                    .owner_state_with_contents()
                    .unwrap();
                let content = contents
                    .iter()
                    .find(|c| journey_saved_original(c.payload().as_value()).is_some())
                    .unwrap();
                assert_eq!(
                    journey_saved_original(content.payload().as_value()),
                    saved_original.as_ref()
                );
                let reference = content.reference().clone();
                drop(cut);
                assert_eq!(
                    journey_app(
                        f.fixture.root.path(),
                        "operation.query.retired-save",
                        saved_request.as_ref(),
                        |bytes| {
                            crate::planning::api::query_operation_json(f.fixture.roots(), bytes)
                        }
                    )
                    .unwrap()
                    .as_json()["outcome"],
                    "operation_retired"
                );
                let chunk = f
                    .fixture
                    .root
                    .path()
                    .join(".keelume/content-v1")
                    .join(&reference.digest().as_str()[7..])
                    .join("00000000000000000000.raw");
                let bytes = fs::read(&chunk).unwrap();
                fs::remove_file(&chunk).unwrap();
                assert!(
                    crate::project::status(f.fixture.roots()).is_err(),
                    "missing completed Save original is data loss"
                );
                fs::write(&chunk, bytes).unwrap();
                assert_eq!(journey_record(&f.fixture, &f.attempt), accepted);
            }
        }
    }
}

fn journey_resolve_reading(
    fixture: &Fixture,
    attempt: &AttemptId,
    id: &str,
    evaluate: bool,
) -> Value {
    let generation = fixture.cut().store.generation_id().clone();
    let request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"finding_read",
        "project_id":"PROJECT","generation_id":generation,
        "selection":{"mode":"current","finding_id":id,"expected_reading":null,
            "change_intent":if evaluate { json!({"operation_id":fixture.operation(),
                "actor_reference":"implementation-reviewer","action":{"kind":"resolve_accepted","attempt_id":attempt},
                "note":"Resolve only the exact current Accepted review and Finding version","confirmation":null}) }
                else { Value::Null }}});
    journey_app(
        fixture.root.path(),
        "finding.resolve-reading",
        Some(&request),
        |bytes| crate::finding::api::query_current_json(fixture.roots(), bytes),
    )
    .unwrap()
    .as_json()
    .clone()
}
