//! Filesystem/process shell for the independently copyable reference.
use keelume_reference_evidence::{
    Result, Selected, Termination, VERSION, adapt_nextest, digest, encode_packet, inventory,
    parse_json, parse_request, qualification_rust, reference_metadata, run_plan,
};
use serde::Deserialize;
use serde_json::{Value, json};
#[cfg(unix)]
use std::os::unix::{fs::DirBuilderExt, process::ExitStatusExt};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
};

fn need(ok: bool, message: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(message.into()) }
}
fn file(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}
fn canonical(path: &Path) -> Result<PathBuf> {
    fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))
}
fn absolute_entry(path: &Path) -> Result<PathBuf> {
    need(path.is_absolute(), "tool entry must be absolute")?;
    let result = canonical(path)?;
    need(result.is_file(), "tool entry must be a file")?;
    Ok(result)
}
fn source_digests(root: &Path, sources: &Value) -> Result<Value> {
    let mut rows = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for row in sources.as_array().ok_or("missing qualification sources")? {
        let path = row["path"].as_str().ok_or("missing source path")?;
        need(
            !path.is_empty()
                && !Path::new(path).is_absolute()
                && Path::new(path)
                    .components()
                    .all(|c| matches!(c, Component::Normal(_)))
                && seen.insert(path),
            "invalid/duplicate relative source path",
        )?;
        let actual = canonical(&root.join(path))?;
        need(
            actual.starts_with(root) && actual.is_file(),
            "source escaped qualification root",
        )?;
        rows.push(json!({"path":path,"digest":digest(&file(&actual)?)}));
    }
    Ok(json!(rows))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureRequest {
    schema_version: u64,
    kind: String,
    qualification: PathBuf,
    profile: String,
    cwd: PathBuf,
    output_root: PathBuf,
    cargo: PathBuf,
    rustc: PathBuf,
    nextest: PathBuf,
    target: String,
    environment: BTreeMap<String, String>,
    selected: Vec<Selected>,
}
struct Stage {
    observation: Value,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    termination: Termination,
}
fn stage(
    role: &str,
    executable: &Path,
    argv: &[String],
    cwd: &Path,
    environment: &BTreeMap<String, String>,
) -> Stage {
    let begin = std::time::Instant::now();
    let output = Command::new(executable)
        .args(argv)
        .current_dir(cwd)
        .env_clear()
        .envs(environment)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();
    let (termination, stdout, stderr) = match output {
        Ok(output) => {
            #[cfg(unix)]
            let signal = output.status.signal().map(|v| v.to_string());
            #[cfg(not(unix))]
            let signal = None;
            (
                Termination {
                    exit_code: output.status.code(),
                    signal,
                    error: None,
                },
                output.stdout,
                output.stderr,
            )
        }
        Err(error) => (
            Termination {
                exit_code: None,
                signal: None,
                error: Some(error.to_string()),
            },
            Vec::new(),
            Vec::new(),
        ),
    };
    let observation = json!({"role":role,"executable":executable,"argv":argv,"termination":termination,
        "elapsed_ms":begin.elapsed().as_millis()});
    Stage {
        observation,
        stdout,
        stderr,
        termination,
    }
}
// The standalone request exports its new leaf. Only the qualification coordinator
// enrolls a one-use build and receives its inventory outside the evidence wire.
#[cfg(unix)]
fn work_stamp(path: &Path) -> Result<Value> {
    use std::os::unix::fs::MetadataExt;
    need(canonical(path)? == path, "redirected qualification work")?;
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    Ok(json!([meta.dev(), meta.ino()]))
}

#[cfg(unix)]
fn confirm_allocation(owned: &[(PathBuf, fs::File)]) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    for (path, fd) in owned {
        let meta = fd.metadata().map_err(|e| e.to_string())?;
        need(
            work_stamp(path)? == json!([meta.dev(), meta.ino()]),
            "original qualification allocation changed",
        )?;
    }
    Ok(())
}

#[cfg(unix)]
fn register_work(root: &Path, image: &Path, image_digest: &Value) -> Result<Value> {
    let build = root.join("build");
    let target = build.join("aarch64-apple-darwin");
    let profile = target.join("debug");
    let deps = profile.join("deps");
    need(
        image.parent() == Some(deps.as_path()),
        "unexpected fixture image location",
    )?;
    let name = image
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("missing fixture binary name")?;
    let unit = name
        .strip_prefix("keelume_reference_fixture-")
        .ok_or("unexpected fixture image")?;
    need(
        unit.len() == 16 && unit.bytes().all(|b| b.is_ascii_hexdigit()),
        "unexpected fixture unit",
    )?;
    let contents = file(image)?;
    need(
        *image_digest == digest(&contents),
        "qualification image drift",
    )?;
    let fingerprint = profile
        .join(".fingerprint")
        .join(format!("keelume-reference-fixture-{unit}"));
    let mut paths = vec![
        root.join("metadata.json"),
        root.join("binaries.json"),
        image.to_owned(),
        image.with_extension("d"),
        build.join(".rustc_info.json"),
        target.join("CACHEDIR.TAG"),
    ];
    for parent in [build.join("debug"), profile] {
        for name in [".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"] {
            paths.push(parent.join(name));
        }
    }
    for name in [
        "invoked.timestamp",
        "dep-test-lib-keelume_reference_fixture",
        "test-lib-keelume_reference_fixture",
        "test-lib-keelume_reference_fixture.json",
    ] {
        paths.push(fingerprint.join(name));
    }
    // The Darwin linked debug map names the actual codegen object. Do not
    // enroll other contents of deps, including same-suffix foreign files.
    for entry in fs::read_dir(&deps).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        let label = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if label.starts_with(&format!("{name}.")) && label.ends_with(".rcgu.o") {
            let mut terminated = path.as_os_str().as_encoded_bytes().to_vec();
            terminated.push(0);
            if contents
                .windows(terminated.len())
                .any(|part| part == terminated)
            {
                paths.push(path);
            }
        }
    }
    let mut members = Vec::new();
    let mut parents = BTreeMap::new();
    parents.insert(
        PathBuf::from(".release"),
        work_stamp(&root.join(".release"))?,
    );
    for path in paths {
        let relative = path.strip_prefix(root).map_err(|e| e.to_string())?;
        let parent = path.parent().ok_or("no work parent")?;
        let info = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        need(info.is_file(), "unexpected qualification work type")?;
        parents.insert(
            parent.strip_prefix(root).unwrap().to_owned(),
            work_stamp(parent)?,
        );
        members.push(
            json!({"path":relative,"identity":work_stamp(&path)?,"digest":digest(&file(&path)?)}),
        );
    }
    Ok(json!({"root":root,"identity":work_stamp(root)?,"parents":parents,"members":members}))
}
fn capture(request_path: &Path, managed: bool) -> Result<(Vec<u8>, i32)> {
    let raw_request = file(request_path)?;
    let request: CaptureRequest =
        serde_json::from_value(parse_json(&raw_request)?).map_err(|e| e.to_string())?;
    need(
        request.schema_version == 1
            && request.kind == "capture_nextest_request"
            && request.profile == "reference",
        "unsupported capture request",
    )?;
    need(
        request.qualification.is_absolute()
            && request.cwd.is_absolute()
            && request.output_root.is_absolute(),
        "capture paths must be absolute",
    )?;
    let qualification_path = canonical(&request.qualification)?;
    let root = qualification_path
        .parent()
        .ok_or("qualification has no parent")?;
    let qualification_bytes = file(&qualification_path)?;
    let qualification = parse_json(&qualification_bytes)?;
    let rust = qualification_rust(&qualification)?;
    let before = source_digests(root, &rust["sources"])?;
    need(
        before == rust["sources"],
        "qualification source drift before native launch",
    )?;
    let cwd = canonical(&request.cwd)?;
    need(
        cwd == root.join("rust-fixture"),
        "reference cwd must be the reviewed rust-fixture directory",
    )?;
    for relative in ["Cargo.toml", "Cargo.lock", "src/lib.rs"] {
        let selected = cwd.join(relative);
        need(
            canonical(&selected)? == selected,
            "reviewed fixture input must retain its exact physical location",
        )?;
        need(
            rust["sources"].as_array().is_some_and(|rows| {
                rows.iter()
                    .any(|row| row["path"] == format!("rust-fixture/{relative}"))
            }),
            "reviewed fixture input missing from qualification sources",
        )?;
    }
    let manifest = cwd.join("Cargo.toml").to_string_lossy().into_owned();
    need(
        request.target == "aarch64-apple-darwin",
        "unqualified reference target",
    )?;
    // The reference has no Cargo/nextest configuration inputs. Refuse ambient
    // configuration instead of silently allowing it to replace the pinned run.
    for parent in cwd.ancestors() {
        for relative in [
            ".cargo/config",
            ".cargo/config.toml",
            ".config/nextest.toml",
        ] {
            need(
                !parent.join(relative).exists(),
                "unqualified ambient Cargo/nextest configuration",
            )?;
        }
    }
    if let Some(home) = request.environment.get("CARGO_HOME") {
        for name in ["config", "config.toml"] {
            need(
                !Path::new(home).join(name).exists(),
                "unqualified Cargo home configuration",
            )?;
        }
    } else if let Some(home) = request.environment.get("HOME") {
        for name in ["config", "config.toml"] {
            need(
                !Path::new(home).join(".cargo").join(name).exists(),
                "unqualified Cargo home configuration",
            )?;
        }
    }
    let cargo = absolute_entry(&request.cargo)?;
    let rustc = absolute_entry(&request.rustc)?;
    let nextest = absolute_entry(&request.nextest)?;
    let mut env = request.environment.clone();
    for key in env.keys() {
        need(
            !key.is_empty() && !key.contains('=') && !key.contains('\0'),
            "invalid environment key",
        )?;
        need(
            !(key.starts_with("CARGO_") && key != "CARGO_HOME")
                && !(key.starts_with("NEXTEST_"))
                && !(key.starts_with("RUST")
                    && !matches!(key.as_str(), "RUSTUP_HOME" | "RUSTUP_TOOLCHAIN")),
            "unqualified Cargo/Rust/nextest environment override",
        )?;
        need(
            !matches!(
                key.as_str(),
                "RUSTFLAGS"
                    | "CARGO_ENCODED_RUSTFLAGS"
                    | "RUSTC_WRAPPER"
                    | "RUSTC_WORKSPACE_WRAPPER"
                    | "CARGO_BUILD_RUSTFLAGS"
                    | "CARGO_BUILD_RUSTC_WRAPPER"
                    | "RUSTDOCFLAGS"
                    | "RUSTC"
                    | "CARGO_TARGET_DIR"
                    | "CARGO_BUILD_BUILD_DIR"
                    | "NEXTEST_PROFILE"
                    | "NEXTEST_TEST_THREADS"
                    | "NEXTEST_RETRIES"
                    | "NEXTEST_DEFAULT_FILTER"
            ),
            "undeclared compiler/selection override",
        )?;
    }
    need(
        env.values().all(|v| !v.contains('\0')),
        "invalid environment value",
    )?;
    need(
        !request.output_root.starts_with(root) && !request.output_root.exists(),
        "capture output must be a new external leaf",
    )?;
    let parent = request.output_root.parent().ok_or("output has no parent")?;
    need(
        canonical(parent)? == parent,
        "output parent must be an existing canonical directory",
    )?;
    if managed {
        need(
            canonical(request_path)?.parent() == Some(parent)
                && request.output_root == parent.join("native-work"),
            "qualification work must belong to its case",
        )?;
    }
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder
        .create(&request.output_root)
        .map_err(|e| e.to_string())?;
    #[cfg(not(unix))]
    need(
        !managed,
        "qualification work transfer needs Unix file identity",
    )?;
    #[cfg(unix)]
    let mut owned = Vec::new();
    let mut transfer = if managed {
        // Reserve the producer's control before launching any native stage.
        Some(fs::File::create_new(parent.join("rust-work.json")).map_err(|e| e.to_string())?)
    } else {
        None
    };
    #[cfg(unix)]
    if managed {
        for leaf in [".release", "build"] {
            builder
                .create(request.output_root.join(leaf))
                .map_err(|e| e.to_string())?;
        }
        for path in [
            parent.to_owned(),
            request.output_root.clone(),
            request.output_root.join(".release"),
            request.output_root.join("build"),
        ] {
            let fd = fs::File::open(&path).map_err(|e| e.to_string())?;
            owned.push((path, fd));
        }
    }
    let mut enrollment = Value::Null;
    if managed {
        // No subsequent compile uses this one-use target. Keep normal debug info.
        env.insert("CARGO_INCREMENTAL".into(), "0".into());
    }
    let build = request.output_root.join("build");
    env.insert("CARGO".into(), cargo.to_string_lossy().into_owned());
    env.insert("RUSTC".into(), rustc.to_string_lossy().into_owned());
    env.insert(
        "CARGO_TARGET_DIR".into(),
        build.to_string_lossy().into_owned(),
    );
    env.insert(
        "CARGO_BUILD_BUILD_DIR".into(),
        build.to_string_lossy().into_owned(),
    );
    env.insert("NEXTEST_EXPERIMENTAL_LIBTEST_JSON".into(), "1".into());
    env.insert("CARGO_TERM_COLOR".into(), "never".into());
    let tools = [(&cargo, "cargo"), (&rustc, "rustc"), (&nextest, "nextest")];
    let mut observations = serde_json::Map::new();
    for (path, name) in tools {
        observations.insert(
            name.into(),
            json!({"path":path,"digest":digest(&file(path)?)}),
        );
    }
    let mut stages = Vec::new();
    let mut chunks = Vec::new();
    let mut failure = false;
    let mut binaries = Vec::new();
    let binaries_path = request.output_root.join("binaries.json");
    let metadata_path = request.output_root.join("metadata.json");
    let metadata_args = vec![
        "--binaries-metadata".into(),
        binaries_path.to_string_lossy().into_owned(),
        "--cargo-metadata".into(),
        metadata_path.to_string_lossy().into_owned(),
    ];
    let commands = [
        ("cargo_version", &cargo, vec!["--version".into()]),
        ("rustc_version", &rustc, vec!["--version".into()]),
        (
            "nextest_version",
            &nextest,
            vec!["nextest".into(), "--version".into()],
        ),
        (
            "metadata",
            &cargo,
            vec![
                "metadata".into(),
                "--manifest-path".into(),
                manifest.clone(),
                "--offline".into(),
                "--locked".into(),
                "--filter-platform".into(),
                request.target.clone(),
                "--format-version".into(),
                "1".into(),
            ],
        ),
        (
            "binaries",
            &nextest,
            vec![
                "nextest".into(),
                "list".into(),
                "--manifest-path".into(),
                manifest,
                "--offline".into(),
                "--locked".into(),
                "--target".into(),
                request.target.clone(),
                "--user-config-file".into(),
                "none".into(),
                "--profile".into(),
                "default".into(),
                "--ignore-default-filter".into(),
                "--list-type".into(),
                "binaries-only".into(),
                "--message-format".into(),
                "json".into(),
            ],
        ),
        (
            "list",
            &nextest,
            [
                vec!["nextest".into(), "list".into()],
                metadata_args.clone(),
                vec![
                    "--user-config-file".into(),
                    "none".into(),
                    "--profile".into(),
                    "default".into(),
                    "--ignore-default-filter".into(),
                    "--run-ignored".into(),
                    "all".into(),
                    "--message-format".into(),
                    "json".into(),
                ],
            ]
            .concat(),
        ),
        (
            "run",
            &nextest,
            run_plan(&metadata_args, &request.selected)?,
        ),
    ];
    for (role, entry, argv) in commands {
        if failure {
            break;
        }
        #[cfg(unix)]
        if managed && let Err(error) = confirm_allocation(&owned) {
            enrollment = json!({"hold":error});
            failure = true;
            break;
        }
        let mut result = stage(role, entry, &argv, &cwd, &env);
        if role.ends_with("_version") {
            let tool_name = role.trim_end_matches("_version");
            let version = std::str::from_utf8(&result.stdout).map(|s| s.trim().to_owned());
            observations[tool_name]["version"] =
                version.clone().map(Value::String).unwrap_or(Value::Null);
            let expected = match tool_name {
                "rustc" => "rustc 1.97.1 ",
                "cargo" => "cargo 1.97.1 ",
                _ => "cargo-nextest 0.9.140 ",
            };
            if !version
                .as_ref()
                .is_ok_and(|s| s == expected.trim_end() || s.starts_with(expected))
            {
                result.termination.error = Some("unsupported child tool version".into());
            }
        }
        if role == "metadata" {
            let mut out = fs::File::create_new(&metadata_path).map_err(|e| e.to_string())?;
            out.write_all(&result.stdout).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            if managed {
                owned.push((metadata_path.clone(), out));
            }
            if result.termination.successful() {
                if let Err(error) = reference_metadata(
                    &result.stdout,
                    &root.to_string_lossy(),
                    &cwd.to_string_lossy(),
                ) {
                    result.termination.error = Some(error);
                }
            }
        }
        if role == "binaries" {
            let mut out = fs::File::create_new(&binaries_path).map_err(|e| e.to_string())?;
            out.write_all(&result.stdout).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            if managed {
                owned.push((binaries_path.clone(), out));
            }
        }
        if role == "list" && result.termination.successful() {
            match inventory(&result.stdout) {
                Ok(list) => {
                    let mut seen = std::collections::BTreeSet::new();
                    for test in &list.tests {
                        if !seen.insert(test.binary_id.clone()) {
                            continue;
                        }
                        let path = Path::new(&test.binary_path);
                        match canonical(path).and_then(|actual| {
                            need(actual == path && actual.starts_with(&build), "binary outside declared build root")?;
                            Ok(digest(&file(path)?))
                        }) {
                            Ok(hash) => binaries.push(json!({"binary_id":test.binary_id,"path":test.binary_path,"digest":hash})),
                            Err(error) => result.termination.error = Some(error),
                        }
                    }
                    if request.selected.iter().any(|s| {
                        !list
                            .tests
                            .iter()
                            .any(|t| t.binary_id == s.binary_id && t.name == s.name && !t.ignored)
                    }) {
                        result.termination.error = Some("unknown/ignored selected test".into());
                    }
                }
                Err(error) => result.termination.error = Some(error),
            }
        }
        #[cfg(unix)]
        if managed && role == "list" && result.termination.successful() && binaries.len() == 1 {
            let binary = &binaries[0];
            enrollment = match register_work(
                &request.output_root,
                Path::new(binary["path"].as_str().unwrap()),
                &binary["digest"],
            ) {
                Ok(value) => {
                    // The two native inputs must be the bytes handed into the packet.
                    let bound = [
                        ("metadata.json", "metadata.stdout"),
                        ("binaries.json", "binaries.stdout"),
                    ]
                    .into_iter()
                    .all(|(path, role)| {
                        let hash = chunks
                            .iter()
                            .find(|(name, _)| name == role)
                            .map(|(_, data): &(String, Vec<u8>)| digest(data));
                        value["members"].as_array().is_some_and(|rows| {
                            rows.iter().any(|row| {
                                row["path"] == path && row["digest"].as_str() == hash.as_deref()
                            })
                        })
                    });
                    if bound {
                        value
                    } else {
                        json!({"hold":"metadata transfer changed"})
                    }
                }
                Err(error) => json!({"hold":error}),
            };
        }
        failure = !result.termination.successful();
        result.observation["termination"] = json!(result.termination);
        chunks.push((format!("{role}.stdout"), result.stdout));
        chunks.push((format!("{role}.stderr"), result.stderr));
        stages.push(result.observation);
    }
    let after = source_digests(root, &rust["sources"]);
    let final_sources = match after {
        Ok(value) => value,
        Err(error) => {
            failure = true;
            json!({"error":error})
        }
    };
    if final_sources != before {
        failure = true;
    }
    for (path, name) in tools {
        observations[name]["final_digest"] = match file(path) {
            Ok(bytes) => json!(digest(&bytes)),
            Err(_) => Value::Null,
        };
        if observations[name]["final_digest"] != observations[name]["digest"] {
            failure = true;
        }
    }
    for binary in &mut binaries {
        let path = PathBuf::from(binary["path"].as_str().ok_or("missing binary path")?);
        binary["final_digest"] = match file(&path) {
            Ok(bytes) => json!(digest(&bytes)),
            Err(_) => Value::Null,
        };
        if binary["digest"] != binary["final_digest"] {
            failure = true;
        }
    }
    let header = json!({"schema_version":1,"kind":"nextest_capture","wrapper_version":VERSION,"profile":request.profile,
        "qualification_digest":digest(&qualification_bytes),"qualification_root":root,
        "request_digest":digest(&raw_request),"source_digests":before,"final_source_digests":final_sources,
        "tool_observations":observations,"binaries":binaries,"cwd":cwd,"environment":env,"selected":request.selected,"stages":stages,
        "limitations":["Wrapper reaping does not prove every descendant external effect has stopped.","Only the declared target and pinned tool formats are qualified; child self-report is not authentication."]});
    #[cfg(unix)]
    if managed && let Err(error) = confirm_allocation(&owned) {
        enrollment = json!({"hold":error});
        failure = true;
    }
    let packet = encode_packet(header, chunks)?;
    if let Some(original) = transfer.as_mut() {
        let record = json!({"version":1,"packet_digest":digest(&packet),"request_digest":digest(&raw_request),"work":enrollment});
        serde_json::to_writer(&mut *original, &record).map_err(|e| e.to_string())?;
        original.sync_all().map_err(|e| e.to_string())?;
        fs::File::open(parent)
            .and_then(|fd| fd.sync_all())
            .map_err(|e| e.to_string())?;
    }
    Ok((packet, if failure { 1 } else { 0 }))
}
fn argument(args: &[String], name: &str) -> Result<PathBuf> {
    need(
        args.len() == 3 && args[1] == name && !args[2].is_empty(),
        "expected command and one named path argument",
    )?;
    Ok(PathBuf::from(&args[2]))
}
fn run() -> Result<i32> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args == ["--version"] {
        println!("keelume-reference-evidence {VERSION}");
        return Ok(0);
    }
    if args == ["--help"] {
        println!(
            "keelume-reference-evidence\n  capture-nextest --request /absolute/request.json\n  adapt-nextest --qualification /absolute/qualification.json < evidence-input\n  parse-nextest < framed-request\n  --version"
        );
        return Ok(0);
    }
    let command = args.first().ok_or("missing command")?;
    match command.as_str() {
        "capture-nextest" => {
            let managed = args.len() == 4 && args[3] == "--qualification-work";
            let flags = if managed { &args[..3] } else { &args };
            let (bytes, exit) = capture(&argument(flags, "--request")?, managed)?;
            io::stdout()
                .lock()
                .write_all(&bytes)
                .map_err(|e| e.to_string())?;
            Ok(exit)
        }
        "adapt-nextest" | "parse-nextest" => {
            let qualification = if command == "adapt-nextest" {
                Some(file(&argument(&args, "--qualification")?)?)
            } else {
                need(args.len() == 1, "parse-nextest accepts only stdin")?;
                None
            };
            let mut input = Vec::new();
            io::stdin()
                .lock()
                .read_to_end(&mut input)
                .map_err(|e| e.to_string())?;
            let response = match qualification {
                Some(value) => adapt_nextest(&input, &value)?,
                None => parse_request(&input)?,
            };
            serde_json::to_writer(io::stdout().lock(), &response).map_err(|e| e.to_string())?;
            println!();
            Ok(0)
        }
        _ => Err("unknown command; use --help".into()),
    }
}
fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("keelume-reference-evidence: {error}");
            std::process::exit(2);
        }
    }
}
