#!/usr/bin/env python3
"""Qualify the copied reference's formats; no product authority or governance."""
from collections import Counter
import argparse
from contextlib import ExitStack
import copy
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import stat
import subprocess
import sys
import time


class QualificationFailure(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise QualificationFailure(message)


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def read_json(path):
    return json.loads(path.read_bytes())


def save_json(path, value):
    path.write_bytes(encode(value) + b"\n")
    return artifact(path)


def artifact(path):
    data = path.read_bytes()
    return {"path": str(path), "bytes": len(data), "digest": digest(data)}


def executable(path):
    path = pathlib.Path(path)
    require(path.is_absolute() and path.is_file() and os.access(path, os.X_OK), "explicit executable missing: " + str(path))
    return str(path)


def run_process(argv, cwd, environment, directory, stdin=None, role="native"):
    """Keep actual raw streams and process observations, including failures."""
    directory.mkdir(mode=0o700)
    out_path, err_path = directory / "stdout.raw", directory / "stderr.raw"
    started = time.time_ns() // 1_000_000
    clock = time.monotonic_ns()
    pid, error, code = None, None, None
    stdin_complete = stdin is None
    with out_path.open("x+b") as stdout, err_path.open("x+b") as stderr:
        os.fchmod(stdout.fileno(), 0o600)
        os.fchmod(stderr.fileno(), 0o600)
        try:
            child = subprocess.Popen(argv, cwd=cwd, env=environment, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL, stdout=stdout, stderr=stderr)
            pid = child.pid
            if stdin is not None:
                try:
                    written = child.stdin.write(stdin)
                    child.stdin.flush()
                    child.stdin.close()
                    stdin_complete = written == len(stdin)
                except BrokenPipeError:
                    stdin_complete = False
                    try:
                        child.stdin.close()
                    except BrokenPipeError:
                        pass
            code = child.wait()
        except OSError as caught:
            error = str(caught)
        ended = time.time_ns() // 1_000_000
        stdout.seek(0)
        stderr.seek(0)
        out, err = stdout.read(), stderr.read()
        for path, stream in ((out_path, stdout), (err_path, stderr)):
            original = os.fstat(stream.fileno())
            require(os.path.samestat(original, os.stat(path, follow_symlinks=False)), "captured stream was replaced: " + str(path))
            os.fsync(stream.fileno())
    def stream(data):
        return {"bytes_observed": len(data), "bytes_retained": len(data), "eof": True, "capture_error": None, "limit_exceeded": False, "digest": digest(data), "digest_scope": "complete"}
    observation = {"schema_version": 1, "kind": "evidence_process_observation", "role": role, "launch": {"executable": argv[0], "argv": argv[1:], "cwd": str(cwd), "environment": environment, "executable_digest": digest(pathlib.Path(argv[0]).read_bytes()), "pid": pid, "spawn_error": error}, "started_unix_ms": started, "ended_unix_ms": ended, "elapsed_ms": (time.monotonic_ns() - clock) // 1_000_000, "termination": "spawn_failed" if error else "exited", "exit_code": code if code is not None and code >= 0 else None, "signal": -code if code is not None and code < 0 else None, "child_reaped": code is not None, "termination_error": None, "stdin_complete": stdin_complete, "stdout": stream(out), "stderr": stream(err)}
    record = {"scope": "local_format_process_observation_not_product_receipt", "observation": observation}
    for name, path in (("stdout", out_path), ("stderr", err_path)):
        observed = observation[name]
        record[name] = {"path": str(path), "bytes": observed["bytes_retained"], "digest": observed["digest"]}
    save_json(directory / "process.json", record)
    return record, out, err


def local_transport(native, stdout, stderr, language, case):
    # Core supplies its own root in a public journey. This explicit local
    # digest only labels a format test and has no authority or product meaning.
    root = digest(encode({"kind": "local_format_transport_fixture", "language": language, "case": case, "stdout": digest(stdout), "stderr": digest(stderr)}))
    observation = copy.deepcopy(native["observation"])
    for key, data in (("stdout", stdout), ("stderr", stderr)):
        observation[key].update(bytes_observed=len(data), bytes_retained=len(data), digest=digest(data))
    header = {"schema_version": 1, "kind": "evidence_adapter_input", "run_binding_root": root, "native": observation, "stdout_length": len(stdout), "stderr_length": len(stderr)}
    return encode(header) + b"\n" + stdout + stderr, root


def capture_chunks(raw):
    """Only frame raw chunks for indexing/oracle triggers; no test policy."""
    first, body = raw.split(b"\n", 1)
    header = json.loads(first)
    chunks, cursor = {}, 0
    require(header.get("schema_version") == 1 and header.get("kind") in ("pytest_reference_capture", "nextest_capture"), "unknown capture packet")
    name_key, length_key = ("name", "length") if header["kind"] == "pytest_reference_capture" else ("role", "byte_length")
    for row in header["chunks"]:
        name, length = row[name_key], row[length_key]
        require(name not in chunks and type(length) is int and length >= 0, "invalid capture framing")
        data = body[cursor:cursor + length]
        require(len(data) == length and digest(data) == row["digest"], "capture chunk mismatch")
        chunks[name] = data
        cursor += length
    require(cursor == len(body), "capture trailing bytes")
    return header, chunks


def repack(header, chunks):
    header = copy.deepcopy(header)
    for row in header["chunks"]:
        row["length"] = len(chunks[row["name"]])
        row["digest"] = digest(chunks[row["name"]])
    return encode(header) + b"\n" + b"".join(chunks[row["name"]] for row in header["chunks"])


def ordinary_rows(language, recipes):
    return [{"verification_id": row["verification_id"], "test_id": row["node_id"] if language == "python" else row["binary_id"] + "$" + row["name"], "termination": "passed", "assertions": row["assertions"]} for row in recipes[language]["ordinary_tests"]]


def known_rows(result, expected):
    """Finite known fixture truth, independent of phase parsing and source N inference."""
    if not isinstance(result, dict):
        return False
    observed = result.get("tests")
    return isinstance(observed, list) and sorted(observed, key=lambda row: row.get("test_id", "")) == sorted(expected, key=lambda row: row["test_id"])


def python_trigger(case, chunks, recipes):
    events = [json.loads(line) for line in chunks["reportlog"].splitlines()]
    snapshot = [json.loads(line) for line in chunks["snapshot"].splitlines()]
    node = recipes["python"]["ordinary_tests"][0]["node_id"]
    reports = [event for event in events if event.get("$report_type") == "TestReport" and event.get("nodeid") == node]
    def has(when, outcome, xfail=False):
        return any(row.get("when") == when and row.get("outcome") == outcome and (not xfail or "wasxfail" in row) for row in reports)
    if case == "success":
        reached = has("call", "passed")
    elif case == "assertion-failure":
        reached = has("call", "failed")
    elif case == "collection-error":
        reached = any(row.get("$report_type") == "CollectReport" and row.get("outcome") == "failed" and "reference collection error" in json.dumps(row) for row in events)
    elif case == "setup-error":
        reached = has("setup", "failed") and not any(row.get("when") == "call" for row in reports) and b"reference setup error" in chunks["reportlog"]
    elif case == "teardown-error":
        reached = has("teardown", "failed") and b"reference teardown error" in chunks["reportlog"]
    elif case == "skip":
        reached = has("setup", "skipped") and not any(row.get("when") == "call" for row in reports) and b"reference skip" in chunks["reportlog"]
    elif case == "xfail":
        reached = has("call", "skipped", True)
    elif case == "xpass":
        reached = has("call", "passed", True)
    elif case == "strict-xpass":
        reached = has("call", "failed") and b"XPASS(strict)" in chunks["reportlog"]
    elif case == "zero-selection":
        reached = not reports and any(row.get("kind") == "collection_finish" and row.get("selected") == [] for row in snapshot)
    else:
        raise QualificationFailure("unknown Python recipe: " + case)
    return {"intended_trigger_seen": reached, "arithmetic_phase_observations": [{key: row[key] for key in ("when", "outcome", "wasxfail") if key in row} for row in reports], "same_process_tools": snapshot[0].get("tool_observations"), "same_process_optimize": snapshot[0].get("optimize")}


def rust_trigger(case, chunks, recipes):
    events = [json.loads(line) for line in chunks["run.stdout"].splitlines() if line.strip()]
    inventory = json.loads(chunks["list.stdout"])
    ignored = recipes["rust"]["excluded_ignored"]
    suite = inventory["rust-suites"].get(ignored["binary_id"], {})
    ignored_seen = suite.get("testcases", {}).get(ignored["name"], {}).get("ignored") is True
    suffix = "$" + recipes["rust"]["ordinary_tests"][0]["name"]
    wanted = "ok" if case == "success" else "failed"
    reached = any(row.get("type") == "test" and row.get("name", "").endswith(suffix) and row.get("event") == wanted for row in events)
    return {"intended_trigger_seen": reached, "excluded_ignored_seen_in_native_inventory": ignored_seen, "qualification_limit": "Excluded ignored accounting is not a selected skipped execution."}


def adapter_command(language, args, root):
    if language == "python":
        return [args.python, "-B", str(root / "python" / "adapter.py"), "--qualification", str(root / "qualification.json")]
    return [args.rust_binary, "adapt-nextest", "--qualification", str(root / "qualification.json")]


def request_for(language, recipe, args, root, directory, no_tools, recipes, rust_environment):
    selected = recipes[language]["ordinary_tests"] if recipe["selection"] == "all" else []
    if language == "python":
        return {"schema_version": 1, "kind": "capture_pytest_request", "qualification": str(root / "qualification.json"), "profile": "reference", "python": args.python, "environment": {"PATH": str(no_tools), "KEELUME_REFERENCE_CASE": recipe["case"]}, "output_directory": str(directory), "selected_tests": [row["node_id"] for row in selected]}
    environment = dict(rust_environment)
    environment["KEELUME_REFERENCE_CASE"] = recipe["case"]
    return {"schema_version": 1, "kind": "capture_nextest_request", "qualification": str(root / "qualification.json"), "profile": "reference", "cwd": str(root / "rust-fixture"), "output_root": str(directory / "native-work"), "cargo": args.cargo, "rustc": args.rustc, "nextest": args.nextest, "target": args.target, "environment": environment, "selected": [{"binary_id": row["binary_id"], "name": row["name"]} for row in selected]}


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def checked_bytes(path, original=None):
    require(path.resolve(strict=True) == path, "redirected original: " + str(path))
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as source:
        stamp = os.fstat(source.fileno())
        require(stat.S_ISREG(stamp.st_mode), "not a regular original: " + str(path))
        data = source.read()
        if original is not None:
            require(original["path"] == str(path) and original["digest"] == digest(data)
                    and original["bytes"] == len(data), "changed original: " + str(path))
        os.fsync(source.fileno())
        require(os.path.samestat(stamp, path.lstat()), "replaced original: " + str(path))
    sync_directory(path.parent)
    return data


def identity(stamp):
    return [stamp.st_dev, stamp.st_ino]


def check_directory(path, expected):
    require(path.resolve(strict=True) == path and path.is_dir() and identity(path.lstat()) == expected,
            "work directory changed: " + str(path))


def open_member(stack, work, parents, member, staged, sealed):
    relative = pathlib.Path(member["path"])
    require(relative.parts and not relative.is_absolute() and ".." not in relative.parts, "unsafe work member")
    path = work / relative
    check_directory(path.parent, parents[str(relative.parent) if relative.parent != pathlib.Path(".") else ""])
    if not os.path.lexists(path) and not os.path.lexists(staged):
        require(sealed, "work member missing before retirement: " + str(path))
        return path, None
    loc = staged if os.path.lexists(staged) else path
    require(loc == path or (sealed and not os.path.lexists(path)), "unexpected staged name: " + str(staged))
    source = stack.enter_context(os.fdopen(os.open(loc, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb"))
    stamp = os.fstat(source.fileno())
    require(stat.S_ISREG(stamp.st_mode) and identity(stamp) == member["identity"] and stamp.st_nlink == 1
            and digest(source.read()) == member["digest"], "pinned or changed member: " + str(loc))
    return path, (loc, staged, source, stamp)


def stage_member(path, staged):
    import ctypes
    # Darwin's renamex_np with RENAME_EXCL | RENAME_NOFOLLOW_ANY cannot
    # replace a newly arrived file or traverse a redirected ancestor.
    require(sys.platform == "darwin", "no qualified exclusive rename for this platform")
    rename = ctypes.CDLL(None, use_errno=True).renamex_np
    rename.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
    if rename(os.fsencode(path), os.fsencode(staged), 0x04 | 0x10) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(staged))


def retire_work(work, batch, binding, disposition):
    members = batch["members"]
    registered = {work / member["path"] for member in members}
    require(len(registered) == len(members), "repeated registration")
    chamber = work / ".release"
    check_directory(chamber, batch["parents"][".release"])
    seal = chamber / "retiring"
    sealed = os.path.lexists(seal)
    if sealed:
        require(checked_bytes(seal) == binding, "retirement did not bind this case result")
    stages = {chamber / str(i) for i in range(len(members))} if sealed else set()
    def on_error(error):
        raise error
    for parent, dirs, files in os.walk(work, onerror=on_error):
        for name in files + [name for name in dirs if (pathlib.Path(parent) / name).is_symlink()]:
            item = pathlib.Path(parent) / name
            require(item in registered or item in stages or (sealed and item == seal),
                    "unregistered work; resolve its owner before retirement: " + str(item))

    # One case has one confined coordinator. Keep the debug dependencies when
    # any image or other registered input is pinned. Hold the checked descriptors
    # across the seal and inspect the moved inode before unlink in the chamber.
    with ExitStack() as stack:
        opened = [open_member(stack, work, batch["parents"], member, chamber / str(i), sealed)
                  for i, member in enumerate(members)]
        if not sealed:
            with seal.open("xb") as writer:
                writer.write(binding)
                writer.flush()
                os.fsync(writer.fileno())
            sync_directory(chamber)
        for path, entry in opened:
            if entry is None:
                disposition["released"].append({"path": str(path), "state": "already_absent"})
                continue
            loc, staged, source, stamp = entry
            parent = path.parent.relative_to(work)
            check_directory(path.parent, batch["parents"]["" if parent == pathlib.Path(".") else str(parent)])
            check_directory(chamber, batch["parents"][".release"])
            require(os.path.samestat(stamp, loc.lstat()), "original location changed: " + str(loc))
            if loc == path:
                stage_member(path, staged)
                sync_directory(path.parent)
                sync_directory(chamber)
            current = os.fstat(source.fileno())
            require(os.path.samestat(stamp, staged.lstat()) and current.st_nlink == 1
                    and current.st_mtime_ns == stamp.st_mtime_ns and current.st_size == stamp.st_size,
                    "staged member changed; inspect " + str(staged))
            staged.unlink()
            sync_directory(chamber)
            disposition["released"].append({"path": str(path), "state": "removed",
                                            "referenced_allocated_bytes": stamp.st_blocks * 512})


def receive_rust_case(directory, row, report, disposition):
    import fcntl  # The qualified native target is Darwin.
    require(row["status"] == "matched" and row["known_fixture_observation"]["intended_trigger_seen"],
            "native or adapter diagnosis is open; inspect the original case")
    require(report["status"] in ("matched_expected_cases", "mismatch_or_incomplete")
            and all(control["status"] == "matched" for control in report["derived_controls"]
                    if control["language"] == "rust" and control["source_case"] == row["id"]),
            "qualification did not finish its case readers")
    require(json.loads(checked_bytes(directory / "case-result.json")) == row, "stored case result changed")
    for process in ("native", "adapter"):
        record = row[process]
        require(json.loads(checked_bytes(directory / process / "process.json")) == record, "process observation changed")
        observed = record["observation"]
        require(observed["termination"] == "exited" and observed["child_reaped"] and observed["stdin_complete"]
                and observed["signal"] is None and observed["termination_error"] is None, "unresolved child or transfer")
        for stream in ("stdout", "stderr"):
            ref = record[stream]
            data = checked_bytes(directory / process / (stream + ".raw"), ref)
            if process == "adapter" and stream == "stdout":
                result = json.loads(data)
                require(result == row["neutral_observation"] and result["run_binding_root"] == row["local_transport"]["binding"]
                        and all(result["native_" + key + "_digest"] == row["native"][key]["digest"] for key in ("stdout", "stderr")),
                        "published adapter observation differs from its packet or stored case")
            disposition["protected"].append(ref["path"])
    request = checked_bytes(directory / "request.json", row["request"])
    checked_bytes(directory / "local-transport.input", row["local_transport"])
    protected = [directory / name for name in ("request.json", "case-result.json", "native/process.json",
                 "adapter/process.json", "local-transport.input", "rust-work.json")]
    disposition["protected"].extend(map(str, protected))
    header = row["capture_header"]
    require(header["source_digests"] == header["final_source_digests"] and len(header["binaries"]) == 1
            and all(item["digest"] == item["final_digest"] for item in [*header["binaries"], *header["tool_observations"].values()]),
            "native inputs or images drifted")
    expected_run = 0 if row["id"] == "success" else 100
    stages = header["stages"]
    require([stage["role"] for stage in stages] == ["cargo_version", "rustc_version", "nextest_version", "metadata", "binaries", "list", "run"]
            and all(stage["termination"] == {"error": None, "exit_code": expected_run if stage["role"] == "run" else 0, "signal": None}
                    for stage in stages), "native effects are unresolved")
    registration = directory / "rust-work.json"
    with os.fdopen(os.open(registration, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as control:
        require(stat.S_ISREG(os.fstat(control.fileno()).st_mode), "producer control is not a regular file")
        fcntl.flock(control, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(os.path.samestat(os.fstat(control.fileno()), registration.lstat()), "producer control changed")
        record = json.loads(checked_bytes(registration, row["rust_work"]))
        require(record["version"] == 1 and record["request_digest"] == digest(request)
                and record["packet_digest"] == row["native"]["stdout"]["digest"], "unacknowledged Rust work transfer")
        batch = record["work"]
        require(isinstance(batch, dict) and "members" in batch, "Rust producer could not identify the work")
        work = directory / "native-work"
        require(batch["root"] == str(work), "different Rust work generation")
        check_directory(work, batch["identity"])
        binding = encode({"packet": record["packet_digest"], "registration": row["rust_work"]["digest"],
                          "case": digest(encode(row)), "work": batch["identity"]})
        retire_work(work, batch, binding, disposition)


def read_qualification_report(report_path):
    require(report_path.is_absolute() and report_path.name == "qualification-report.json", "expected an absolute qualification report")
    report = json.loads(checked_bytes(report_path))
    require(report["kind"] == "reference_format_qualification_report" and report["authority"] is False,
            "unknown qualification result")
    return report


def receive_rust_work(report_path, report=None):
    if report is None:
        report = read_qualification_report(report_path)
    observations = []
    for row in report["native_cases"]:
        if row["language"] != "rust":
            continue
        require(row["id"] in ("success", "failure"), "unknown Rust case")
        directory = report_path.parent / "rust" / row["id"]
        observation = {"case": row["id"], "protected": [str(report_path)], "released": [], "holds": []}
        try:
            receive_rust_case(directory, row, report, observation)
        except (OSError, ValueError, TypeError, KeyError) as error:
            observation["holds"].append({"path": str(directory / "native-work"), "reason": str(error)})
        observation["status"] = "held" if observation["holds"] else "released"
        observation["next"] = "resolve the original hold then reopen this qualification report" if observation["holds"] else None
        observations.append(observation)
    return observations


def run_case(language, recipe, args, root, output, no_tools, recipes, rust_environment, consumers):
    directory = output / language / recipe["id"]
    directory.mkdir(mode=0o700)
    request = request_for(language, recipe, args, root, directory, no_tools, recipes, rust_environment)
    request_path = directory / "request.json"
    save_json(request_path, request)
    environment = {"PATH": str(no_tools), "PYTHONDONTWRITEBYTECODE": "1"} if language == "python" else dict(rust_environment)
    native_argv = [args.python, "-B", str(root / "python" / "capture.py"), "--request", str(request_path), "--managed-packet", str(directory / "native" / "stdout.raw")] if language == "python" else [args.rust_binary, "capture-nextest", "--request", str(request_path), "--qualification-work"]
    native, stdout, stderr = run_process(native_argv, root, environment, directory / "native")
    row = {"language": language, "id": recipe["id"], "classification": "real_native_case", "request": artifact(request_path), "native": native, "expected_native_exit": recipe["exit_code"], "expected_rows": recipe["expected_rows"], "status": "failed"}
    held = None
    try:
        require(b"\n" in stdout,
                "native capture packet missing; exit=" + str(native["observation"]["exit_code"])
                + "; original stderr: " + native["stderr"]["path"])
        if language == "rust":
            row["rust_work"] = artifact(directory / "rust-work.json")
        header, chunks = capture_chunks(stdout)
        row["capture_header"] = header
        # Index the original packet without copying every raw chunk again.
        row["original_chunks"] = []
        offset = len(stdout.split(b"\n", 1)[0]) + 1
        for name, data in chunks.items():
            require(re.fullmatch(r"[a-z_]+(?:\.[a-z]+)?", name) is not None, "unsafe chunk name")
            row["original_chunks"].append({"name": name, "container": native["stdout"]["path"], "offset": offset, "bytes": len(data), "digest": digest(data)})
            offset += len(data)
        trigger = python_trigger(recipe["id"], chunks, recipes) if language == "python" else rust_trigger(recipe["id"], chunks, recipes)
        row["known_fixture_observation"] = trigger
        transport, binding = local_transport(native, stdout, stderr, language, recipe["id"])
        transport_path = directory / "local-transport.input"
        transport_path.write_bytes(transport)
        row["local_transport"] = {"authority": False, "scope": "offline_format_transport_fixture_not_public_journey", "binding": binding, **artifact(transport_path)}
        adapted, neutral_raw, _ = run_process(adapter_command(language, args, root), root, environment, directory / "adapter", transport, role="adapter")
        row["adapter"] = adapted
        result = json.loads(neutral_raw)
        require(isinstance(result, dict) and result.get("protocol") == "keelume/1" and result.get("kind") == "neutral_evidence_observation" and result.get("schema_version") == 1, "adapter did not emit the expected neutral wire")
        row["neutral_observation"] = result
        expected = ordinary_rows(language, recipes) if recipe["expected_rows"] == "ordinary" else []
        matched = native["observation"]["exit_code"] == recipe["exit_code"] and trigger["intended_trigger_seen"] and adapted["observation"]["exit_code"] == 0 and result.get("run_binding_root") == binding and result.get("native_stdout_digest") == digest(stdout) and result.get("native_stderr_digest") == digest(stderr) and known_rows(result, expected)
        row["status"] = "matched" if matched else "failed"
        if consumers and matched:
            held = {"native": native, "result": result, "expected": expected, "trigger": trigger}
            if any(control["expected"] != "known_case_oracle_rejection" for control in consumers):
                held.update(stderr=stderr, header=header, chunks=chunks, environment=environment)
    except (ValueError, KeyError, TypeError, OSError) as error:
        row["error"] = str(error)
    save_json(directory / "case-result.json", row)
    return row, held


def derive_python_input(control, original):
    chunks = dict(original["chunks"])
    raw = chunks["reportlog"]
    if control == "truncated-reportlog":
        chunks["reportlog"] = raw[:-1]
    else:
        events = [json.loads(line) for line in raw.splitlines()]
        if control in ("missing-call", "duplicate-call"):
            index = next(i for i, event in enumerate(events) if event.get("$report_type") == "TestReport" and event.get("when") == "call")
            if control == "missing-call":
                del events[index]
            else:
                events.insert(index, copy.deepcopy(events[index]))
        elif control == "unknown-event":
            events.insert(1, {"$report_type": "UnqualifiedImportantEvent"})
        else:
            raise QualificationFailure("unsupported derived input recipe")
        chunks["reportlog"] = b"".join(encode(event) + b"\n" for event in events)
    return repack(original["header"], chunks)


def run_derived(language, recipe, original, args, root, output, recipes):
    directory = output / language / ("derived-" + recipe["id"])
    directory.mkdir(mode=0o700)
    row = {"language": language, "id": recipe["id"], "classification": "derived_control_not_native_execution", "source_case": recipe["source"], "mutation": recipe["mutation"], "status": "failed"}
    if original is None:
        row["error"] = "intended native source case was not established; control was not run"
        save_json(directory / "control-result.json", row)
        return row
    row["source_stdout_digest"] = original["native"]["stdout"]["digest"]
    row["source_stderr_digest"] = original["native"]["stderr"]["digest"]
    if recipe["expected"] == "known_case_oracle_rejection":
        altered = copy.deepcopy(original["result"])
        if recipe["id"] == "excluded-ignored-to-passed":
            if not original["trigger"].get("excluded_ignored_seen_in_native_inventory"):
                row["error"] = "native ignored inventory observation missing; variant not run"
                save_json(directory / "control-result.json", row)
                return row
            ignored = recipes["rust"]["excluded_ignored"]
            altered["tests"].append({"verification_id": "V-A", "test_id": ignored["binary_id"] + "$" + ignored["name"], "termination": "passed", "assertions": 1})
        else:
            altered["tests"] = ordinary_rows(language, recipes)
        path = directory / "deliberately-incorrect-adapter-output.json"
        row["derived_output"] = save_json(path, altered)
        row["variant_kind"] = "serialized_adapter_output_variant_not_an_executed_native_result"
        row["original_binding_and_digests_preserved"] = all(altered[key] == original["result"][key] for key in ("run_binding_root", "native_stdout_digest", "native_stderr_digest"))
        row["status"] = "matched" if row["original_binding_and_digests_preserved"] and not known_rows(altered, original["expected"]) else "failed"
    else:
        derived = derive_python_input(recipe["id"], original)
        transport, binding = local_transport(original["native"], derived, original["stderr"], language, recipe["id"])
        path = directory / "derived-local-transport.input"
        path.write_bytes(transport)
        row["derived_input"] = {"authority": False, "native_bytes": "deliberately altered from named original; not a native execution", **artifact(path)}
        executed, stdout, _ = run_process(adapter_command(language, args, root), root, original["environment"], directory / "adapter", transport, role="adapter")
        row["adapter"] = executed
        row["local_binding"] = binding
        row["status"] = "matched" if executed["observation"]["exit_code"] not in (None, 0) and not stdout.strip() else "failed"
    save_json(directory / "control-result.json", row)
    return row


def coordinator():
    return {"python": platform.python_version(), "executable": str(pathlib.Path(sys.executable).resolve()),
            "source": artifact(pathlib.Path(__file__))}


def check_reopen(report, languages, args, root, recipes, qualification, rust_environment):
    """Match the complete published selection and original invocation before retiring any case."""
    require(report["coordinator"] == coordinator()
            and report["inputs"] == [artifact(root / name) for name in ("qualification.json", "format-fixtures.json")],
            "different qualification source or recipe inputs")
    require("ended_unix_ms" in report, "qualification result is incomplete")
    executables = {"python": args.python, "rust": args.rust_binary}
    tool_digests = {}
    for language in languages:
        for source in qualification["languages"][language]["sources"]:
            require(digest((root / source["path"]).read_bytes()) == source["digest"],
                    "qualification source changed: " + source["path"])
        tools = [executables[language]]
        if language == "rust":
            tools.extend((args.cargo, args.rustc, args.nextest))
        for tool in tools:
            tool_digests[tool] = digest(pathlib.Path(tool).read_bytes())

    for group in ("native_cases", "derived_controls"):
        expected = [(language, recipe) for language in languages for recipe in recipes[language][group]]
        rows = report[group]
        require([(row["language"], row["id"]) for row in rows] == [(lang, recipe["id"]) for lang, recipe in expected],
                "different qualification selection: " + group)
        for row, (language, recipe) in zip(rows, expected):
            base = args.output / language
            if group == "derived_controls":
                result = base / ("derived-" + recipe["id"]) / "control-result.json"
            else:
                directory = base / recipe["id"]
                result = directory / "case-result.json"
                request = request_for(language, recipe, args, root, directory,
                                      args.output / "no-external-tools", recipes, rust_environment)
                launch = row["native"]["observation"]["launch"]
                tool = executables[language]
                require(json.loads(checked_bytes(directory / "request.json", row["request"])) == request
                        and launch["executable"] == tool and launch["executable_digest"] == tool_digests[tool],
                        "existing qualification was run with different inputs")
                if language == "rust" and "capture_header" in row:
                    for name in ("cargo", "rustc", "nextest"):
                        original = row["capture_header"]["tool_observations"][name]
                        tool = getattr(args, name)
                        require(original["path"] == tool and original["digest"] == tool_digests[tool],
                                "different Rust tool: " + name)
            require(json.loads(checked_bytes(result)) == row, "published result differs from " + str(result))
    matched = all(row["status"] == "matched" for row in report["native_cases"] + report["derived_controls"])
    require(report["status"] == ("matched_expected_cases" if matched else "mismatch_or_incomplete"),
            "qualification status differs from the completed cases")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--language", choices=("python", "rust", "both"))
    operation.add_argument("--receive-rust-work", type=pathlib.Path, help="reopen the original managed Rust qualification transfer without running any native stage")
    parser.add_argument("--output", type=pathlib.Path, help="new durable output directory, or the original completed Rust or mixed qualification to reopen")
    parser.add_argument("--python", help="absolute CPython 3.12 environment entry with locked pytest dependencies")
    parser.add_argument("--rust-binary", help="absolute prebuilt standalone keelume-reference-evidence")
    parser.add_argument("--cargo", help="absolute actual pinned cargo entry, not rustup dispatch")
    parser.add_argument("--rustc", help="absolute actual pinned rustc entry, not rustup dispatch")
    parser.add_argument("--nextest", help="absolute cargo-nextest 0.9.140 entry")
    parser.add_argument("--target", help="actual supported Rust target, for example aarch64-apple-darwin")
    parser.add_argument("--rust-environment", type=pathlib.Path, help="JSON object of explicitly selected Rust environment values")
    args = parser.parse_args()
    root = pathlib.Path(__file__).resolve().parent
    languages = ["python", "rust"] if args.language == "both" else [args.language]
    try:
        if args.receive_rust_work:
            observations = receive_rust_work(args.receive_rust_work)
            print(json.dumps(observations))
            return 0 if observations and all(o["status"] == "released" for o in observations) else 1
        require(args.output is not None, "--output is required")
        if "python" in languages:
            require(args.python is not None, "--python is required")
            args.python = executable(args.python)
        rust_environment = {}
        if "rust" in languages:
            for name in ("rust_binary", "cargo", "rustc", "nextest"):
                require(getattr(args, name) is not None, "--" + name.replace("_", "-") + " is required")
                setattr(args, name, executable(getattr(args, name)))
            require(args.target and args.rust_environment, "--target and --rust-environment are required")
            rust_environment = read_json(args.rust_environment)
            require(isinstance(rust_environment, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in rust_environment.items()), "invalid explicit Rust environment")
        recipes = read_json(root / "format-fixtures.json")
        require(recipes.get("schema_version") == 1 and recipes.get("kind") == "reference_format_recipes", "unsupported recipes")
        qualification = read_json(root / "qualification.json")
        require(qualification.get("schema_version") == 1 and qualification.get("kind") == "reference_evidence_qualification", "unsupported qualification")
        output = args.output
        if "rust" in languages and output.is_absolute() and (output / "qualification-report.json").is_file():
            report_path = output / "qualification-report.json"
            original = read_qualification_report(report_path)
            check_reopen(original, languages, args, root, recipes, qualification, rust_environment)
            observed = receive_rust_work(report_path, original)
            print(json.dumps({"report": str(report_path), "status": original["status"],
                              "scope": original["scope"], "rust_work": observed, "reopened": True}))
            return 0 if original["status"] == "matched_expected_cases" and all(o["status"] == "released" for o in observed) else 1
        require(output.is_absolute() and not output.exists() and not output.is_symlink() and output.parent.is_dir(), "--output must be a new absolute directory with existing parent")
        output.mkdir(mode=0o700)
        no_tools = output / "no-external-tools"
        no_tools.mkdir(mode=0o700)
        report = {"schema_version": 1, "kind": "reference_format_qualification_report", "scope": "offline_format_only_not_product_Evidence", "authority": False, "started_unix_ms": time.time_ns() // 1_000_000, "platform": {"system": platform.system(), "release": platform.release(), "machine": platform.machine()}, "coordinator": coordinator(), "inputs": [artifact(root / "qualification.json"), artifact(root / "format-fixtures.json")], "native_cases": [], "derived_controls": [], "unit_contracts": [], "python_path_observation": {"path": str(no_tools), "resolution": {name: shutil.which(name, path=str(no_tools)) for name in ("cargo", "rustc", "node")}, "scope": "explicit PATH resolution, not process confinement"}, "not_claimed": recipes["not_claimed"], "status": "incomplete"}
        report_path = output / "qualification-report.json"
        save_json(report_path, report)
        for language in languages:
            (output / language).mkdir(mode=0o700)
            held = {}
            controls = recipes[language]["derived_controls"]
            remaining = Counter(control["source"] for control in controls)
            for recipe in recipes[language]["native_cases"]:
                consumers = [control for control in controls if control["source"] == recipe["id"]]
                case_row, originals = run_case(language, recipe, args, root, output, no_tools, recipes, rust_environment, consumers)
                report["native_cases"].append(case_row)
                if originals is not None:
                    held[recipe["id"]] = originals
                del originals
                save_json(report_path, report)
            for recipe in controls:
                source = recipe["source"]
                report["derived_controls"].append(run_derived(language, recipe, held.get(source), args, root, output, recipes))
                remaining[source] -= 1
                if remaining[source] == 0:
                    held.pop(source, None)
                save_json(report_path, report)
            report["unit_contracts"].append({"language": language, "status": "not_run_by_this_format_tool", "coverage": recipes[language]["unit_contract_coverage"]})
        checks = report["native_cases"] + report["derived_controls"]
        report["status"] = "matched_expected_cases" if checks and all(row["status"] == "matched" for row in checks) else "mismatch_or_incomplete"
        report["ended_unix_ms"] = time.time_ns() // 1_000_000
        save_json(report_path, report)
        summary = {"report": str(report_path), "status": report["status"], "scope": report["scope"]}
        if "rust" in languages:
            summary["rust_work"] = receive_rust_work(report_path)
        print(json.dumps(summary))
        return 0 if report["status"] == "matched_expected_cases" else 1
    except (QualificationFailure, OSError, ValueError, TypeError, KeyError) as error:
        print("format qualification failed: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
