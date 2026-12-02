#!/usr/bin/env python3
"""Strict adapter for this fixed pytest reference; Evidence policy stays in Core."""
import argparse
import hashlib
import io
import json
import pathlib
import re
import sys

VERSION = "keelume-pytest-adapter/1"
CAPTURE_VERSION = "keelume-pytest-reference/1"
PINS = {"implementation": "CPython", "python": "3.12", "pytest": "9.1.1", "pytest_reportlog": "1.0.0"}
CHUNKS = ("reportlog", "snapshot", "stdout", "stderr")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


class InvalidEvidence(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise InvalidEvidence(message)


def sha256(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON member: " + key)
        result[key] = value
    return result


def strict_json(data):
    try:
        if isinstance(data, bytes):
            data = data.decode("utf-8")
        return json.loads(data, object_pairs_hook=_object,
                          parse_constant=lambda value: (_ for _ in ()).throw(InvalidEvidence("nonfinite JSON")))
    except (ValueError, UnicodeError) as error:
        raise InvalidEvidence("invalid JSON: " + str(error)) from error


def fields(value, expected, label):
    require(isinstance(value, dict) and set(value) == set(expected), "invalid " + label + " fields")


def integer(value, minimum=0):
    return type(value) is int and minimum <= value <= 2**64 - 1


def string(value):
    return isinstance(value, str) and bool(value.strip()) and "\x00" not in value


def strings(value):
    return isinstance(value, list) and all(string(item) for item in value)


def digest(value):
    return isinstance(value, str) and DIGEST.fullmatch(value) is not None


def json_lines(raw):
    require(bool(raw) and raw.endswith(b"\n"), "missing/truncated JSONL")
    return [strict_json(line) for line in raw.splitlines()]


def qualification_section(document):
    fields(document, ("schema_version", "kind", "languages"), "qualification")
    require(type(document["schema_version"]) is int and document["schema_version"] == 1 and document["kind"] == "reference_evidence_qualification", "unsupported qualification")
    require(isinstance(document["languages"], dict), "invalid qualification languages")
    section = document["languages"].get("python")
    fields(section, ("profile", "pins", "sources", "tests"), "Python qualification")
    require(section["profile"] == "reference" and section["pins"] == PINS, "unsupported Python profile/pins")
    sources = section["sources"]
    require(isinstance(sources, list) and bool(sources), "missing source mapping")
    seen = set()
    for row in sources:
        fields(row, ("path", "digest"), "source")
        path = pathlib.PurePosixPath(row["path"]) if string(row["path"]) else None
        require(path is not None and not path.is_absolute() and ".." not in path.parts and str(path) == row["path"], "invalid source path")
        require(row["path"] not in seen and digest(row["digest"]), "duplicate/unbound source")
        seen.add(row["path"])
    needed = {"python/" + name for name in ("adapter.py", "capture.py", "conftest.py", "pytest.ini", "requirements.lock", "test_reference.py")}
    require(needed <= seen, "missing necessary Python source binding")
    require(isinstance(section["tests"], list) and bool(section["tests"]), "missing test mapping")
    nodes = set()
    for row in section["tests"]:
        fields(row, ("verification_id", "node_id", "assertions"), "test mapping")
        require(string(row["verification_id"]) and string(row["node_id"]) and row["node_id"] not in nodes, "invalid/duplicate test mapping")
        require(integer(row["assertions"], 1), "assertion count must be a positive exact integer")
        nodes.add(row["node_id"])
    return section


def decode_outer(raw):
    stream = io.BytesIO(raw)
    line = stream.readline()
    require(line.endswith(b"\n"), "missing outer header delimiter")
    header = strict_json(line)
    fields(header, ("schema_version", "kind", "run_binding_root", "native", "stdout_length", "stderr_length"), "Core header")
    require(type(header["schema_version"]) is int and header["schema_version"] == 1 and header["kind"] == "evidence_adapter_input" and digest(header["run_binding_root"]), "unsupported Core header")
    native = header["native"]
    fields(native, ("schema_version", "kind", "role", "launch", "started_unix_ms", "ended_unix_ms", "elapsed_ms", "termination", "exit_code", "signal", "child_reaped", "termination_error", "stdin_complete", "stdout", "stderr"), "native observation")
    require(type(native["schema_version"]) is int and native["schema_version"] == 1 and native["kind"] == "evidence_process_observation" and native["role"] == "native", "invalid native observation identity")
    launch = native["launch"]
    fields(launch, ("executable", "argv", "cwd", "environment", "executable_digest", "pid", "spawn_error"), "native launch")
    require(string(launch["executable"]) and strings(launch["argv"]) and string(launch["cwd"]) and digest(launch["executable_digest"]), "invalid native launch")
    require(isinstance(launch["environment"], dict) and all(string(k) and isinstance(v, str) for k, v in launch["environment"].items()), "invalid native environment")
    require(integer(launch["pid"], 1) and launch["spawn_error"] is None, "native was not launched")
    require(all(integer(native[key]) for key in ("started_unix_ms", "ended_unix_ms", "elapsed_ms")) and native["ended_unix_ms"] >= native["started_unix_ms"], "invalid native timing")
    require(native["termination"] == "exited" and native["child_reaped"] is True and native["stdin_complete"] is True and native["termination_error"] is None, "outer native incomplete")
    require((type(native["exit_code"]) is int and native["signal"] is None) or (native["exit_code"] is None and integer(native["signal"], 1)), "invalid native exit")
    chunks = []
    for name in ("stdout", "stderr"):
        length = header[name + "_length"]
        observed = native[name]
        fields(observed, ("bytes_observed", "bytes_retained", "eof", "capture_error", "limit_exceeded", "digest", "digest_scope"), "Core stream")
        require(integer(length) and integer(observed["bytes_observed"]) and integer(observed["bytes_retained"]), "invalid stream length")
        require(observed["bytes_observed"] == observed["bytes_retained"] == length and observed["eof"] is True and observed["capture_error"] is None and observed["limit_exceeded"] is False and observed["digest_scope"] == "complete", "incomplete Core stream")
        require(length <= len(raw), "declared stream length exceeds available packet")
        data = stream.read(length)
        require(len(data) == length and digest(observed["digest"]) and sha256(data) == observed["digest"], "Core stream length/digest mismatch")
        chunks.append(data)
    require(stream.read(1) == b"", "trailing Core bytes")
    return header, chunks[0], chunks[1]


def decode_capture(raw):
    stream = io.BytesIO(raw)
    line = stream.readline()
    require(line.endswith(b"\n"), "missing capture header delimiter")
    header = strict_json(line)
    fields(header, ("schema_version", "kind", "wrapper_version", "profile", "tool_observations", "source_digests", "source_digests_after", "environment", "argv", "cwd", "selected_tests", "child", "chunks"), "capture header")
    require(type(header["schema_version"]) is int and header["schema_version"] == 1 and header["kind"] == "pytest_reference_capture" and header["wrapper_version"] == CAPTURE_VERSION, "unsupported capture")
    require(isinstance(header["chunks"], list) and len(header["chunks"]) == len(CHUNKS), "invalid capture chunks")
    chunks = {}
    for expected, descriptor in zip(CHUNKS, header["chunks"]):
        fields(descriptor, ("name", "length", "digest"), "capture chunk")
        require(descriptor["name"] == expected and integer(descriptor["length"]) and digest(descriptor["digest"]), "invalid capture chunk descriptor")
        require(descriptor["length"] <= len(raw), "declared chunk length exceeds available packet")
        data = stream.read(descriptor["length"])
        require(len(data) == descriptor["length"] and sha256(data) == descriptor["digest"], "capture chunk mismatch")
        chunks[expected] = data
    require(stream.read(1) == b"", "trailing capture bytes")
    return header, chunks


def collection_snapshot(raw):
    events = json_lines(raw)
    require(bool(events) and isinstance(events[0], dict) and events[0].get("kind") == "collection_start", "missing collection start")
    start = events[0]
    fields(start, ("schema_version", "kind", "optimize", "tool_observations", "invocation_args"), "collection start")
    require(type(start["schema_version"]) is int and start["schema_version"] == 1 and integer(start["optimize"]) and strings(start["invocation_args"]), "invalid collection start")
    collected, deselected, selected = [], [], None
    for event in events[1:]:
        require(isinstance(event, dict), "invalid collection event")
        if event.get("kind") == "itemcollected":
            fields(event, ("kind", "node_id"), "itemcollected")
            require(selected is None and string(event["node_id"]), "late/invalid itemcollected")
            collected.append(event["node_id"])
        elif event.get("kind") == "deselected":
            fields(event, ("kind", "node_ids"), "deselected")
            require(selected is None and strings(event["node_ids"]), "late/invalid deselected")
            deselected.extend(event["node_ids"])
        elif event.get("kind") == "collection_finish":
            fields(event, ("kind", "selected"), "collection finish")
            require(selected is None and strings(event["selected"]), "repeated/invalid collection finish")
            selected = event["selected"]
        else:
            raise InvalidEvidence("unknown collection snapshot event")
    require(selected is not None, "missing collection finish")
    require(len(set(collected)) == len(collected) and len(set(deselected)) == len(deselected) and len(set(selected)) == len(selected), "duplicate collection node")
    require(set(deselected).isdisjoint(selected) and set(collected) == set(deselected) | set(selected), "collection accounting mismatch")
    require([node for node in collected if node not in set(deselected)] == selected, "selected order differs from collection")
    return start, collected, deselected, selected


def parse_reportlog(raw, selected):
    """Observe reportlog phases; never infer assertion counts from a passed event."""
    events = json_lines(raw)
    require(len(events) >= 2 and isinstance(events[0], dict) and isinstance(events[-1], dict) and events[0].get("$report_type") == "SessionStart" and events[-1].get("$report_type") == "SessionFinish", "missing session boundaries")
    fields(events[0], ("$report_type", "pytest_version"), "session start")
    fields(events[-1], ("$report_type", "exitstatus"), "session finish")
    require(events[0]["pytest_version"] == PINS["pytest"], "reportlog pytest version mismatch")
    phases = {node: [] for node in selected}
    collection_count = 0
    collection_ok = True
    reasons = []
    for event in events[1:-1]:
        require(isinstance(event, dict), "invalid reportlog event")
        kind = event.get("$report_type")
        if kind == "CollectReport":
            collection_count += 1
            require(event.get("result", "missing") is None, "unsupported collection result representation")
            require(string(event.get("nodeid", "")) or event.get("nodeid") == "", "invalid collection node")
            require(event.get("outcome") in ("passed", "failed", "skipped"), "unknown collection outcome")
            if event["outcome"] != "passed":
                collection_ok = False
                reasons.append("collection " + event["outcome"] + ": " + event["nodeid"])
        elif kind == "TestReport":
            node = event.get("nodeid")
            require(node in phases, "result for unselected/unknown node")
            require(event.get("when") in ("setup", "call", "teardown") and event.get("outcome") in ("passed", "failed", "skipped"), "unknown test phase/outcome")
            phases[node].append(event)
        elif kind == "WarningMessage":
            fields(event, ("$report_type", "category", "filename", "lineno", "message", "when", "location"), "warning event")
            require(event["when"] in ("config", "collect", "runtest") and string(event["filename"]) and integer(event["lineno"], 1) and string(event["message"]), "invalid warning event")
        else:
            raise InvalidEvidence("unknown/extra important reportlog event: " + str(kind))
    require(collection_count > 0, "missing collection reports")
    finish = events[-1]
    require(type(finish.get("exitstatus")) is int and 0 <= finish["exitstatus"] <= 5, "unknown pytest exit status")
    for node, reports in phases.items():
        order = [report["when"] for report in reports]
        require(order in (["setup", "call", "teardown"], ["setup", "teardown"]), "missing/repeated/out-of-order test phase: " + node)
        if order == ["setup", "teardown"]:
            require(reports[0]["outcome"] != "passed", "successful setup missing call: " + node)
        for report in reports:
            if report["outcome"] != "passed" or "wasxfail" in report:
                reasons.append(node + " " + report["when"] + " " + report["outcome"] + (" wasxfail" if "wasxfail" in report else ""))
    return {"exitstatus": finish["exitstatus"], "collection_ok": collection_ok, "all_passed": collection_ok and not reasons and bool(selected), "reasons": reasons, "phases": phases}


def tool_versions(observations):
    fields(observations, ("python", "pytest", "pytest_reportlog"), "tool observations")
    for key, value in observations.items():
        fields(value, ("version", "source", "path", "digest"), "tool version")
        require(string(value["version"]) and string(value["source"]) and string(value["path"]) and digest(value["digest"]), "invalid tool observation")
    python = observations["python"]["version"]
    require(re.fullmatch(r"CPython 3\.12\.\d+", python) is not None, "unsupported Python version")
    require(observations["pytest"]["version"] == PINS["pytest"] and observations["pytest_reportlog"]["version"] == PINS["pytest_reportlog"], "unsupported pytest/reportlog version")
    require(all(value["source"] == "same_pytest_process" for value in observations.values()), "tool versions are not same-process observations")


def adapt_bytes(raw, qualification):
    section = qualification_section(qualification)
    outer, native_stdout, native_stderr = decode_outer(raw)
    header, chunks = decode_capture(native_stdout)
    require(header["profile"] == section["profile"] and header["source_digests"] == section["sources"] == header["source_digests_after"], "source/profile mapping mismatch or drift")
    start, collected, deselected, selected = collection_snapshot(chunks["snapshot"])
    require(start["tool_observations"] == header["tool_observations"], "tool observation mismatch")
    tool_versions(header["tool_observations"])
    require(strings(header["argv"]) and len(header["argv"]) >= 3 and header["argv"][1:3] == ["-B", "-m"], "invalid capture argv")
    require(start["invocation_args"] == header["argv"][4:], "pytest invocation differs from captured argv")
    argv = header["argv"]
    require(string(header["cwd"]) and pathlib.Path(header["cwd"]).is_absolute(), "invalid pytest cwd")
    cwd = pathlib.Path(header["cwd"])
    require(len(argv) >= 19 and argv[3:12] == ["pytest", "-p", "pytest_reportlog.plugin", "-p", "conftest", "--noconftest", "-p", "no:cacheprovider", "-c"], "injected pytest plugin/config options")
    require(argv[12:17] == [str(cwd / "pytest.ini"), "--confcutdir", str(cwd), "--assert=plain", "--report-log"] and pathlib.Path(argv[17]).is_absolute() and argv[18] == "test_reference.py", "unbound pytest config/fixture")
    tail = argv[19:]
    require(len(tail) % 2 == 0 and all(tail[index] == "--deselect" and string(tail[index + 1]) for index in range(0, len(tail), 2)), "unsupported pytest arguments")
    require(tail[1::2] == deselected, "deselection command/snapshot mismatch")
    require(strings(header["selected_tests"]) and len(set(header["selected_tests"])) == len(header["selected_tests"]), "invalid requested selection")
    environment = header["environment"]
    require(isinstance(environment, dict) and environment.get("PYTEST_DISABLE_PLUGIN_AUTOLOAD") == "1" and environment.get("PYTHONDONTWRITEBYTECODE") == "1", "plugin/config environment not pinned")
    require(not any(key in environment for key in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTHONPATH", "PYTHONHOME", "PYTHONOPTIMIZE")), "injected Python/pytest configuration")
    child = header["child"]
    fields(child, ("termination", "exit_code", "signal", "error"), "pytest child")
    require(child["termination"] == "exited" and type(child["exit_code"]) is int and child["signal"] is None and child["error"] is None, "pytest child unknown/incomplete")
    parsed = parse_reportlog(chunks["reportlog"], selected)
    require(parsed["exitstatus"] == child["exit_code"], "session/child exit disagreement")
    require(not parsed["collection_ok"] or header["selected_tests"] == selected, "requested/observed selection mismatch")
    mapping = {row["node_id"]: row for row in section["tests"]}
    limitations = ["Assertion counts are exact inferences for reviewed fixed-source control flow and this complete ordinary success, not runtime counters or lower bounds.", "Tool observations are same-process self-reports; this adapter does not authenticate arbitrary tools or decide Evidence satisfaction."]
    tests = []
    complete = parsed["all_passed"] and child["exit_code"] == 0 and outer["native"]["exit_code"] == 0 and start["optimize"] == 0
    if complete:
        for node in selected:
            if node in mapping:
                row = mapping[node]
                tests.append({"verification_id": row["verification_id"], "test_id": node, "termination": "passed", "assertions": row["assertions"]})
            else:
                limitations.append("Unknown reference test; assertion count unobserved and row omitted: " + node)
    else:
        limitations.append("No test rows: complete ordinary session success/exit/optimize premise was not met; assertion counts unobserved. " + json.dumps({"child_exit": child["exit_code"], "outer_exit": outer["native"]["exit_code"], "optimize": start["optimize"], "selected": selected, "native_results": parsed["reasons"]}, sort_keys=True))
    return {"protocol": "keelume/1", "schema_version": 1, "kind": "neutral_evidence_observation", "run_binding_root": outer["run_binding_root"], "native_stdout_digest": sha256(native_stdout), "native_stderr_digest": sha256(native_stderr), "native_version": {"status": "observed", "value": header["wrapper_version"], "source": "native_self_report"}, "adapter_version": {"status": "observed", "value": VERSION, "source": "adapter_self_report"}, "tests": tests, "limitations": limitations}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qualification", required=True, type=pathlib.Path)
    args = parser.parse_args()
    try:
        result = adapt_bytes(sys.stdin.buffer.read(), strict_json(args.qualification.read_bytes()))
    except (InvalidEvidence, OSError, TypeError, KeyError) as error:
        print("pytest adapter rejected: " + str(error), file=sys.stderr)
        return 2
    print(json.dumps(result, separators=(",", ":"), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
