"""Derived packet controls, not substitutes for qualification's real pytest runs."""
import copy
import json
import pathlib
import unittest

import adapter
import capture

NODES = ["test_reference.py::test_arithmetic", "test_reference.py::test_text"]


def encoded(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def lines(values):
    return b"".join(encoded(value) + b"\n" for value in values)


def qualification():
    return {"schema_version": 1, "kind": "reference_evidence_qualification", "languages": {"python": {"profile": "reference", "pins": dict(adapter.PINS), "sources": [{"path": "python/" + name, "digest": adapter.sha256(name.encode())} for name in ("adapter.py", "capture.py", "conftest.py", "pytest.ini", "requirements.lock", "test_reference.py")], "tests": [{"verification_id": "V-PY-ARITHMETIC", "node_id": NODES[0], "assertions": 2}, {"verification_id": "V-PY-TEXT", "node_id": NODES[1], "assertions": 3}]}}}


def packet_parts():
    """Explicitly synthetic success-shaped control; never reported as tool output."""
    q = qualification()
    tools = {key: {"version": version, "source": "same_pytest_process", "path": "/observed/" + key, "digest": adapter.sha256(key.encode())} for key, version in (("python", "CPython 3.12.13"), ("pytest", "9.1.1"), ("pytest_reportlog", "1.0.0"))}
    cwd = pathlib.Path("/reference/python")
    argv = capture.selected_command("/observed/python", cwd, pathlib.Path("/raw/reportlog.jsonl"), NODES, NODES)
    snapshot = [{"schema_version": 1, "kind": "collection_start", "optimize": 0, "tool_observations": tools, "invocation_args": argv[4:]}]
    snapshot.extend({"kind": "itemcollected", "node_id": node} for node in NODES)
    snapshot.append({"kind": "collection_finish", "selected": list(NODES)})
    reports = [{"$report_type": "SessionStart", "pytest_version": "9.1.1"}, {"$report_type": "CollectReport", "nodeid": "test_reference.py", "outcome": "passed", "result": None}]
    for node in NODES:
        reports.extend({"$report_type": "TestReport", "nodeid": node, "when": when, "outcome": "passed"} for when in ("setup", "call", "teardown"))
    reports.append({"$report_type": "SessionFinish", "exitstatus": 0})
    header = {"schema_version": 1, "kind": "pytest_reference_capture", "wrapper_version": adapter.CAPTURE_VERSION, "profile": "reference", "tool_observations": tools, "source_digests": q["languages"]["python"]["sources"], "source_digests_after": q["languages"]["python"]["sources"], "environment": {"PATH": "/no-tools", "KEELUME_REFERENCE_CASE": "success", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "PYTHONDONTWRITEBYTECODE": "1", "KEELUME_REFERENCE_SNAPSHOT": "/raw/collection.jsonl"}, "argv": argv, "cwd": str(cwd), "selected_tests": list(NODES), "child": {"termination": "exited", "exit_code": 0, "signal": None, "error": None}}
    return q, header, snapshot, reports


def inner_packet(header, snapshot, reports, stdout=b"native stdout marker\x00\xff", stderr=b"native stderr marker\xff"):
    chunks = {"reportlog": lines(reports), "snapshot": lines(snapshot), "stdout": stdout, "stderr": stderr}
    header = copy.deepcopy(header)
    header["chunks"] = [{"name": name, "length": len(chunks[name]), "digest": adapter.sha256(chunks[name])} for name in adapter.CHUNKS]
    return encoded(header) + b"\n" + b"".join(chunks[name] for name in adapter.CHUNKS)


def outer_packet(stdout, exit_code=0, stderr=b"wrapper stderr marker"):
    def observed(data):
        return {"bytes_observed": len(data), "bytes_retained": len(data), "eof": True, "capture_error": None, "limit_exceeded": False, "digest": adapter.sha256(data), "digest_scope": "complete"}
    native = {"schema_version": 1, "kind": "evidence_process_observation", "role": "native", "launch": {"executable": "/python", "argv": ["capture.py", "--request", "request.json"], "cwd": "/reference", "environment": {}, "executable_digest": adapter.sha256(b"python"), "pid": 123, "spawn_error": None}, "started_unix_ms": 1, "ended_unix_ms": 2, "elapsed_ms": 1, "termination": "exited", "exit_code": exit_code, "signal": None, "child_reaped": True, "termination_error": None, "stdin_complete": True, "stdout": observed(stdout), "stderr": observed(stderr)}
    header = {"schema_version": 1, "kind": "evidence_adapter_input", "run_binding_root": adapter.sha256(b"supplied root: never reconstructed"), "native": native, "stdout_length": len(stdout), "stderr_length": len(stderr)}
    return encoded(header) + b"\n" + stdout + stderr


def adapted(parts, outer_exit=0):
    q, header, snapshot, reports = parts
    return adapter.adapt_bytes(outer_packet(inner_packet(header, snapshot, reports), outer_exit), q)


def check_known_native(case, exit_code, result):
    """Small independent truth oracle used with real qualification originals too."""
    if case == "success":
        if exit_code != 0 or [(row["test_id"], row["termination"], row["assertions"]) for row in result["tests"]] != [(NODES[0], "passed", 2), (NODES[1], "passed", 3)]:
            raise AssertionError("ordinary reference success was not observed")
    elif result["tests"]:
        raise AssertionError("nonordinary known native result was reported as reference success")


class AdapterContract(unittest.TestCase):
    def test_bound_success_preserves_root_bytes_and_precise_counts(self):
        parts = packet_parts()
        inner = inner_packet(*parts[1:])
        outer = outer_packet(inner)
        result = adapter.adapt_bytes(outer, parts[0])
        check_known_native("success", 0, result)
        self.assertEqual(result["run_binding_root"], adapter.sha256(b"supplied root: never reconstructed"))
        self.assertEqual(result["native_stdout_digest"], adapter.sha256(inner))
        self.assertIn("not runtime counters", result["limitations"][0])
        _, chunks = adapter.decode_capture(inner)
        self.assertEqual(chunks["stdout"], b"native stdout marker\x00\xff")
        self.assertEqual(chunks["stderr"], b"native stderr marker\xff")

    def test_complete_native_failure_never_reuses_success_counts(self):
        parts = packet_parts()
        parts[1]["child"]["exit_code"] = 1
        parts[3][3]["outcome"] = "failed"
        parts[3][-1]["exitstatus"] = 1
        result = adapted(parts, 1)
        self.assertEqual(result["tests"], [])
        self.assertIn("assertion counts unobserved", result["limitations"][-1])
        check_known_native("assertion-failure", 1, result)

    def test_setup_skip_and_setup_failure_allow_no_call_but_no_success(self):
        for outcome, exit_code in (("skipped", 0), ("failed", 1)):
            with self.subTest(outcome=outcome):
                parts = packet_parts()
                parts[3][2]["outcome"] = outcome
                del parts[3][3]
                parts[3][-1]["exitstatus"] = exit_code
                parts[1]["child"]["exit_code"] = exit_code
                self.assertEqual(adapted(parts, exit_code)["tests"], [])

    def test_teardown_failure_and_non_strict_xpass_are_not_ordinary_success(self):
        parts = packet_parts()
        parts[3][4]["outcome"] = "failed"
        parts[3][-1]["exitstatus"] = parts[1]["child"]["exit_code"] = 1
        self.assertEqual(adapted(parts, 1)["tests"], [])
        parts = packet_parts()
        parts[3][3]["wasxfail"] = "expected failure"
        self.assertEqual(adapted(parts)["tests"], [])

    def test_optimization_or_outer_failure_blocks_precise_inference(self):
        parts = packet_parts()
        parts[2][0]["optimize"] = 1
        self.assertEqual(adapted(parts)["tests"], [])
        self.assertEqual(adapted(packet_parts(), 7)["tests"], [])

    def test_missing_duplicate_extra_and_unknown_phase_refuse(self):
        for mutation in ("missing", "duplicate", "extra", "unknown", "early_finish"):
            with self.subTest(mutation=mutation):
                parts = packet_parts()
                reports = parts[3]
                if mutation == "missing":
                    del reports[3]
                elif mutation == "duplicate":
                    reports.insert(3, dict(reports[3]))
                elif mutation == "extra":
                    reports[3]["nodeid"] = "other.py::test_other"
                elif mutation == "unknown":
                    reports[3]["when"] = "future_phase"
                else:
                    reports.insert(3, {"$report_type": "SessionFinish", "exitstatus": 0})
                with self.assertRaises(adapter.InvalidEvidence):
                    adapted(parts)

    def test_collection_inventory_preserves_and_rejects_duplicates(self):
        parts = packet_parts()
        parts[2].insert(2, dict(parts[2][1]))
        with self.assertRaisesRegex(adapter.InvalidEvidence, "duplicate collection"):
            adapted(parts)
        parts = packet_parts()
        parts[2].insert(-1, {"kind": "deselected", "node_ids": [NODES[0]]})
        with self.assertRaisesRegex(adapter.InvalidEvidence, "accounting"):
            adapted(parts)

    def test_unknown_ordinary_test_does_not_acquire_fixture_count(self):
        parts = packet_parts()
        unknown = "test_reference.py::test_unknown"
        parts[1]["selected_tests"][0] = unknown
        parts[2][1]["node_id"] = unknown
        parts[2][-1]["selected"][0] = unknown
        for event in parts[3]:
            if event.get("nodeid") == NODES[0]:
                event["nodeid"] = unknown
        result = adapted(parts)
        self.assertEqual([test["test_id"] for test in result["tests"]], [NODES[1]])
        self.assertTrue(any("Unknown reference test" in item for item in result["limitations"]))

    def test_versions_source_and_environment_are_not_tolerated(self):
        for mutation in ("version", "source", "injected", "autoload"):
            with self.subTest(mutation=mutation):
                parts = packet_parts()
                if mutation == "version":
                    parts[1]["tool_observations"]["pytest"]["version"] = "unknown"
                elif mutation == "source":
                    parts[1]["source_digests_after"] = []
                elif mutation == "injected":
                    parts[1]["environment"]["PYTEST_ADDOPTS"] = "-p hidden"
                else:
                    parts[1]["environment"]["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "0"
                with self.assertRaises(adapter.InvalidEvidence):
                    adapted(parts)

    def test_complete_framing_refuses_wrong_digest_length_truncation_and_tail(self):
        parts = packet_parts()
        raw = outer_packet(inner_packet(*parts[1:]))
        header_line, remainder = raw.split(b"\n", 1)
        header = json.loads(header_line)
        for mutation in ("digest", "length", "truncated", "tail", "duplicate_key"):
            with self.subTest(mutation=mutation):
                changed = copy.deepcopy(header)
                if mutation == "digest":
                    changed["native"]["stdout"]["digest"] = adapter.sha256(b"wrong")
                    invalid = encoded(changed) + b"\n" + remainder
                elif mutation == "length":
                    changed["stdout_length"] += 1
                    invalid = encoded(changed) + b"\n" + remainder
                elif mutation == "truncated":
                    invalid = raw[:-1]
                elif mutation == "tail":
                    invalid = raw + b"tail"
                else:
                    invalid = header_line[:-1] + b',"schema_version":1}\n' + remainder
                with self.assertRaises(adapter.InvalidEvidence):
                    adapter.adapt_bytes(invalid, parts[0])

    def test_zero_selection_and_collection_failure_do_not_establish_success(self):
        reports = [{"$report_type": "SessionStart", "pytest_version": "9.1.1"}, {"$report_type": "CollectReport", "nodeid": "test_reference.py", "outcome": "passed", "result": None}, {"$report_type": "SessionFinish", "exitstatus": 5}]
        self.assertFalse(adapter.parse_reportlog(lines(reports), [])["all_passed"])
        reports[1]["outcome"] = "failed"
        reports[-1]["exitstatus"] = 2
        self.assertFalse(adapter.parse_reportlog(lines(reports), [])["all_passed"])

    def test_zero_selection_and_collection_error_are_bound_empty_observations(self):
        parts = packet_parts()
        parts[1]["selected_tests"] = []
        argv = capture.selected_command("/observed/python", pathlib.Path("/reference/python"), pathlib.Path("/raw/reportlog.jsonl"), [], NODES)
        parts[1]["argv"] = argv
        parts[2][0]["invocation_args"] = argv[4:]
        parts[2][-1]["selected"] = []
        parts[2].insert(-1, {"kind": "deselected", "node_ids": list(NODES)})
        parts[3][:] = [parts[3][0], parts[3][1], {"$report_type": "SessionFinish", "exitstatus": 5}]
        parts[1]["child"]["exit_code"] = 5
        self.assertEqual(adapted(parts, 5)["tests"], [])
        parts = packet_parts()
        parts[2][:] = [parts[2][0], {"kind": "collection_finish", "selected": []}]
        parts[3][:] = [parts[3][0], {"$report_type": "CollectReport", "nodeid": "test_reference.py", "outcome": "failed", "result": None}, {"$report_type": "SessionFinish", "exitstatus": 2}]
        parts[1]["child"]["exit_code"] = 2
        self.assertEqual(adapted(parts, 2)["tests"], [])

    def test_injected_command_and_unknown_child_refuse(self):
        parts = packet_parts()
        parts[1]["argv"][7] = "unqualified_plugin"
        parts[2][0]["invocation_args"] = parts[1]["argv"][4:]
        with self.assertRaisesRegex(adapter.InvalidEvidence, "plugin/config"):
            adapted(parts)
        parts = packet_parts()
        parts[1]["child"] = {"termination": "exited", "exit_code": None, "signal": 9, "error": None}
        with self.assertRaisesRegex(adapter.InvalidEvidence, "unknown/incomplete"):
            adapted(parts, 2)

    def test_oracle_rejects_binding_correct_failure_or_skip_to_pass_lies(self):
        success = adapted(packet_parts())
        for case, exit_code in (("assertion-failure", 1), ("skip", 0)):
            with self.subTest(case=case):
                # The unchanged root/digests cannot make this known false
                # outcome truthful. Real qualification supplies real originals.
                with self.assertRaisesRegex(AssertionError, "nonordinary"):
                    check_known_native(case, exit_code, success)


if __name__ == "__main__":
    unittest.main()
