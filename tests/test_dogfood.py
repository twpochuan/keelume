"""Exercise the compiled CLI against committed policy.

    python tests/test_dogfood.py KEELUME           # synthetic checkout on each host
    python tests/test_dogfood.py KEELUME XML LENS  # current HEAD and original native reports
"""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


FIXTURE = Path(__file__).resolve().parent / "fixtures" / "dogfood"
REPOSITORY = FIXTURE.parents[2]
MAX_LINES = 35
FIXTURE_SHA256 = "78845b7e23831429c77aa2120099a356b769762b92bd69069768da8137820bcf"


def expect(holds, message):
    if not holds:
        raise AssertionError(message)


def check_report(text):
    """Validate schema 3 and each result's references into the original inputs."""
    report = json.loads(text)
    version = report.get("schema_version")
    expect(type(version) is int and version == 3, "Expected Keelume check schema 3")
    inputs = report["inputs"]
    for row in report["requirements"]:
        for match in row["matches"]:
            i = match["input_index"]
            expect(type(i) is int and 0 <= i < len(inputs) and inputs[i]["check_id"] == row["check_id"],
                   f"Invalid input index for {row['id']}")
    return report


def check_fixture(fixture=FIXTURE):
    """Require short files, explicit intent headings and no repeated case lists."""
    import tomllib

    digest = hashlib.sha256()
    first_seen = {}
    for path in sorted(fixture.rglob("*.toml"), key=lambda p: p.as_posix()):
        name = path.relative_to(fixture).as_posix()
        text = path.read_text(encoding="utf-8")
        digest.update(f"{name}\0{text}\0".encode())
        lines = text.splitlines()
        expect(len(lines) <= MAX_LINES, f"{name} exceeds {MAX_LINES} lines")
        for intent, spec in tomllib.loads(text).get("verify", {}).items():
            header = f"[verify.{intent}]"
            where = f"{name} {header}"
            expect(header in lines, f"{where} needs a plain header on its own line")
            cases = frozenset(map(tuple, spec.get("cases", [])))
            expect(cases or spec.get("all") is True, f"{where} has no cases")
            key = (spec["check"], cases)
            expect(key not in first_seen, f"{where} repeats the check list of {first_seen.get(key)}")
            first_seen[key] = where
    expect(first_seen, "the fixture holds no check list")
    return digest.hexdigest()


def clean_environment():
    """Keep the caller's tools without inheriting a checkout or an external policy."""
    return {key: value for key, value in os.environ.items()
            if not key.upper().startswith("GIT_") and key.upper() != "KEELUME_DIR"}


def isolated_environment(home):
    environment = clean_environment()
    environment.update(HOME=str(home), USERPROFILE=str(home), XDG_CONFIG_HOME=str(home),
                       GIT_CONFIG_NOSYSTEM="1")
    return environment


def check(executable, checkout, environment, base, expected, sources=None):
    args = [executable, "check", "--base", base, "--head", "HEAD", "--format", "json"]
    for name, path in (sources or {}).items():
        args.extend(["--evidence", f"{name}={path}"])
    result = subprocess.run(args, cwd=checkout, env=environment, capture_output=True, timeout=60)
    expect(result.returncode == expected and not result.stderr,
           f"Expected exit {expected}, received {result.returncode} {result.stderr.decode()}")
    report = check_report(result.stdout)
    print(f"check {base} to HEAD {report['verdict']} exit {result.returncode}")
    return report


def check_pending(report):
    rows = report["requirements"]
    expect(report["verdict"] == report["evidence_verdict"] == "INCOMPLETE" and not report["inputs"]
           and rows and all(row["verdict"] == "INCOMPLETE" and row["gaps"] == ["no_evidence"]
                            and not row["matches"] for row in rows),
           "Expected every requirement to lack evidence")


def check_pass(report, sources):
    expected = sorted((name, hashlib.sha256(path.read_bytes()).hexdigest()) for name, path in sources.items())
    actual = [(item["check_id"], item["raw_sha256"]) for item in report["inputs"]]
    expect(expected and actual == expected and report["evidence_map_sha256"] is None, "Wrong input identities")
    for item in report["inputs"]:
        counts = item["counts"]
        expect(item["source"] == "unbound_import" and counts["passed"] > 0
               and counts["failed"] == counts["errors"] == counts["skipped"] == 0,
               f"Expected a complete passing input for {item['check_id']}")
    rows = report["requirements"]
    expect(report["verdict"] == report["evidence_verdict"] == "PASS" and not report["impact"]["needs_review"]
           and not report["unlisted_failures"] and rows, "Expected a clean pass")
    for row in rows:
        expect(row["verdict"] == "PASS" and not row["gaps"] and
               [m["outcome"] for m in row["matches"]] == ["pass"], f"Missing proof for {row['id']}")


def verify(executable):
    digest = check_fixture()
    expect(digest == FIXTURE_SHA256, f"Unexpected fixture digest {digest}")
    print(f"Dogfood fixture SHA-256 {digest}")
    with tempfile.TemporaryDirectory(prefix="keelume-dogfood-") as temporary:
        checkout = Path(temporary) / "checkout"
        checkout.mkdir()
        environment = isolated_environment(temporary)

        def git(*args):
            return subprocess.check_output(["git", *args], cwd=checkout, env=environment,
                                           timeout=60, text=True).strip()

        git("init", "-q")
        git("config", "user.name", "Keelume Test")
        git("config", "user.email", "test@example.com")
        git("commit", "--allow-empty", "-qm", "Start without policy")
        shutil.copytree(FIXTURE, checkout / ".keelume")
        git("add", ".keelume")
        git("commit", "-qm", "Protect offline saves")
        pending = check(executable, checkout, environment, "HEAD^", 2)
        check_pending(pending)
        comparison = pending["comparison"]
        expect(comparison["base_sha"] == git("rev-parse", "HEAD^")
               and comparison["head_sha"] == git("rev-parse", "HEAD")
               and not comparison["base_configured"] and comparison["head_configured"]
               and pending["impact"]["added_invariants"] == ["INV-save"], "Missing initial adoption")

        xml = checkout / "results.xml"
        sources = {"unit": xml}
        save = '<testcase classname="editor.files" name="test_save"/>'
        reject = '<testcase classname="editor.files" name="test_reject_overwrite">{}</testcase>'
        for second, code, verdict, gaps in [
                ("", 2, "INCOMPLETE", ["missing_required_id"]),
                (reject.format("<failure/>"), 1, "VIOLATION", ["failed_case"]),
                (reject.format(""), 0, "PASS", [])]:
            xml.write_text(f"<testsuite>{save}{second}</testsuite>", encoding="utf-8")
            report = check(executable, checkout, environment, "HEAD^", code, sources)
            rows = {row["id"]: (row["verdict"], row["gaps"]) for row in report["requirements"]}
            expect(report["verdict"] == verdict and rows == {
                "INV-save/offline": ("PASS", []), "INV-save/conflict": (verdict, gaps)
            }, f"Wrong fixture results {rows}")
        check_pass(report, sources)


def check_candidate(report, head):
    comparison = report["comparison"]
    expect(comparison["base_sha"] == comparison["head_sha"] == head
           and comparison["project_id"] == "keelume", "Expected a self-comparison of the checked-out HEAD")
    required = {"INV-001/diagnostics", "INV-003/index", "INV-cli-help/syntax"}
    named = {row["id"] for row in report["requirements"]
             if row["check_id"] == "tests" and row["format"] == "junit" and row["case"]}
    expect(required <= named, f"Missing required tests for {required - named}")
    expect(any(row["id"] == "INV-002/crates" and row["check_id"] == "architecture"
               and row["format"] == "cratelens-v2" and row["case"] is None
               for row in report["requirements"]), "Missing whole architecture check")


def verify_candidate(executable, xml, lens):
    """Check this candidate only. The comparison with an earlier version is separate."""
    environment = clean_environment()
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPOSITORY,
                                   env=environment, text=True).strip()
    expect(json.loads(lens.read_bytes())["execution"]["checked_sha"] == head,
           "CrateLens checked a different commit")
    pending = check(executable, REPOSITORY, environment, "HEAD", 2)
    check_pending(pending)
    check_candidate(pending, head)
    sources = {"tests": xml, "architecture": lens}
    report = check(executable, REPOSITORY, environment, "HEAD", 0, sources)
    check_pass(report, sources)
    check_candidate(report, head)
    for key in ("id", "case", "check_id", "format"):
        expect([r[key] for r in report["requirements"]] == [r[key] for r in pending["requirements"]],
               f"Supplying reports changed the required {key} list")
    print(f"Verified {len(report['requirements'])} requirements at {head} with both original reports")


class FixtureRules(unittest.TestCase):
    def test_report_requires_schema_three_and_matching_integer_indices(self):
        row = dict(id="INV-example/api", check_id="tests", matches=[dict(input_index=0)])
        report = dict(schema_version=3, inputs=[dict(check_id="tests")], requirements=[row])
        self.assertEqual(check_report(json.dumps(report)), report)
        for version in (None, 1, 2, "3", 3.0):
            with self.assertRaisesRegex(AssertionError, "schema 3"):
                check_report(json.dumps(dict(report, schema_version=version)))
        for i in (-1, 1, True, "0", 0.0):
            row["matches"][0]["input_index"] = i
            with self.assertRaisesRegex(AssertionError, "input index"):
                check_report(json.dumps(report))

    def test_candidate_needs_named_tests_and_the_whole_architecture_check(self):
        report = dict(comparison=dict(base_sha="abc", head_sha="abc", project_id="keelume"), requirements=[])
        with self.assertRaisesRegex(AssertionError, "required tests"):
            check_candidate(report, "abc")
        for intent in ("INV-001/diagnostics", "INV-003/index", "INV-cli-help/syntax"):
            report["requirements"].append(dict(id=intent, check_id="tests", format="junit", case=["", "test"]))
        with self.assertRaisesRegex(AssertionError, "architecture"):
            check_candidate(report, "abc")

    def test_fixture_digest_and_handwritten_limits(self):
        self.assertEqual(check_fixture(), FIXTURE_SHA256)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            inv = root / "INV-test.toml"
            for bad in ["", "\n" * (MAX_LINES + 1), 'verify.x = {check = "a", all = true}',
                        '[ verify.x ]\ncheck = "a"\nall = true', '[verify.x]\ncheck = "a"\ncases = []']:
                inv.write_text(bad, encoding="utf-8")
                with self.assertRaises(AssertionError, msg=bad):
                    check_fixture(root)

    def test_duplicated_lists_count_even_across_files_and_in_reverse_order(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            header = '[verify.x]\ncheck = "a"\n'
            (root / "INV-a.toml").write_text(header + 'cases = [["", "x"], ["", "y"]]', encoding="utf-8")
            second = root / "INV-b.toml"
            second.write_text(header + 'cases = [["", "y"]]', encoding="utf-8")
            check_fixture(root)
            second.write_text(header + 'cases = [["", "y"], ["", "x"]]', encoding="utf-8")
            with self.assertRaisesRegex(AssertionError, "repeats the check list"):
                check_fixture(root)


if __name__ == "__main__":
    if len(sys.argv) not in (2, 4):
        raise SystemExit(__doc__)
    command = verify if len(sys.argv) == 2 else verify_candidate
    command(*(Path(arg).resolve(strict=True) for arg in sys.argv[1:]))
