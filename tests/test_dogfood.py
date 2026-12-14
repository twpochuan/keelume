"""Run the compiled CLI on the hand-written dogfood root.

    python tests/test_dogfood.py KEELUME          # in a fresh Git checkout, on every host
    python tests/test_dogfood.py KEELUME --run    # in this repository, with its own tools

The fixture in tests/fixtures/dogfood/ is synthetic. The CLI approves and reviews its Plan
and WP in a fresh checkout. Every host must print the same policy digest.

With `--run`, keep the fixture in a temporary Git repository and run cargo-nextest and
CrateLens in the clean product checkout. Leave its real governance records alone.
"""

from functools import partial
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


FIXTURE = Path(__file__).resolve().parent / "fixtures" / "dogfood"
REPOSITORY = FIXTURE.parents[2]
MAX_LINES = 35
AS_OF = "2027-01-15"
POLICY_DIGEST = "a4473f4add79671e8ff20a8efe3ca410003f4d91fbdd2d90eb649af6cc58c83f"
# Without a run or a receipt, every surface lacks evidence.
PENDING = ["INV-001/diagnostics", "INV-001/reports", "INV-002/crates", "INV-003/index",
           "INV-003/objects", "REQ-01/receipts"]
COMPACT_KEYS = ["policy_digest", "pending_count", "blockers", "truncated", "next_permitted", "next"]


def expect(holds, message):
    if not holds:
        raise AssertionError(message)


def check_report(text):
    """Read only schema 2 check output. Neither fixture has conflicting witnesses."""
    report = json.loads(text)
    version = report.get("schema_version")
    expect(type(version) is int and version == 2, "Expected Keelume check schema 2")
    for item in report["obligations"]:
        expect(all(type(i) is int for i in item["input_indices"]), "Expected integer input indices")
        expect(item["witnesses"] == [] and "witness_input_indices" not in item,
               f"Unexpected witnesses for {item['id']}")
    return report


def check_fixture(fixture=FIXTURE):
    """Check the hand-written line cap and require one line per unique INV or REQ list."""
    headers = {"surface_checks": "[surface_checks]",
               "positive_checks": "[requirements.positive_checks]",
               "negative_checks": "[requirements.negative_checks]"}
    first_seen = {}
    for path in sorted(fixture.rglob("*.toml")):
        name = path.relative_to(fixture).as_posix()
        lines = path.read_text(encoding="utf-8").splitlines()
        expect(len(lines) <= MAX_LINES, f"{name}: {len(lines)} lines; the cap is {MAX_LINES}")
        table = None
        for number, line in enumerate(lines, 1):
            text = line.strip()
            # Any other spelling of the header or key would hold check lists that go unchecked.
            for key, header in headers.items():
                expect(key not in text or text == header,
                       f"{name}:{number}: write check lists under a plain {header} header")
            if text.startswith("["):
                table = text
            elif table in headers.values() and text and not text.startswith("#"):
                where = f"{name}:{number}"
                value = text.partition(" = ")[2]
                expect(value.startswith("[") and value.endswith("]"),
                       f"{where}: a check list must stand alone on one line")
                entries = frozenset(json.loads(value))
                expect(entries not in first_seen,
                       f"{where}: repeats the check list of {first_seen.get(entries)}")
                first_seen[entries] = where
    expect(first_seen, "the dogfood fixture holds no check list")


def clean_environment():
    """Keep the caller's tools without inheriting a product or governance checkout."""
    return {key: value for key, value in os.environ.items()
            if not key.upper().startswith("GIT_") and key.upper() != "KEELUME_DIR"}


def isolated_environment(home):
    environment = clean_environment()
    environment.update(HOME=str(home), USERPROFILE=str(home), XDG_CONFIG_HOME=str(home),
                       GIT_CONFIG_NOSYSTEM="1")
    return environment


def parse_status(text):
    """The `key: value` lines of `status` text output, and its sections of JSON items."""
    fields, sections, section = {}, {}, None
    for line in text.splitlines():
        if line.startswith("  "):
            sections[section].append(json.loads(line))
        elif line.endswith(":"):
            section = line[:-1]
            sections[section] = []
        else:
            key, _, value = line.partition(": ")
            fields[key] = value
    return fields, sections


def invoke(executable, checkout, environment, expected_code, *args):
    if args[0] in ("check", "status"):
        args = [*args, "--as-of", AS_OF]
    result = subprocess.run([str(executable), *args], cwd=checkout, env=environment,
                            capture_output=True, timeout=3600 if "--run" in args else 60)
    stdout, stderr = result.stdout.decode("utf-8"), result.stderr.decode("utf-8")
    print(f"$ keelume {' '.join(args)}\n{stdout}{stderr}exit {result.returncode}\n")
    if result.returncode == 2 and "--run" in args:
        show_runs(check_report(stdout), environment)
    expect(result.returncode == expected_code and not stderr,
           f"keelume {args[0]} exited {result.returncode}, not {expected_code}")
    return stdout


def approve_and_review(keelume, root):
    """Generate version-bound decisions and reviews against the actual checkout."""
    for flag, target, expected in [("--plan", "PLAN-001", "DEC-0001"), ("--wp", "WP-001", "DEC-0002")]:
        decision = keelume(0, "decide", "approve", "--target", target, "--by", "owner",
                           "--reason", "Accept receipt selection").strip()
        expect(decision == expected and (root / "decisions" / f"{expected}.toml").is_file(),
               f"decide printed {decision} for {target}")
        review = keelume(0, "review", flag, target, "--seat", "maintainer", "--by", "verifier",
                         "--requirement-coverage", "pass", "--verification-sufficiency", "pass").strip()
        expect(review == f"reviews/{target}/maintainer.toml" and (root / review).is_file(),
               f"review printed {review} for {target}")


def verify(executable):
    check_fixture()
    with tempfile.TemporaryDirectory(prefix="keelume-dogfood-") as temporary:
        home = Path(temporary) / "home"
        checkout = Path(temporary) / "checkout"
        home.mkdir()
        checkout.mkdir()
        environment = isolated_environment(home)

        def git(*args):
            subprocess.run(["git", *args], cwd=checkout, env=environment, check=True,
                           capture_output=True, timeout=60)

        keelume = partial(invoke, executable, checkout, environment)
        git("init", "-q")
        settings = [("user.name", "Keelume Dogfood"), ("user.email", "dogfood@example.com"),
                    ("commit.gpgsign", "false"), ("core.autocrlf", "false"),
                    # A commit would start background maintenance, which may still hold files
                    # when the temporary directory is deleted.
                    ("maintenance.auto", "false"), ("gc.auto", "0")]
        for key, value in settings:
            git("config", key, value)
        git("commit", "-q", "--allow-empty", "-m", "Start without governance")
        root = checkout / ".keelume"
        shutil.copytree(FIXTURE, root)
        first = json.loads(keelume(0, "status", "--compact", "--role", "owner", "--format", "json"))
        expect(first["next"] == "decide", f"new Plan and WP need approval, got {first}")
        approve_and_review(keelume, root)
        git("add", "--", "*.toml")
        git("commit", "-q", "-m", "Add the dogfood root")

        fields, sections = parse_status(keelume(0, "status"))
        compact = json.loads(keelume(0, "status", "--compact", "--format", "json"))
        report = check_report(keelume(2, "check", "--format", "json"))
        committed = check_report(keelume(2, "check", "--base", "HEAD^", "--head", "HEAD",
                                         "--plan", "PLAN-001", "--wp", "WP-001", "--format", "json"))
        for mode, result in [("default", report), ("explicit", committed)]:
            expect(result["selection"] == {"mode": mode, "targets": ["PLAN-001", "WP-001"]},
                   f"Unexpected selection for {mode}")
            expect(result["inputs"] == [] and result["counts"] is None,
                   f"Unexpected evidence for {mode}")
        expect(not committed["findings"] and committed["obligations"] == report["obligations"],
               f"committed approvals, seats or selection differ: {committed}")

    records = [record["id"] for record in sections["records"]]
    expect(records == ["DEC-0001", "DEC-0002", "INV-001", "INV-002", "INV-003", "ISS-001",
                       "PLAN-001", "WP-001", "keelume", "reviews/PLAN-001/maintainer.toml",
                       "reviews/WP-001/maintainer.toml"],
           f"status lists the records {records}")
    expect(sections["exceptions"] == [], f"status lists {sections['exceptions']}")
    expect(sections["deferred"] == ["ISS-001"], f"status lists {sections['deferred']}")
    pending = [(item["id"], item["verdict"], item["code"]) for item in sections["pending"]]
    expect(pending == [(item, "INCOMPLETE", "no_evidence") for item in PENDING],
           f"status lists the pending items {pending}")

    expect(list(compact) == COMPACT_KEYS, f"status --compact prints the keys {list(compact)}")
    expected = [len(PENDING), PENDING, False, ["check"], "check"]
    expect([compact[key] for key in COMPACT_KEYS[1:]] == expected,
           f"status --compact prints {compact}")

    expect(report["verdict"] == "INCOMPLETE", f"check gives {report['verdict']}")
    obligations = {item["id"]: (item["verdict"], item["input_indices"],
                                [gap["code"] for gap in item["missing"]])
                   for item in report["obligations"]}
    expected = {item: ("INCOMPLETE", [], ["no_evidence"]) for item in PENDING}
    expected["REQ-01/receipts"] = ("INCOMPLETE", [], ["no_evidence", "no_evidence"])
    expect(obligations == expected, f"check judges {obligations}")
    for key in ["governance_changes", "findings", "notices"]:
        expect(report[key] == [], f"check reports {key} {report[key]}")

    digests = {fields["policy_digest"], compact["policy_digest"], report["policy_digest"],
               committed["policy_digest"]}
    expect(digests == {POLICY_DIGEST}, f"the policy digests {sorted(digests)} are not pinned")
    print("Dogfood checks passed.")


def show_runs(report, environment):
    """Rerun checks for diagnostics (RUN-02) without replacing their original output files."""
    import tomllib  # In Python from 3.11 on, which only this failure path needs.
    checks = tomllib.loads((FIXTURE / "keelume.toml").read_text(encoding="utf-8"))["checks"]
    for name in sorted({finding["subject"] for finding in report["findings"]} & set(checks)):
        output = checks[name].get("output")
        if output and (REPOSITORY / output).exists():
            print(f"Skipping diagnostic rerun of {name} to preserve {output}.")
            continue
        command = checks[name]["command"]
        try:
            result = subprocess.run(command, cwd=REPOSITORY, env=environment,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT,
                                    timeout=checks[name].get("timeout_seconds", 300))
        except (OSError, subprocess.TimeoutExpired) as error:
            print(f"$ {' '.join(command)}\n{error}\n")
            continue
        end = result.stdout.decode("utf-8", "replace")[-4000:]
        print(f"$ {' '.join(command)}\n{end}\nexit {result.returncode}\n")


def run_checks(executable):
    """Run both producers and verify receipt reuse without touching the in-repo root."""
    check_fixture()
    with tempfile.TemporaryDirectory(prefix="keelume-producers-") as temporary:
        root = Path(temporary) / "policy"
        shutil.copytree(FIXTURE, root)
        environment = clean_environment()
        environment["KEELUME_DIR"] = str(root)
        subprocess.run(["git", "init", "-q"], cwd=root, env=environment, check=True)
        keelume = partial(invoke, executable, REPOSITORY, environment)
        approve_and_review(keelume, root)
        fresh = check_report(keelume(0, "check", "--run", "--format", "json"))
        reused = check_report(keelume(0, "check", "--format", "json"))
        compact = json.loads(keelume(0, "status", "--compact", "--format", "json"))
        paths = sorted((root / "evidence").iterdir())
        expect(len(paths) == 2 and all(p.match("EV-*.json") for p in paths), "Expected two receipts")
        receipts = [json.loads(path.read_text(encoding="utf-8")) for path in paths]
    receipts.sort(key=lambda row: row["check_id"])
    checks = ["architecture", "tests"]
    expect([row["check_id"] for row in receipts] == checks and
           all(row["schema_version"] == 1 for row in receipts), "Expected both schema 1 receipts")
    attempts = [{"check_id": check, "outcome": "retained"} for check in checks]
    for report, run, scheduled, source, relation in [
            (fresh, "attempted", attempts, "current_run", None),
            (reused, "not_requested", [], "automatic_receipt", "same_commit")]:
        expect(report["execution"] == {"run": run, "auto_receipts_enabled": True, "checks": scheduled},
               f"Unexpected execution for {source}")
        expected = [{"check_id": row["check_id"], "raw_sha256": row["raw_sha256"],
                     "counts": row["counts"], "source": source, "receipt_relation": relation}
                    for row in receipts]
        expect(report["inputs"] == expected, f"Unexpected inputs for {source}")
        obligations = {item["id"]: (item["verdict"], item["input_indices"], item["missing"])
                       for item in report["obligations"]}
        # Require the full suite to pass, including cases outside the selected obligations.
        expect(report["policy_digest"] == POLICY_DIGEST and report["verdict"] == "PASS"
               and report["findings"] == [] and report["notices"] == []
               and report["counts"]["failed"] == 0
               and obligations == {item: ("PASS", [0] if item == "INV-002/crates" else [1], [])
                                   for item in PENDING},
               f"check judges {report['verdict']}, {report['findings']}, {report['counts']} "
               f"and {obligations}")
    expect(compact["pending_count"] == 0, f"status --compact prints {compact}")
    print("Dogfood run passed.")


class FixtureRules(unittest.TestCase):
    def test_check_reader_requires_schema_two(self):
        report = {"schema_version": 2, "obligations": []}
        self.assertEqual(check_report(json.dumps(report)), report)
        for invalid in [{}, *({"schema_version": v} for v in [1, 3, "2", 2.0])]:
            with self.assertRaisesRegex(AssertionError, "Expected Keelume check schema 2"):
                check_report(json.dumps(invalid))

    def test_interrupted_run_preserves_the_real_root(self):
        with tempfile.TemporaryDirectory() as temporary:
            checkout = Path(temporary)
            live = checkout / ".keelume"
            live.mkdir()
            policy = live / "keelume.toml"
            policy.write_bytes(b"original")

            def interrupt(executable, cwd, environment, *args):
                self.assertEqual(cwd, checkout)
                fixture = Path(environment["KEELUME_DIR"])
                self.assertNotEqual(fixture, live)
                self.assertTrue((fixture / ".git").is_dir())
                self.assertTrue((fixture / "keelume.toml").is_file())
                raise InterruptedError

            with patch.dict(globals(), REPOSITORY=checkout, invoke=interrupt):
                with self.assertRaises(InterruptedError):
                    run_checks(None)
            self.assertEqual(list(live.iterdir()), [policy])
            self.assertEqual(policy.read_bytes(), b"original")

    def test_check_lists_stand_only_under_plain_headers(self):
        for line in ['surface_checks.api = ["tests"]', 'surface_checks = { api = ["tests"] }',
                     '"surface_checks".api = ["tests"]', "[ surface_checks ]",
                     "[surface_checks] # lists", 'positive_checks = { api = ["tests"] }',
                     'requirements.negative_checks.api = ["tests"]']:
            with tempfile.TemporaryDirectory() as temporary:
                fixture = Path(temporary)
                header = '[surface_checks]\nworker = ["architecture"]\n'
                (fixture / "INV-001.toml").write_text(header, encoding="utf-8")
                check_fixture(fixture)
                (fixture / "INV-002.toml").write_text(f"schema_version = 1\n{line}\n",
                                                      encoding="utf-8")
                with self.assertRaises(AssertionError, msg=line):
                    check_fixture(fixture)

    def test_requirements_cannot_repeat_any_check_list(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            (fixture / "INV-001.toml").write_text('[surface_checks]\na = ["x", "y"]\n',
                                                   encoding="utf-8")
            plan = fixture / "PLAN-001.toml"
            body = '[[requirements]]\n[requirements.positive_checks]\na = ["z"]\n'
            for entries in ['["x"]', '["y", "x"]', '["z"]']:
                plan.write_text(body + f"[requirements.negative_checks]\na = {entries}\n",
                                encoding="utf-8")
                if entries == '["x"]':
                    check_fixture(fixture)
                else:
                    with self.assertRaisesRegex(AssertionError, "repeats the check list"):
                        check_fixture(fixture)


if __name__ == "__main__":
    if sys.argv[2:] not in ([], ["--run"]):
        raise SystemExit(__doc__)
    (run_checks if sys.argv[2:] else verify)(Path(sys.argv[1]).resolve(strict=True))
