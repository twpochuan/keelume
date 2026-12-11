"""Run the compiled CLI on the hand-written dogfood root in a fresh Git checkout.

The fixture in tests/fixtures/dogfood/ is the Keelume repository's own governance root. This
script checks its hand-writing rules, copies it as `.keelume/` into a new repository, commits it
and runs `status`, `status --compact` and `check` at a pinned date. Every host must print the
same `policy_digest`, since record digests ignore line endings, layout and comments.
"""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


FIXTURE = Path(__file__).resolve().parent / "fixtures" / "dogfood"
MAX_LINES = 35
AS_OF = "2027-01-15"
POLICY_DIGEST = "c54c48bc99c9f436ae79f69ee162dc34d806b61e0b2313c37928c80765738d87"
# Slice 1 takes no evidence, so every surface but the waived INV-002/crates lacks it.
PENDING = ["INV-001/diagnostics", "INV-001/reports", "INV-003/index", "INV-003/objects"]
COMPACT_KEYS = ["policy_digest", "pending_count", "blockers", "truncated", "next_permitted", "next"]


def expect(holds, message):
    if not holds:
        raise AssertionError(message)


def check_fixture(fixture=FIXTURE):
    """Each TOML file stays within 35 lines, and each check list sits on one line, once, under a
    `[surface_checks]` header."""
    first_seen = {}
    for path in sorted(fixture.rglob("*.toml")):
        name = path.relative_to(fixture).as_posix()
        lines = path.read_text(encoding="utf-8").splitlines()
        expect(len(lines) <= MAX_LINES, f"{name}: {len(lines)} lines; the cap is {MAX_LINES}")
        table = None
        for number, line in enumerate(lines, 1):
            text = line.strip()
            # Any other spelling of the header or key would hold check lists that go unchecked.
            expect("surface_checks" not in text or text == "[surface_checks]",
                   f"{name}:{number}: write check lists under a plain [surface_checks] header")
            if text.startswith("["):
                table = text
            elif table == "[surface_checks]" and text and not text.startswith("#"):
                where = f"{name}:{number}"
                value = text.partition(" = ")[2]
                expect(value.startswith("[") and value.endswith("]"),
                       f"{where}: a check list must stand alone on one line")
                entries = frozenset(json.loads(value))
                expect(entries not in first_seen,
                       f"{where}: repeats the check list of {first_seen.get(entries)}")
                first_seen[entries] = where
    expect(first_seen, "the dogfood fixture holds no check list")


def isolated_environment(home):
    """The environment without Git settings or a named root, and with an empty home."""
    environment = {key: value for key, value in os.environ.items()
                   if not key.upper().startswith("GIT_") and key.upper() != "KEELUME_DIR"}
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

        def keelume(expected_code, *args):
            args = [*args, "--as-of", AS_OF]
            result = subprocess.run([str(executable), *args], cwd=checkout, env=environment,
                                    capture_output=True, timeout=60)
            stdout, stderr = result.stdout.decode("utf-8"), result.stderr.decode("utf-8")
            print(f"$ keelume {' '.join(args)}\n{stdout}{stderr}exit {result.returncode}\n")
            expect(result.returncode == expected_code and not stderr,
                   f"keelume {args[0]} exited {result.returncode}, not {expected_code}")
            return stdout

        git("init", "-q")
        settings = [("user.name", "Keelume Dogfood"), ("user.email", "dogfood@example.com"),
                    ("commit.gpgsign", "false"), ("core.autocrlf", "false"),
                    # A commit would start background maintenance, which may still hold files
                    # when the temporary directory is deleted.
                    ("maintenance.auto", "false"), ("gc.auto", "0")]
        for key, value in settings:
            git("config", key, value)
        shutil.copytree(FIXTURE, checkout / ".keelume")
        git("add", "--all")
        git("commit", "-q", "-m", "Add the dogfood root")

        fields, sections = parse_status(keelume(0, "status"))
        compact = json.loads(keelume(0, "status", "--compact", "--format", "json"))
        report = json.loads(keelume(2, "check", "--format", "json"))

    records = [record["id"] for record in sections["records"]]
    expect(records == ["DEC-0001", "INV-001", "INV-002", "INV-003", "keelume"],
           f"status lists the records {records}")
    active = [{"id": "EXC-001", "invariant": "INV-002", "state": "active"}]
    expect(sections["exceptions"] == active, f"status lists {sections['exceptions']}")
    pending = [(item["id"], item["verdict"], item["code"]) for item in sections["pending"]]
    expect(pending == [(item, "INCOMPLETE", "no_evidence") for item in PENDING],
           f"status lists the pending items {pending}")

    expect(list(compact) == COMPACT_KEYS, f"status --compact prints the keys {list(compact)}")
    expected = [len(PENDING), PENDING, False, ["check"], "check"]
    expect([compact[key] for key in COMPACT_KEYS[1:]] == expected,
           f"status --compact prints {compact}")

    expect(report["verdict"] == "INCOMPLETE", f"check gives {report['verdict']}")
    obligations = {item["id"]: (item["verdict"], item["evidence_method"],
                                [gap["code"] for gap in item["missing"]])
                   for item in report["obligations"]}
    expected = {item: ("INCOMPLETE", "none", ["no_evidence"]) for item in PENDING}
    expected["INV-002/crates"] = ("PASS", "none", [])
    expect(obligations == expected, f"check judges {obligations}")
    for key in ["governance_changes", "findings", "notices"]:
        expect(report[key] == [], f"check reports {key} {report[key]}")

    digests = {fields["policy_digest"], compact["policy_digest"], report["policy_digest"]}
    expect(digests == {POLICY_DIGEST}, f"the policy digests {sorted(digests)} are not pinned")
    print("Dogfood checks passed.")


class FixtureRules(unittest.TestCase):
    def test_check_lists_stand_only_under_the_surface_checks_header(self):
        for line in ['surface_checks.api = ["tests"]', 'surface_checks = { api = ["tests"] }',
                     '"surface_checks".api = ["tests"]', "[ surface_checks ]",
                     "[surface_checks] # lists"]:
            with tempfile.TemporaryDirectory() as temporary:
                fixture = Path(temporary)
                header = '[surface_checks]\nworker = ["architecture"]\n'
                (fixture / "INV-001.toml").write_text(header, encoding="utf-8")
                check_fixture(fixture)
                (fixture / "INV-002.toml").write_text(f"schema_version = 1\n{line}\n",
                                                      encoding="utf-8")
                with self.assertRaises(AssertionError, msg=line):
                    check_fixture(fixture)


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve(strict=True))
