"""Run the English policy guard against disposable Git repositories."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from .test_dogfood import isolated_environment
else:
    from test_dogfood import isolated_environment


GUARD = Path(__file__).resolve().parents[1] / "tools" / "check-english.py"


class EnglishPolicyTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name)
        environment = patch.dict(os.environ, isolated_environment(self.repo), clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        self.git("init", "--quiet")
        self.git("config", "user.name", "Policy Test")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        # A commit would start background maintenance, which may still hold files when the
        # temporary directory is deleted.
        self.git("config", "maintenance.auto", "false")
        self.git("config", "gc.auto", "0")
        self.source = self.repo / "example.txt"
        self.source.write_text("Plain English.\n", encoding="utf-8")
        self.git("add", "--", self.source.name)
        self.git("commit", "--quiet", "-m", "Create example")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo, text=True).strip()

    def scan(self, code, event_name=None, event=None):
        env = os.environ.copy()
        env.pop("GITHUB_EVENT_PATH", None)
        if event_name:
            payload = self.repo / "event.json"
            payload.write_text(json.dumps(event), encoding="utf-8")
            env.update(GITHUB_EVENT_NAME=event_name, GITHUB_EVENT_PATH=str(payload))
        result = subprocess.run(
            [sys.executable, GUARD], cwd=self.repo, env=env, text=True, capture_output=True
        )
        self.assertEqual(result.returncode, code, result.stderr)
        return result.stderr

    def test_tracked_files(self):
        (self.repo / "ignored.txt").write_text(chr(0x4E00), encoding="utf-8")
        self.scan(0)
        points = (0x20000, 0x3042, 0x30A2, 0xAC00, 0x3105, 0x0410, 0x0627, 0xFF0C)
        for point in points:
            with self.subTest(point=point):
                self.source.write_text("Valid first line.\n" + chr(point), encoding="utf-8")
                self.assertIn(f":2: forbidden character U+{point:04X}", self.scan(1))

    def test_pull_request_metadata_and_push_history(self):
        base = self.git("rev-parse", "HEAD")
        pr = {"title": "Example", "body": None, "base": {"sha": base}, "head": {"sha": base}}
        self.scan(0, "pull_request", {"pull_request": pr})
        for field in ("title", "body"):
            self.assertIn(field, self.scan(1, "pull_request", {"pull_request": {**pr, field: chr(0x3105)}}))
        self.git("commit", "--quiet", "--allow-empty", "-m", chr(0x3105))
        bad = self.git("rev-parse", "HEAD")
        self.git("commit", "--quiet", "--allow-empty", "-m", "Later commit")
        head = self.git("rev-parse", "HEAD")
        for before in (base, "0" * 40):
            self.assertIn(bad, self.scan(1, "push", {"before": before, "after": head}))
        pr["head"]["sha"] = head
        self.assertIn(bad, self.scan(1, "pull_request", {"pull_request": pr}))
