"""Exercise the workflow entry point on real Git histories."""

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


SCOPE = Path(__file__).resolve().parents[1] / "tools" / "ci_scope.py"


class ScopeTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        environment = patch.dict(os.environ, isolated_environment(self.root), clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "Scope Test")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.base = self.commit("lib.rs")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo, text=True).strip()

    def commit(self, name):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as source:
            print(name, file=source)
        self.git("add", "-A")
        self.git("commit", "-qm", "Update fixture")
        return self.git("rev-parse", "HEAD")

    def check(self, expected, name, event, version=""):
        payload = self.root / "event"
        payload.write_text(json.dumps(event), encoding="utf-8")
        output = self.root / "output"
        output.write_text("", encoding="utf-8")
        env = dict(os.environ, GITHUB_EVENT_NAME=name, GITHUB_EVENT_PATH=str(payload),
                   GITHUB_OUTPUT=str(output), GITHUB_STEP_SUMMARY=str(self.root / "summary"),
                   CANDIDATE_VERSION=version)
        subprocess.run([sys.executable, SCOPE], cwd=self.repo, env=env, check=True, capture_output=True)
        self.assertEqual(output.read_text().strip(), f"docs_only={str(expected).lower()}")

    def test_entire_pr_from_merge_base(self):
        head = self.commit("README.md")
        self.git("checkout", "-q", "--detach", self.base)
        base = self.commit("other.rs")
        pr = {"base": {"sha": base}, "head": {"sha": head}}
        for action in ("opened", "reopened", "synchronize", "edited"):
            self.check(action != "edited", "pull_request", {"action": action, "pull_request": pr})
        self.git("checkout", "-q", "--detach", head)
        self.commit("new.rs")
        pr["head"]["sha"] = self.commit("AGENTS.md")
        self.check(False, "pull_request", {"action": "synchronize", "pull_request": pr})

    def test_main_push_and_release_events(self):
        self.commit("README.md")
        push = {"before": self.base, "after": self.commit("docs/ROADMAP.md"), "ref": "refs/heads/main"}
        self.check(True, "push", push)
        self.check(False, "push", push, "2.2.0")
        self.check(False, "push", dict(push, ref="refs/tags/v2.1.0"))
        self.check(False, "push", dict(push, before="0" * 40))
        self.check(False, "push", dict(push, after=self.base))
        self.check(False, "workflow_dispatch", {})

    def test_ignored_gitlink_still_requires_full_ci(self):
        self.commit("lib.rs")
        self.git("clone", "-q", ".", "../source")
        self.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", "../source", "vendor lib")
        self.git("config", "-f", ".gitmodules", "submodule.vendor lib.ignore", "all")
        base = self.commit("README.md")
        docs = self.commit("README.md")
        self.git("-C", "vendor lib", "checkout", "-q", "--detach", "HEAD^")
        self.git("add", "-f", "vendor lib")
        mixed = self.commit("README.md")

        self.git("clone", "-q", "--no-recurse-submodules", ".", "../ci")
        self.repo = self.root / "ci"
        self.assertTrue(self.git("submodule", "status").startswith("-"))
        for head, expected in ((docs, True), (mixed, False)):
            with self.subTest(event="pull_request", docs_only=expected):
                pr = {"base": {"sha": base}, "head": {"sha": head}}
                self.check(expected, "pull_request", {"action": "synchronize", "pull_request": pr})
            with self.subTest(event="push", docs_only=expected):
                self.check(expected, "push", {"ref": "refs/heads/main", "before": base, "after": head})

    def test_mixed_push_and_renamed_source(self):
        self.git("mv", "lib.rs", "README.md")
        push = {"ref": "refs/heads/main", "before": self.base, "after": self.commit("CONTRIBUTING.md")}
        self.check(False, "push", push)
        for path in ("docs/REQUIREMENTS.md", "docs/CORPUS.md", "unknown.md", ".keelume/keelume.toml",
                     ".github/workflows/ci.yml", "crates/main.rs"):
            with self.subTest(path=path):
                before = self.git("rev-parse", "HEAD")
                self.commit(path)
                self.check(False, "push", dict(push, before=before, after=self.commit("README.md")))
