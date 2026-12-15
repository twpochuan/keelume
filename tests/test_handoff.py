"""Discover synthetic tests or run this script with a compiled Keelume for the mapped JUnit case."""

import hashlib
import json
import os
from pathlib import Path
from subprocess import CompletedProcess, run
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

REPOSITORY = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(REPOSITORY))

from examples import handoff

if Path(handoff.__file__).resolve() != REPOSITORY / "examples/handoff.py":
    raise ImportError("Expected examples/handoff.py from this checkout")

if __package__:
    from .test_dogfood import isolated_environment
else:
    from test_dogfood import isolated_environment


def git(repo, *args):
    return run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
                *args], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()


class HandoffTest(unittest.TestCase):
    binary = None

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.artifact = Path(tmp.name)
        environment = patch.dict(os.environ, isolated_environment(self.artifact), clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        self.private = self.artifact / "private"
        self.private.mkdir()
        self.repo = self.artifact / "repo"
        git(self.artifact, "init", "-q", "repo")
        self.commit()
        self.sha = handoff.clean_head(self.repo)
        self.job = dict(run_id=8, job_id=9, attempt=1, name="linux", host="native", commit_sha=self.sha)
        self.identity = (8, 1, self.sha, 9)
        self.checks = {}
        for profile in ("dev", "release"):
            command = ["cratelens", "check", "--config", "cratelens.toml", "--strict-waivers",
                       "--profile", profile, "--format", "json"]
            self.checks["linux_" + profile] = dict(format="cratelens-v2", command=command)
        self.expected = dict(candidate=self.sha, run_id=8, attempt=1, jobs={"linux": (9, "native")},
                             compiler=["1.2.3", "a" * 40], checks=self.checks, exits=[(self.identity, 0)])

    def commit(self):
        git(self.repo, "commit", "--allow-empty", "-qm", "Synthetic product")

    def sample(self, profile="dev", *, code=0, control=False, strict=True, stale=False, raw=None, **edits):
        check = self.checks[self.job["name"] + "_" + profile]
        args = [self.repo / "target/debug/cratelens", *check["command"][1:]]
        if not strict:
            args.remove("--strict-waivers")
        execution = dict(checked_sha=None if control else self.sha,
                         compiler=dict(host=self.job["host"], release="1.2.3", commit="a" * 40),
                         configuration=dict(target=self.job["host"], profile=profile, requested_features=[],
                                            all_features=False, no_default_features=False))
        findings = [dict(rule="manifest.forbid_patches", severity="error", location=dict(file="Cargo.toml", line=1))]
        data = dict(schema_version=2, gating=True, scenarios={}, execution=execution, configuration_errors=[],
                    coverage=dict(gaps=[]), exit_code=code, verdict=("PASS", "VIOLATION", "INCOMPLETE")[code],
                    findings=findings if code else [])
        for key, value in edits.items():
            obj = data
            *parts, field = key.split("__")
            for part in parts:
                obj = obj[part]
            obj[field] = value
        if raw is None:
            raw = (json.dumps(data) + "\r\n").encode()
        result = CompletedProcess(args, code, stdout=raw, stderr=b"native diagnostics")
        role = "control" if control else "product"
        saved = handoff.save(result, self.private, profile=profile, cwd_role=role, **self.job)
        folder = self.artifact / ("release" if profile == "release" else "")
        if control:
            folder = folder / "negative-controls"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "cratelens.json").write_bytes(raw.rstrip() if stale else raw)
        return handoff.record(saved, self.repo, self.artifact)

    def matrix(self):
        return [self.sample(), self.sample("release"), self.sample(control=True, code=1),
                self.sample("release", control=True, code=1)]

    def test_all_products_and_controls_required_but_only_products_mapped(self):
        dev, release, fixture, other = self.matrix()
        rows = [dev, release, fixture, other]
        job_key, mapping = handoff.issue(rows[::-1], **self.expected)
        self.assertEqual(job_key, (self.identity,))
        self.assertEqual(json.loads(mapping)["inputs"], [
            dict(check_id=key, raw_sha256=hashlib.sha256((self.artifact / row["path"]).read_bytes()).hexdigest())
            for key, row in zip(["linux_dev", "linux_release"], rows)
        ])
        for bad in ([], rows[:2], rows[1:], rows[:-1], rows + [dev], rows + [fixture], rows[:-1] + [fixture]):
            with self.assertRaises(ValueError):
                handoff.issue(bad, **self.expected)
        for edit in (dict(attempt=2), dict(run_id=1), dict(job_id=5), dict(job_id=9.0), dict(commit_sha="b" * 40),
                     dict(compiler=["1.2.3", "f" * 40]), dict(profile="release"), dict(host="other"),
                     dict(argv=dev["argv"][:-1]), dict(cwd_role="other"), dict(check_id="linux_release")):
            for index in (0, 2):
                bad = rows.copy()
                bad[index] = dict(bad[index], **edit)
                with self.subTest(index=index, edit=edit), self.assertRaises(ValueError):
                    handoff.issue(bad, **self.expected)
        self.checks["linux_dev"]["command"].remove("--strict-waivers")
        with self.assertRaises(ValueError):
            handoff.issue(rows, **self.expected)

    def test_job_key_requires_positive_integer_job_ids(self):
        for number in ("unit", "1", 1.0, True, 0, -1):
            job = (8, 1, self.sha, number)
            with self.subTest(number=number), self.assertRaisesRegex(ValueError, "native job"):
                handoff.check_jobs([job], [(job, 0)])
        # Python compares True and 1.0 equal to 1, including inside a tuple.
        for number in (True, 1.0):
            with self.subTest(actual=number), self.assertRaisesRegex(ValueError, "native job"):
                handoff.check_jobs([(8, 1, self.sha, 1)], [((8, 1, self.sha, number), 0)])

    def test_preserve_failures_without_issuing_map(self):
        rows = self.matrix()
        final = dict(self.job, conclusion="success")
        self.assertEqual(handoff.native_exits([final]), self.expected["exits"])
        for jobs in ([], [final, final], [dict(final, attempt=2)], [dict(final, conclusion="failure")]):
            with self.subTest(jobs=jobs), self.assertRaisesRegex(ValueError, "native job"):
                handoff.issue(rows, **dict(self.expected, exits=handoff.native_exits(jobs)))
        for code in (1, 2):
            failed = self.sample("release", code=code)
            with self.assertRaisesRegex(ValueError, "failed product"):
                handoff.issue([rows[0], failed, *rows[2:]], **self.expected)
            folder = self.private / failed["diagnostics"]
            self.assertEqual(json.loads((folder / "invocation.json").read_bytes())["exit_code"], code)
            self.assertEqual(json.loads((folder / "stdout").read_bytes())["findings"][0]["location"],
                             dict(file="Cargo.toml", line=1))

    def test_preserve_partial_output_and_missing_context_before_validation(self):
        with self.assertRaises(json.JSONDecodeError):
            self.sample(raw=b'{"partial":')
        folder, = self.private.iterdir()
        del self.job["attempt"]
        with self.assertRaisesRegex(ValueError, "context"):
            self.sample(raw=b"")
        self.assertEqual(len(list(self.private.iterdir())), 2)
        self.assertEqual((folder / "stdout").read_bytes(), b'{"partial":')
        self.assertEqual((folder / "stderr").read_bytes(), b"native diagnostics")
        info = json.loads((folder / "invocation.json").read_bytes())
        self.assertEqual([info[k] for k in ("job_id", "attempt", "profile", "cwd_role", "exit_code")],
                         [9, 1, "dev", "product", 0])
        self.assertIn("--strict-waivers", info["argv"])

    def test_reject_before_map(self):
        # Only the report, artifact and command vary. Reuse the clean HEAD measured in setUp.
        with patch.object(handoff, "clean_head", return_value=self.sha):
            for edits in (dict(strict=False), dict(stale=True), dict(execution__checked_sha="b" * 40),
                          dict(execution__checked_sha=None), dict(execution__compiler__host="other"),
                          dict(execution__configuration__requested_features=["extra"]),
                          dict(execution__configuration__no_default_features=True),
                          dict(execution__configuration__all_features=True), dict(configuration_errors=["invalid"]),
                          dict(execution__configuration__target="other"), dict(exit_code=1), dict(control=True),
                          dict(execution__configuration__profile="release"), dict(scenarios={"a": {}}),
                          dict(gating=False), dict(coverage__gaps=["missing"])):
                with self.subTest(edits=edits), self.assertRaises(ValueError):
                    self.sample(**edits)
            error = dict(rule="manifest.forbid_patches", severity="error", location=dict(file="Cargo.toml", line=1))
            for findings in ([], [dict(error, rule="other")], [dict(error, severity="warning")],
                             [dict(error, location=dict(file="other.toml", line=1))],
                             [dict(error, location=dict(file="Cargo.toml", line=2))]):
                with self.subTest(findings=findings), self.assertRaisesRegex(ValueError, "expected fixture violation"):
                    self.sample(control=True, code=1, findings=findings)

    def test_reject_dirty_checkout_or_changed_head(self):
        extra = self.repo / "extra"
        extra.touch()
        with self.assertRaisesRegex(ValueError, "dirty"):
            self.sample()
        exclude = self.repo / ".git/info/exclude"
        exclude.parent.mkdir(exist_ok=True)
        exclude.write_text("/extra\n", encoding="utf-8")
        self.assertEqual(handoff.clean_head(self.repo), self.sha)
        with self.assertRaisesRegex(ValueError, "dirty"):
            handoff.clean_head(self.repo, include_ignored=True)
        extra.unlink()
        self.commit()
        with self.assertRaisesRegex(ValueError, "checkout changed"):
            self.sample()

    def test_submodule_preferences_cannot_hide_an_input(self):
        source = self.artifact / "source"
        git(self.artifact, "init", "-q", "source")
        git(source, "commit", "--allow-empty", "-qm", "Source")
        git(self.repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(source), "dep")
        git(self.repo, "config", "submodule.dep.ignore", "all")
        self.commit()
        dep = self.repo / "dep"
        git(dep, "config", "status.showUntrackedFiles", "no")
        head = git(self.repo, "rev-parse", "HEAD")
        for strict in (False, True):
            self.assertEqual(handoff.clean_head(self.repo, include_ignored=strict), head)
        (dep / "input").touch()
        for strict in (False, True):
            with self.subTest(strict=strict), self.assertRaisesRegex(ValueError, "dirty checkout"):
                handoff.clean_head(self.repo, include_ignored=strict)

    def passing_report(self, mapping, obligations):
        expectations = dict(base="b" * 40, head=self.sha, tree="c" * 40, policy="e" * 64, external_base="d" * 40,
                            date="2026-01-10", obligations=obligations)
        rows = [dict(r, source="mapped_import", receipt_relation=None, counts=dict(passed=1, failed=0, skipped=0))
                for r in json.loads(mapping)["inputs"]]
        citations = [dict(id=k, verdict="PASS", missing=[], input_indices=[n]) for n, k in enumerate(obligations)]
        report = dict(schema_version=2, verdict="PASS", findings=[], notices=[], rejected_receipts=[],
                      comparison=dict(base_sha="b" * 40, head_sha=self.sha, receipt_reference_sha=self.sha,
                                      base_explicit=True, head_explicit=True, external_base_sha="d" * 40,
                                      base_policy_present=True), trust_tier="external-governance-dir",
                      governance_changes=[], policy_digest="e" * 64, tree_sha="c" * 40, as_of="2026-01-10",
                      selection=dict(mode="default", targets=[]),
                      execution=dict(run="not_requested", auto_receipts_enabled=False, checks=[]),
                      evidence_map_sha256=hashlib.sha256(mapping).hexdigest(), inputs=rows, obligations=citations)
        return report, expectations

    def unit_checkout(self):
        git(self.repo, "add", "unit.py")
        tree = git(self.repo, "write-tree")
        root = self.repo / ".keelume"
        (root / "invariants").mkdir(parents=True)
        (root / "keelume.toml").write_text("""schema_version = 1
id = "demo"
min_keelume_version = "3.0.0"
[review_seats]
default = ["maintainer"]
[checks.unit]
command = ["python3", "-B", "unit.py"]
format = "junit"
""")
        (root / "invariants/INV-test.toml").write_text("""schema_version = 1
id = "INV-test"
revision = 1
title = "Save"
status = "active"
authority = "Test"
beneficiaries = ["Editor"]
statement = "Save"
[surface_checks]
save = ["unit:save"]
""")
        git(self.repo, "add", ".keelume")
        self.commit()
        self.sha = handoff.clean_head(self.repo)
        return tree

    def test_identical_passing_xml_with_a_failed_teardown(self):
        (self.repo / "unit.py").write_text("""import sys
mode = sys.stdin.read()
name = "smoke" if mode == "smoke" else "save"
print(f'<testsuite><testcase name="{name}"/></testsuite>')
if mode == "fail":
    sys.exit("teardown failed")
""")
        if self.binary:
            tree = self.unit_checkout()
        good, smoke, bad = [run([sys.executable, "-B", "unit.py"], cwd=self.repo, input=mode, capture_output=True)
                            for mode in (b"required", b"smoke", b"fail")]
        self.assertEqual(good.stdout, bad.stdout)
        self.assertNotEqual(good.stdout, smoke.stdout)
        self.assertEqual((good.returncode, smoke.returncode, bad.returncode), (0, 0, 1))
        job, sibling = (8, 1, self.sha, 211), (8, 1, self.sha, 212)
        retry, failed = (8, 2, self.sha, 213), (8, 3, self.sha, 214)
        protected_maps = {}
        for identity, native in ((job, good), (sibling, smoke), (retry, smoke)):
            path = self.private / f"map-{identity[3]}.json"
            inputs = [dict(check_id="unit", raw_sha256=hashlib.sha256(native.stdout).hexdigest())]
            path.write_bytes(json.dumps(dict(schema_version=1, commit_sha=self.sha, inputs=inputs)).encode())
            protected_maps[(identity,)] = path
        producer = protected_maps[(job,)]
        obligations = {"INV-test/save": "unit"}
        if self.binary:
            xml = self.private / "unit.xml"
            xml.write_bytes(good.stdout)
            result = run([self.binary, "check", "--base", self.sha, "--head", self.sha, "--as-of", "2026-01-10",
                          "--evidence-map", producer, "--evidence", f"unit={xml}", "--format", "json"],
                         cwd=self.repo, capture_output=True)
            expected = dict(base=self.sha, head=self.sha, tree=tree, external_base=None, date="2026-01-10",
                            policy="abcb0d922d75666eebbdd9fa7beae15a72624e595d60ece9c7f8d48fb0589865",
                            obligations=obligations)
        else:
            report, expected = self.passing_report(producer.read_bytes(), obligations)
            result = CompletedProcess(["keelume"], 0, stdout=json.dumps(report).encode())
        handoff.accept(result, protected_maps, expected_jobs=[job], exits=[(job, good.returncode)], **expected)
        # Both smoke jobs succeeded. The full XML with its own map still gives a CLI PASS.
        for selected in (sibling, retry):
            with self.subTest(selected=selected), self.assertRaisesRegex(ValueError, "wrong producer map"):
                handoff.accept(result, protected_maps, expected_jobs=[selected],
                               exits=[(selected, smoke.returncode)], **expected)
        with self.assertRaisesRegex(ValueError, "missing producer map"):
            handoff.accept(result, {job[:3]: producer}, expected_jobs=[job], exits=[(job, 0)], **expected)
        for selected, observed in ((failed, (failed, bad.returncode)), (retry, (job, good.returncode))):
            with self.subTest(observed=observed), self.assertRaisesRegex(ValueError, "native job"):
                handoff.accept(result, protected_maps, expected_jobs=[selected], exits=[observed], **expected)

    def test_receiver_selects_the_map_issued_for_the_whole_matrix(self):
        records = self.matrix()
        self.artifact = self.artifact / "mac"
        self.job.update(name="mac", job_id=11, host="apple")
        self.checks.update(mac_dev=self.checks["linux_dev"], mac_release=self.checks["linux_release"])
        records.extend(self.matrix())
        mac = (8, 1, self.sha, 11)
        jobs = {"mac": (11, "apple"), "linux": (9, "native")}
        exits = [(mac, 0), (self.identity, 0)]
        expected = dict(self.expected, jobs=jobs, exits=exits)
        for invalid in (dict(exits=exits[:1]), dict(jobs={"mac": (9, "apple"), "linux": (11, "native")})):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                handoff.issue(records, **dict(expected, **invalid))
        with self.assertRaisesRegex(ValueError, "missing"):
            handoff.issue(records[:-1], **expected)

        key, mapping = handoff.issue(records[::-1], **expected)
        self.assertEqual(key, (self.identity, mac))
        producer = self.private / "map.json"
        producer.write_bytes(mapping)
        obligations = {"INV-a/dev": "linux_dev", "INV-a/release": "linux_release",
                       "INV-b/dev": "mac_dev", "INV-b/release": "mac_release"}
        report, acceptance = self.passing_report(mapping, obligations)
        result = CompletedProcess(["keelume"], 0, stdout=json.dumps(report).encode())

        def receive(*selected):
            handoff.accept(result, {key: producer}, expected_jobs=selected,
                           exits=[(job, 0) for job in reversed(selected)], **acceptance)

        receive(mac, self.identity)
        for selected in [(self.identity,), (self.identity, (8, 1, self.sha, 12))]:
            with self.subTest(selected=selected), self.assertRaisesRegex(ValueError, "missing producer map"):
                receive(*selected)

    def test_receiver_compares_independent_expectations_and_current_exit(self):
        job_key, mapping = handoff.issue(self.matrix(), **self.expected)
        producer = self.private / "map.json"
        producer.write_bytes(mapping)
        protected_maps = {job_key: producer}
        report, expected = self.passing_report(mapping, {"INV-a/dev": "linux_dev", "INV-a/release": "linux_release"})
        rows, citations = report["inputs"], report["obligations"]
        counts = rows[1]["counts"]
        job = self.identity

        def receive(code=0, exits=((job, 0),), expected_jobs=(job,), **edits):
            result = CompletedProcess(["keelume"], code, stdout=json.dumps(dict(report, **edits)).encode())
            handoff.accept(result, protected_maps, exits=exits, expected_jobs=expected_jobs, **expected)

        receive()
        for jobs, exits in [([], []), ([job, job], [(job, 0)]), ([job, job], [(job, 0), (job, 0)])]:
            with self.subTest(jobs=jobs, exits=exits), self.assertRaisesRegex(ValueError, "native job"):
                receive(exits=exits, expected_jobs=jobs)
        wrong_head = (8, 1, "b" * 40, 9)
        protected_maps[(wrong_head,)] = producer
        for other in ((7, 1, self.sha, 9), (8, 2, self.sha, 9), wrong_head):
            with self.subTest(other=other), self.assertRaisesRegex(ValueError, "missing producer map"):
                receive(exits=[(other, 0)], expected_jobs=[other])
            with self.subTest(mixed=other), self.assertRaisesRegex(ValueError, "native job identity"):
                receive(exits=[(job, 0), (other, 0)], expected_jobs=[job, other])
        for edits in (dict(exits=[]), dict(exits=[(job, 0), (job, 0)]),
                      dict(exits=[(job, False)]), dict(exits=[(job, 0.0)]),
                      dict(exits=[((8, 1, self.sha, 8), 0)]), dict(exits=[(job, 1)]),
                      dict(code=3), dict(code=2), dict(code=1), dict(schema_version=2.0), dict(verdict="OBSERVED"),
                      dict(notices=[dict(code="collision", subject="shared")]),
                      dict(governance_changes=[dict(id="EV-123456789012", change="added")]),
                      dict(inputs=[rows[0], dict(rows[1], counts=dict(counts, skipped=1))]),
                      dict(inputs=[rows[0], dict(rows[1], counts=dict(counts, failed=1))]),
                      dict(inputs=[rows[0], dict(rows[1], counts=dict(counts, passed=0))]),
                      dict(comparison=dict(report["comparison"], base_sha=self.sha)), dict(as_of="2026-01-11"),
                      dict(comparison=dict(report["comparison"], head_sha=None)),
                      dict(comparison=dict(report["comparison"], external_base_sha=None)),
                      dict(execution=dict(report["execution"], auto_receipts_enabled=True)),
                      dict(tree_sha="f" * 40), dict(policy_digest="0" * 64), dict(selection=None),
                      dict(evidence_map_sha256=None), dict(inputs=[dict(rows[0], source="unbound_import"), rows[1]]),
                      dict(obligations=[]), dict(obligations=[citations[0], dict(citations[1], input_indices=[-1])]),
                      dict(obligations=[dict(citations[0], input_indices=[1]), citations[1]])):
            with self.subTest(edits=edits), self.assertRaises(ValueError):
                receive(**edits)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python -B tests/test_handoff.py KEELUME")
    HandoffTest.binary = Path(sys.argv[1]).resolve(strict=True)
    unittest.main(argv=[sys.argv[0], "HandoffTest.test_identical_passing_xml_with_a_failed_teardown"])
