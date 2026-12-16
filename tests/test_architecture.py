"""Exercise the native CI checks without running Rust or CrateLens."""

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import call, patch

from tools.check_architecture import __file__ as checker_path, check_metadata, check_report, main

if Path(checker_path).resolve() != Path(__file__).resolve().parents[1] / "tools/check_architecture.py":
    raise ImportError("Expected tools/check_architecture.py from this checkout")


HOST = "x86_64-pc-windows-msvc"
SHA = "a" * 40
RULE = "cli-reachable-only"
ENTRY = "keelume::main"


def report(host=HOST):
    def passed():
        return {"verdict": "PASS", "exit_code": 0, "configuration_errors": [],
                "coverage": {"gaps": [], "exclusions": [{"code": "not_applicable"}]},
                "execution": {"checked_sha": SHA}}

    settings = {"id": RULE, "from": "**", "include_tests": False, "roots": [ENTRY], "severity": "error"}
    policy = {"rules": {RULE: {"kind": "unreferenced", "settings": settings}}, "waivers": []}
    for crate in ("core", "model"):
        name = f"pure-{crate}"
        targets = ["std::fs::**", "std::process::**", "std::env::**",
                   "std::time::**", "std::io::**", "std::thread::**"]
        settings = {"id": name, "from": f"keelume_{crate}::**", "to": targets}
        policy["rules"][name] = {"kind": "forbid", "settings": settings}
    data = dict(passed(), schema_version=2, gating=True, policy_snapshot=policy, scenarios={})
    for name in ("dev", "release"):
        scenario = passed()
        scenario["execution"].update(
            scenario=f"{name};target={host}", compiler={"host": host},
            configuration={"profile": name, "target": host, "requested_features": [],
                           "all_features": False, "no_default_features": False},
            usage_roots={RULE: {ENTRY: ["entry", "explicit: keelume::main"]}},
        )
        data["scenarios"][name] = scenario
    return data


class ReportTest(unittest.TestCase):
    def test_only_extra_inferred_roots_need_review(self):
        data = report()
        with contextlib.redirect_stdout(io.StringIO()) as output:
            check_report(data, HOST, SHA)
        self.assertEqual(output.getvalue(), "")
        policy = data["policy_snapshot"]
        del policy["rules"][RULE]["settings"]["from"]
        policy["waivers"].append({"rule": "another-rule"})
        roots = data["scenarios"]["dev"]["execution"]["usage_roots"][RULE]
        roots["other"] = ["potential-external-trait-dispatch"]
        with contextlib.redirect_stdout(io.StringIO()) as output:
            check_report(data, HOST, SHA)
        self.assertIn("::warning::", output.getvalue())

    def test_reject_incomplete_or_mismatched_runs(self):
        data = report()
        release = data["scenarios"]["release"]
        run = release["execution"]
        for row, key, value in [
            (data, "schema_version", 2.0), (data, "gating", 1),
            (data, "scenarios", {"release": release}), (data["execution"], "checked_sha", None),
            (data["scenarios"]["dev"]["execution"], "checked_sha", "b" * 40),
            (data, "exit_code", False), (data["coverage"], "gaps", ["missing"]),
            (release, "verdict", "VIOLATION"), (release, "exit_code", 0.0),
            (release, "configuration_errors", ["invalid"]), (release, "coverage", {}),
            (run, "checked_sha", "b" * 40), (run["compiler"], "host", "other"),
            (run["configuration"], "target", "other"), (run["configuration"], "profile", "dev"),
            (run["usage_roots"][RULE], ENTRY, ["explicit: keelume::main"]),
            (run["usage_roots"][RULE], ENTRY, "entry"),
            (data["policy_snapshot"]["rules"][RULE], "kind", "forbid"),
        ]:
            with self.subTest(key=key, value=value), patch.dict(row, {key: value}):
                with self.assertRaises((KeyError, ValueError)):
                    check_report(data, HOST, SHA)

        for profile in ("dev", "release"):
            for key, override in [
                ("requested_features", ["sample"]), ("all_features", True), ("no_default_features", True),
            ]:
                data = report()
                config = data["scenarios"][profile]["execution"]["configuration"]
                for value in (override, 0):
                    config[key] = value
                    with self.subTest(profile=profile, key=key, value=value), self.assertRaises(ValueError):
                        check_report(data, HOST, SHA)
                del config[key]
                with self.subTest(profile=profile, missing=key), self.assertRaises((KeyError, ValueError)):
                    check_report(data, HOST, SHA)

    def test_purity_rules_can_be_strengthened_but_not_weakened_or_waived(self):
        for name, wrong_source in [("pure-core", "keelume_model::**"), ("pure-model", "keelume_core::**")]:
            data = report()
            policy = data["policy_snapshot"]
            rules = policy["rules"]
            rule = rules[name]
            settings = rule["settings"]
            with self.subTest(missing=name), patch.dict(rules), self.assertRaises((KeyError, ValueError)):
                del rules[name]
                check_report(data, HOST, SHA)
            for row, key, value in [
                (rule, "kind", "gateway"), (settings, "id", "other"), (settings, "from", wrong_source),
                (settings, "to", dict.fromkeys(settings["to"])),
                (policy, "waivers", [{"rule": name, "scenario": "release"}]),
            ]:
                with self.subTest(rule=name, key=key), patch.dict(row, {key: value}), self.assertRaises(ValueError):
                    check_report(data, HOST, SHA)
            targets = settings["to"]
            for target in targets:
                remaining = [item for item in targets if item != target]
                with self.subTest(rule=name, missing=target), patch.dict(settings, to=remaining):
                    with self.assertRaises(ValueError):
                        check_report(data, HOST, SHA)
            settings.update(to=["std::sync::**", *reversed(targets)], reason="Stricter boundary")
            check_report(data, HOST, SHA)

    def test_reject_weaker_reachability_or_waivers(self):
        for field, value in [
            ("id", "other"), ("from", "keelume::**"), ("include_tests", 0), ("include_tests", True),
            ("severity", "warning"), ("roots", []), ("roots", [ENTRY, "other"]),
        ]:
            data = report()
            data["policy_snapshot"]["rules"][RULE]["settings"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                check_report(data, HOST, SHA)
        for waivers in ({}, [{"rule": None}], [{"rule": RULE, "scenario": "dev"}]):
            data = report()
            data["policy_snapshot"]["waivers"] = waivers
            with self.subTest(waivers=waivers), self.assertRaises(ValueError):
                check_report(data, HOST, SHA)


class MetadataTest(unittest.TestCase):
    def setUp(self):
        self.binary = {"kind": ["bin"], "name": "keelume"}
        self.cli = {"id": "a", "name": "keelume-cli", "publish": [], "targets": [self.binary]}
        self.core = {"id": "b", "name": "core", "publish": [], "targets": [{"kind": ["lib"], "name": "core"}]}
        self.data = {"workspace_members": ["b", "a"], "packages": [self.cli, self.core]}

    def test_private_members_and_packages_match_exactly_once(self):
        check_metadata(self.data)
        for members in ([], ["a"], ["a", "b", "b"], ["a", ""], ["a", "c"], "ab"):
            with self.subTest(members=members), self.assertRaises(ValueError):
                check_metadata(dict(self.data, workspace_members=members))
        for packages in ([self.cli], [self.cli, self.core, self.core], [self.cli, self.cli]):
            with self.assertRaises(ValueError):
                check_metadata(dict(self.data, packages=packages))
        for publish in (None, False, ["registry"]):
            self.core["publish"] = publish
            with self.assertRaises(ValueError):
                check_metadata(self.data)

    def test_only_the_product_binary_libraries_and_tests(self):
        self.cli["targets"].append({"kind": ["test"], "name": "more_tests"})
        for name in ("keelume", "cli", "corpus"):
            self.cli["targets"].append({"kind": ["test"], "name": name})
            with self.subTest(name=name):
                check_metadata(self.data)
                with patch.dict(self.core["targets"][0], name=name), self.assertRaises(ValueError):
                    check_metadata(self.data)
        with patch.dict(self.cli, name="other"), self.assertRaises(ValueError):
            check_metadata(self.data)
        for targets in ([], [self.binary, self.binary], [dict(self.binary, name="other")],
                        [self.binary, {"kind": ["example"], "name": "keelume"}]):
            self.cli["targets"] = targets
            with self.subTest(targets=targets), self.assertRaises(ValueError):
                check_metadata(self.data)

    def test_native_job(self):
        linux = "x86_64-unknown-linux-gnu"
        for host, event, profile, publish, error in [
            (linux, SHA, "release", [], None),
            (linux, "b" * 40, "release", [], "checkout"),
            (linux, SHA, "dev", [], "release"),
            (linux, SHA, "release", None, "publish"),
            ("aarch64-unknown-linux-gnu", SHA, "release", [], None),
            (HOST, SHA, "release", None, None),
        ]:
            with self.subTest(host=host, error=error), tempfile.TemporaryDirectory() as directory:
                data = report(host)
                data["scenarios"]["release"]["execution"]["configuration"]["profile"] = profile
                Path(directory, "cratelens.json").write_text(json.dumps(data), encoding="utf-8")
                self.core["publish"] = publish
                replies = [f"{SHA}\n{event}\n", json.dumps(self.data).encode()]
                with (
                    patch.dict("os.environ", REPORT_DIR=directory, GITHUB_SHA=event),
                    patch("subprocess.check_output", side_effect=replies) as command,
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    if error:
                        with self.assertRaisesRegex(ValueError, error):
                            main(host)
                    else:
                        main(host)
                        expected = [call(["git", "rev-parse", "HEAD", event + "^{commit}"], text=True)]
                        if host == linux:
                            expected.append(call([
                                "cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1",
                            ]))
                        self.assertEqual(command.call_args_list, expected)
