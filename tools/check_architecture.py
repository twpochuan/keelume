"""Check what the native CrateLens action analyzed for this checkout."""

import json
import os
from pathlib import Path
import subprocess
import sys


RULE = "cli-reachable-only"
ENTRY = "keelume::main"
PURE = {"pure-core": "keelume_core::**", "pure-model": "keelume_model::**"}
HOST_TARGETS = {f"std::{module}::**" for module in ("fs", "process", "env", "time", "io", "thread")}


def check_report(report, host, commit):
    version = report["schema_version"]
    if type(version) is not int or version != 2 or report["gating"] is not True:
        raise ValueError("Expected a gating CrateLens schema 2 report")
    scenarios = report["scenarios"]
    if not isinstance(scenarios, dict) or set(scenarios) != {"dev", "release"}:
        raise ValueError("Expected both dev and release")

    for name, result in [("report", report), *scenarios.items()]:
        code = result["exit_code"]
        if (type(code) is not int or code != 0 or result["verdict"] != "PASS"
                or result["configuration_errors"] != [] or result["coverage"]["gaps"] != []):
            raise ValueError(f"CrateLens {name} did not pass with complete coverage")
        if not commit or result["execution"]["checked_sha"] != commit:
            raise ValueError(f"CrateLens {name} checked a different commit")

    policy = report["policy_snapshot"]
    rule = policy["rules"][RULE]
    settings = rule["settings"]
    # CrateLens v0.1.3 defaults an omitted source to the entire workspace.
    if (rule["kind"] != "unreferenced" or settings["id"] != RULE
            or settings.get("from", "**") != "**"
            or settings["include_tests"] is not False or settings["severity"] != "error"
            or settings["roots"] != [ENTRY]):
        raise ValueError(f"Restore the production scope, severity and root of {RULE}")
    for rule_id, source in PURE.items():
        rule = policy["rules"][rule_id]
        settings = rule["settings"]
        if (rule["kind"] != "forbid" or settings["id"] != rule_id or settings["from"] != source
                or not isinstance(settings["to"], list) or not HOST_TARGETS.issubset(settings["to"])):
            raise ValueError(f"Restore the source and forbidden host targets of {rule_id}")
    waivers = policy["waivers"]
    if not isinstance(waivers, list):
        raise ValueError("Missing the CrateLens waiver list")
    for waiver in waivers:
        rule_id = waiver["rule"]
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError("Expected a rule ID for each CrateLens waiver")
        if rule_id == RULE or rule_id in PURE:
            raise ValueError(f"Remove the waiver for {rule_id}")

    for name, result in scenarios.items():
        execution = result["execution"]
        config = execution["configuration"]
        if config["profile"] != name or config["target"] != host or execution["compiler"]["host"] != host:
            raise ValueError(f"Expected the {name} profile on native host and target {host}")
        if (config["requested_features"] != [] or config["all_features"] is not False
                or config["no_default_features"] is not False):
            raise ValueError(f"Expected default Cargo feature selection in {name}")
        roots = execution["usage_roots"][RULE]
        reasons = roots[ENTRY]
        if (not isinstance(reasons, list) or "entry" not in reasons
                or not all(isinstance(reason, str) for reason in reasons)):
            raise ValueError(f"Missing the compiled {ENTRY} entry point in {name}")
        if len(roots) > 1:
            print(f"::warning::Review additional {RULE} roots in the {name} CrateLens report")


def check_metadata(metadata):
    members = metadata["workspace_members"]
    packages = metadata["packages"]
    if not isinstance(members, list) or not members or not isinstance(packages, list):
        raise ValueError("Expected workspace members and packages")
    ids = [package["id"] for package in packages]
    if (not all(isinstance(item, str) and item.strip() for item in members + ids)
            or len(set(members)) != len(members) or sorted(members) != sorted(ids)):
        raise ValueError("Each workspace member must match exactly one package")

    bins = []
    for package in packages:
        if package["publish"] != []:
            raise ValueError("Keep publish = false for every workspace package")
        targets = package["targets"]
        if not isinstance(targets, list) or not targets:
            raise ValueError("Expected Cargo targets for every workspace package")
        for target in targets:
            if target["kind"] == ["bin"]:
                bins.append((package["name"], target["name"]))
            elif target["kind"] == ["lib"] and target["name"] in ("keelume", "cli", "corpus"):
                raise ValueError("Reserve keelume, cli and corpus for the binary and integration tests")
            elif target["kind"] not in (["lib"], ["test"]):
                raise ValueError("Review new Cargo target kinds for extra reachability roots")
    if bins != [("keelume-cli", "keelume")]:
        raise ValueError("Expected only the keelume binary from keelume-cli")


def main(host):
    directory = os.environ["REPORT_DIR"]
    if not directory:
        raise ValueError("Missing the CrateLens action report directory")
    # PRs test the merge candidate. An annotated release tag must resolve to its commit.
    head, expected = subprocess.check_output(
        ["git", "rev-parse", "HEAD", os.environ["GITHUB_SHA"] + "^{commit}"], text=True
    ).splitlines()
    if head != expected:
        raise ValueError("The checkout differs from the workflow commit")
    check_report(json.loads((Path(directory) / "cratelens.json").read_bytes()), host, head)
    if host == "x86_64-unknown-linux-gnu":
        command = ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"]
        check_metadata(json.loads(subprocess.check_output(command)))
    print(f"Verified CrateLens dev and release on {host} at {head}")


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except KeyError as error:
        sys.exit(f"Missing required architecture field {error}")
    except (TypeError, OSError, subprocess.CalledProcessError):
        sys.exit("Cannot read the required CrateLens, checkout or Cargo metadata fields")
    except ValueError as error:
        sys.exit(str(error))
