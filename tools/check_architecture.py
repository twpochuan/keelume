"""Check what the native CrateLens action analyzed for this checkout."""

import json
import os
from pathlib import Path
import subprocess
import sys


RULE = "cli-reachable-only"
ENTRY = "keelume::main"
ENTRY_FILE = "crates/keelume-cli/src/main.rs"
COMPILER = {"release": "1.100.1", "commit": "20ddd01716a87c0fcf06ae4752d85a4abc15bcdf"}
GATEWAYS = {
    "no-unsafe": {"@unsafe", "@ffi"},
    "offline-runtime": {"std::net::**", "std::os::unix::net::**", "std::os::linux::net::**", "std::os::windows::net::**"},
}
PURE = {"pure-core": "keelume_core::**", "pure-model": "keelume_model::**"}
HOST_TARGETS = {f"std::{module}::**" for module in ("fs", "process", "env", "time", "io", "thread")}


def check_limits(limits):
    warn = limits["warn_file_lines"]
    if (not isinstance(limits["include"], list) or "crates/**/*.rs" not in limits["include"]
            or type(warn) is not int or not 0 < warn <= 450):
        raise ValueError("Keep the 450-line warning for crates/**/*.rs")
    # CrateLens uses the last matching override. Review any new overrides before accepting them.
    files = limits["files"]
    if not isinstance(files, list) or len(files) != 1:
        raise ValueError("Expected one file limit override for the CLI entry point")
    entry = files[0]
    cap = entry["max_lines"]
    if (entry["path"] != ENTRY_FILE or entry["severity"] != "error"
            or type(cap) is not int or not 0 < cap <= 150):
        raise ValueError(f"Keep the 150-line error limit for {ENTRY_FILE}")


def check_report(report, host, commit):
    version = report["schema_version"]
    if type(version) is not int or version != 2 or report["gating"] is not True:
        raise ValueError("Expected a gating CrateLens schema 2 report")
    evidence = report["rust_evidence_version"]
    if report["analyzer_version"] != "0.2.0" or type(evidence) is not int or evidence != 1:
        raise ValueError("Expected CrateLens 0.2.0 with Rust evidence version 1")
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
    rules = policy["rules"]
    check_limits(rules["limits.file_lines"])
    for rule_id, targets in GATEWAYS.items():
        rule = rules[rule_id]
        settings = rule["settings"]
        if (rule["kind"] != "gateway" or settings["id"] != rule_id or settings["only_from"] != []
                or not isinstance(settings["targets"], list) or not targets.issubset(settings["targets"])):
            raise ValueError(f"Restore the forbidden targets and empty source list of {rule_id}")
    rule = rules[RULE]
    settings = rule["settings"]
    # CrateLens defaults an omitted source to the entire workspace.
    if (rule["kind"] != "unreferenced" or settings["id"] != RULE
            or settings.get("from", "**") != "**"
            or settings["include_tests"] is not False or settings["severity"] != "error"
            or settings["roots"] != [ENTRY]):
        raise ValueError(f"Restore the production scope, severity and root of {RULE}")
    for rule_id, source in PURE.items():
        rule = rules[rule_id]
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
        if rule_id in (RULE, "limits.file_lines") or rule_id in PURE or rule_id in GATEWAYS:
            raise ValueError(f"Remove the waiver for {rule_id}")

    for name, result in scenarios.items():
        execution = result["execution"]
        config = execution["configuration"]
        if execution["compiler"] != dict(COMPILER, host=host):
            raise ValueError(f"Expected the pinned CrateLens compiler on {host} in {name}")
        if config["profile"] != name or config["target"] != host:
            raise ValueError(f"Expected the {name} profile on native target {host}")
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
                bins.append((package["name"], target["name"], target["src_path"]))
            elif target["kind"] == ["lib"] and target["name"] in ("keelume", "cli", "corpus"):
                raise ValueError("Reserve keelume, cli and corpus for the binary and integration tests")
            elif target["kind"] not in (["lib"], ["test"]):
                raise ValueError("Review new Cargo target kinds for extra reachability roots")
    entry = str(Path(metadata["workspace_root"]) / ENTRY_FILE)
    if bins != [("keelume-cli", "keelume", entry)]:
        raise ValueError(f"Expected only the keelume binary from keelume-cli at {ENTRY_FILE}")


def main(host):
    directory = os.environ["REPORT_DIR"]
    if not directory:
        raise ValueError("Missing the CrateLens action report directory")
    # The advisory checks the PR head. Native jobs check the merge candidate or a resolved tag.
    head, expected = subprocess.check_output(
        ["git", "rev-parse", "HEAD", os.environ["EXPECTED_SHA"] + "^{commit}"], text=True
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
