"""Propose a stable version as a draft PR after CI verifies the default branch."""

import json
import os
from pathlib import Path
import re
import subprocess

from distribution import output, workspace_version


STABLE = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")


def remote_tip(branch):
    ref = "refs/heads/" + branch
    result = output("git", "ls-remote", "--refs", "origin", ref)
    return result.split()[0] if result else None


def propose():
    requested = os.environ["CANDIDATE_VERSION"]
    if not STABLE.fullmatch(requested):
        raise ValueError("KEELUME_CANDIDATE_VERSION must be a stable major.minor.patch version")
    current = workspace_version()
    if requested == current:
        print("The requested version is already on the default branch.")
        return
    current_base = current.split("-", 1)[0]
    if tuple(map(int, requested.split("."))) < tuple(map(int, current_base.split("."))):
        raise ValueError("The candidate must advance the workspace version")
    base = os.environ["DEFAULT_BRANCH"]
    sha = os.environ["CI_SHA"]
    if output("git", "rev-parse", "HEAD") != sha or remote_tip(base) != sha:
        print("The default branch advanced. Its next green run can propose the candidate.")
        return
    branch = "release/v" + requested
    existing = json.loads(output("gh", "pr", "list", "--state", "open", "--base", base,
                                 "--head", branch, "--json", "isCrossRepository,headRefOid"))
    same_repo = [pr for pr in existing if not pr["isCrossRepository"]]
    if same_repo:
        print("The version already has an open candidate PR.")
        runs = json.loads(output("gh", "run", "list", "--workflow", "ci.yml", "--branch", branch,
                                 "--commit", same_repo[0]["headRefOid"], "--json", "databaseId"))
        if not runs:
            subprocess.run(["gh", "workflow", "run", "ci.yml", "--ref", branch], check=True)
        return
    manifest = Path("Cargo.toml")
    original = manifest.read_text(encoding="utf-8")
    section = re.compile(r'(?m)(^\[workspace\.package\][^\n]*\n(?:[^\[\n][^\n]*\n|\n)*?^version\s*=\s*")'
                         + re.escape(current) + '"')
    updated, count = section.subn(lambda m: m[1] + requested + '"', original)
    if count != 1:
        raise ValueError("Expected exactly one workspace.package.version assignment")
    manifest.write_text(updated, encoding="utf-8")
    subprocess.run(["cargo", "metadata", "--format-version", "1"], stdout=subprocess.DEVNULL, check=True)
    if workspace_version() != requested or output("git", "diff", "--name-only").splitlines() != [
            "Cargo.lock", "Cargo.toml"]:
        raise ValueError("The candidate must update only the workspace manifest and lockfile")
    subprocess.run(["git", "add", "--", "Cargo.toml", "Cargo.lock"], check=True)
    branch_tip = remote_tip(branch)
    if branch_tip:
        # Recover a previously pushed branch only when its parent and tree match exactly.
        subprocess.run(["git", "fetch", "--no-tags", "origin", "refs/heads/" + branch], check=True)
        if (output("git", "rev-parse", "FETCH_HEAD") != branch_tip
                or output("git", "show", "-s", "--format=%P", branch_tip) != sha
                or output("git", "rev-parse", branch_tip + "^{tree}") != output("git", "write-tree")):
            raise ValueError("The reserved branch has different changes and needs owner review")
    else:
        subprocess.run(["git", "-c", "user.name=github-actions[bot]", "-c",
                        "user.email=41898282+github-actions[bot]@users.noreply.github.com",
                        "commit", "-m", f"Propose Keelume {requested}"], check=True)
        subprocess.run(["git", "push", "--no-follow-tags", "origin", "HEAD:refs/heads/" + branch], check=True)
    try:
        subprocess.run(["gh", "pr", "create", "--draft", "--base", base, "--head", branch,
                        "--title", f"Propose Keelume {requested}",
                        "--body", f"Review the workspace and lockfile changes for Keelume {requested}. "
                        "Merging, tagging and publication require explicit owner approval."], check=True)
    except subprocess.CalledProcessError as error:
        raise SystemExit("Draft creation failed. Check the preceding GitHub error and the repository "
                         "setting that allows GitHub Actions to create pull requests.") from error
    # A branch created with GITHUB_TOKEN does not trigger its own push workflow.
    subprocess.run(["gh", "workflow", "run", "ci.yml", "--ref", branch], check=True)


if __name__ == "__main__":
    propose()
