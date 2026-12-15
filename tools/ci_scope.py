"""Select policy-only CI for changes confined to known prose files."""

import argparse
import json
import os
from pathlib import Path
import subprocess


PROSE = {
    "README.md", "AGENTS.md", "CONTRIBUTING.md", "docs/ROADMAP.md",
    ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/ISSUE_TEMPLATE/adapter.md", ".github/ISSUE_TEMPLATE/bug.md",
}


def prose_diff(*revisions):
    # Include the deleted source when code moves to a documentation path.
    diff = subprocess.run(
        ["git", "diff", "--ignore-submodules=none", "--no-renames", "--name-only", "-z", *revisions, "--"],
        stdout=subprocess.PIPE,
    )
    if diff.returncode or not diff.stdout:
        return False
    paths = os.fsdecode(diff.stdout).rstrip("\0").split("\0")
    return PROSE.issuperset(paths)


def docs_only(event_name, event, candidate_version="", require_merge=False):
    if event_name == "push" and event["ref"] == "refs/heads/main" and not candidate_version:
        return prose_diff(event["before"], event["after"])
    if event_name != "pull_request" or event["action"] not in ("opened", "synchronize", "reopened"):
        return False

    pr = event["pull_request"]
    base, head = pr["base"]["sha"], pr["head"]["sha"]
    if not prose_diff(base + "..." + head):
        return False
    if not require_merge:
        return True

    # The target can move a guide outside the allowlist while the PR edits it.
    merge_sha = os.getenv("GITHUB_SHA", "")
    checkout = subprocess.run(["git", "rev-list", "--parents", "-n", "1", "HEAD"],
                              stdout=subprocess.PIPE, text=True)
    if checkout.returncode or checkout.stdout.split() != [merge_sha, base, head]:
        return False
    return prose_diff(base, merge_sha)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-merge", action="store_true", help="Also check the PR merge candidate")
    args = parser.parse_args()
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    docs = docs_only(os.environ["GITHUB_EVENT_NAME"], event, os.getenv("CANDIDATE_VERSION"), args.require_merge)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print(f"docs_only={str(docs).lower()}", file=output)
    if docs:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            print("Documentation only for this workflow. Repository policy checks still apply.", file=summary)
