"""Select policy-only CI for changes confined to known prose files."""

import json
import os
from pathlib import Path
import subprocess


PROSE = {
    "README.md", "AGENTS.md", "CONTRIBUTING.md", "docs/ROADMAP.md",
    ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/ISSUE_TEMPLATE/adapter.md", ".github/ISSUE_TEMPLATE/bug.md",
}


def docs_only(event_name, event, candidate_version=""):
    if event_name == "pull_request" and event["action"] in ("opened", "synchronize", "reopened"):
        pr = event["pull_request"]
        revisions = [pr["base"]["sha"] + "..." + pr["head"]["sha"]]
    elif event_name == "push" and event["ref"] == "refs/heads/main" and not candidate_version:
        revisions = [event["before"], event["after"]]
    else:
        return False

    # Include the deleted source when code moves to a documentation path.
    diff = subprocess.run(
        ["git", "diff", "--ignore-submodules=none", "--no-renames", "--name-only", "-z", *revisions, "--"],
        stdout=subprocess.PIPE,
    )
    if diff.returncode or not diff.stdout:
        return False
    paths = os.fsdecode(diff.stdout).rstrip("\0").split("\0")
    return PROSE.issuperset(paths)


if __name__ == "__main__":
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    docs = docs_only(os.environ["GITHUB_EVENT_NAME"], event, os.getenv("CANDIDATE_VERSION"))
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print(f"docs_only={str(docs).lower()}", file=output)
    if docs:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            print("Documentation only. Policy checks apply. No binaries, packages or test receipts are produced.",
                  file=summary)
