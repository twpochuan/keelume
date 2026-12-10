"""Verify that the owner authorized publication of this exact version and commit."""

import os
import re
import subprocess

from distribution import output, workspace_version


def verify():
    tag = os.environ["GITHUB_REF_NAME"]
    if (os.environ["GITHUB_REF_TYPE"] != "tag" or os.environ["NEW_TAG"] != "true"
            or os.environ["GITHUB_ACTOR"] != os.environ["OWNER"]):
        raise ValueError("Publication requires a new tag pushed by the repository owner")
    if not re.fullmatch(r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", tag):
        raise ValueError("Expected a stable vMAJOR.MINOR.PATCH tag")
    if tag != "v" + workspace_version():
        raise ValueError("The tag differs from the workspace version")
    ref = "refs/tags/" + tag
    if output("git", "cat-file", "-t", ref) != "tag":
        raise ValueError("Publication requires an annotated tag")
    if output("git", "for-each-ref", "--format=%(contents:subject)", ref) != f"Publish Keelume {tag}":
        raise ValueError(f"Tag approval must read: Publish Keelume {tag}")
    if output("git", "rev-parse", ref) != os.environ["TAG_OBJECT"]:
        raise ValueError("The tag object differs from the original owner's push event")
    remote_tag = output("git", "ls-remote", "--exit-code", "--refs", "origin", ref)
    if remote_tag.split() != [os.environ["TAG_OBJECT"], ref]:
        raise ValueError("The remote tag changed since checkout")
    commit = output("git", "rev-parse", ref + "^{commit}")
    if commit != output("git", "rev-parse", "HEAD") or commit != output(
            "git", "rev-parse", os.environ["GITHUB_SHA"] + "^{commit}"):
        raise ValueError("The release checkout differs from the approved commit")
    subprocess.run(["git", "merge-base", "--is-ancestor", commit,
                    "refs/remotes/origin/" + os.environ["DEFAULT_BRANCH"]], check=True)


if __name__ == "__main__":
    verify()
