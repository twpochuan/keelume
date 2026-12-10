"""Check tracked paths, file contents, and GitHub change metadata for forbidden scripts."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys


# Include supplementary planes, compatibility forms, and phonetic extensions.
# Keep the policy independent of the host Python Unicode database version.
FORBIDDEN = re.compile(
    "["
    "\u0400-\u052f\u1c80-\u1c8f\u1d2b\u1d78\u2de0-\u2dff\ua640-\ua69f"
    "\ufe2e-\ufe2f\U0001e030-\U0001e08f"
    "\u0600-\u06ff\u0750-\u077f\u0870-\u089f\u08a0-\u08ff"
    "\ufb50-\ufdff\ufe70-\ufefc\U00010e60-\U00010e7f"
    "\U00010ec0-\U00010eff\U0001ec70-\U0001ecbf\U0001ed00-\U0001ed4f\U0001ee00-\U0001eeff"
    "\u1100-\u11ff\u3130-\u318f\ua960-\ua97f\uac00-\ud7ff\uffa0-\uffdc"
    "\u2e80-\u2fdf\u2ff0-\u303f\u3040-\u30ff\u3100-\u312f"
    "\u3190-\u33ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff"
    "\ufe10-\ufe1f\ufe30-\ufe4f\ufe50-\ufe6f"
    "\uff01-\uff0f\uff1a-\uff20\uff3b-\uff40\uff5b-\uff9f"
    "\U00016fe0-\U00016fff\U0001aff0-\U0001afff"
    "\U0001b000-\U0001b16f\U0001f200-\U0001f2ff"
    "\U00020000-\U0002fa1f\U00030000-\U0003347f"
    "]"
)


def git(*args):
    return subprocess.check_output(["git", *args])


def check_text(label, value):
    match = FORBIDDEN.search(value)
    if match:
        line = value.count("\n", 0, match.start()) + 1
        print(f"{label}:{line}: forbidden character U+{ord(match[0]):04X}", file=sys.stderr)
        return False
    return True


def check_files():
    valid = True
    paths = git("ls-files", "--cached", "-z").split(b"\0")
    for raw_path in filter(None, paths):
        name = raw_path.decode("utf-8")
        label = ascii(name)
        valid &= check_text(f"tracked path {label}", name)
        path = Path(name)
        try:
            if path.is_symlink():
                content = os.readlink(path)
            else:
                content = path.read_bytes().decode("utf-8")
            valid &= check_text(label, content)
        except (OSError, UnicodeError) as error:
            print(f"{label}: cannot scan as UTF-8 text: {error}", file=sys.stderr)
            valid = False
    return valid


def check_event(event_name, event):
    valid = True
    if event_name == "pull_request":
        pr = event["pull_request"]
        for field in ("title", "body"):
            valid &= check_text(f"pull request {field}", pr[field] or "")
        revisions = f"{pr['base']['sha']}..{pr['head']['sha']}"
    elif event_name == "push" and not event.get("deleted"):
        before = event["before"]
        revisions = event["after"] if set(before) == {"0"} else f"{before}..{event['after']}"
    else:
        return valid
    history = git("log", "-z", "--format=%H%x00%B", revisions, "--")
    fields = history.decode("utf-8").split("\0")
    for commit, message in zip(fields[::2], fields[1::2]):
        valid &= check_text(f"commit {commit}", message)
    return valid


def main():
    root = git("rev-parse", "--show-toplevel").decode("utf-8").rstrip("\n")
    os.chdir(root)
    valid = check_files()
    if os.environ.get("GITHUB_EVENT_PATH"):
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
        valid &= check_event(os.environ["GITHUB_EVENT_NAME"], event)
    if valid:
        print("English policy scan passed.")
    return 0 if valid else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"English policy scan failed: {error}")
