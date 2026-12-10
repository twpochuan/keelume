"""Check the installed Stage 0 output boundary with synthetic private values."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def verify(executable):
    account = "keelume-private-user-canary"
    secret = "keelume-env-secret-canary"
    private_id = "keelume-governance-dir-canary"
    with tempfile.TemporaryDirectory(prefix="keelume-privacy-") as temporary:
        root = Path(temporary)
        checkout = root / account / "checkout"
        governance = root / private_id
        checkout.mkdir(parents=True)
        governance.mkdir()
        installed = Path(shutil.copy2(executable, checkout / executable.name))
        env = dict(os.environ, USER=account, USERNAME=account, LOGNAME=account,
                   KEELUME_DIR=str(governance), KEELUME_TEST_SECRET=secret)
        forbidden = [
            account, secret, private_id, str(root), str(checkout), str(installed),
            "/Users/" + account, "/home/" + account, "C:\\Users\\" + account,
            "\\\\private-host\\private-share", "private-host", "private-share",
        ]

        def run(expected_codes, args, environment):
            result = subprocess.run([installed, *args], cwd=checkout, env=environment,
                                    capture_output=True, timeout=30)
            output = (result.stdout + result.stderr).decode("utf-8", errors="replace")
            if result.returncode not in expected_codes or not output.strip():
                raise AssertionError("The CLI returned an unexpected exit code or empty output")
            if any(token.casefold() in output.casefold() for token in forbidden):
                raise AssertionError("Private input reached a Stage 0 output channel")
            if args == ["doctor"] and any(v in output.splitlines() for v in ("OBSERVED", "PASS")):
                raise AssertionError("A platform diagnostic emitted a governance verdict")

        run({0}, ["--help"], env)
        run({0}, ["--version"], env)
        run({0}, ["doctor"], env)
        for token in forbidden:
            run({3}, ["--governance-dir", token], env)
        run({3}, ["doctor"], dict(env, PATH=str(governance)))
        if os.name == "posix":
            # A successful adapter probe can contain hostile free-form version text.
            git = governance / "git"
            git.write_text('#!/bin/sh\nprintf "git version 2.0 %s\\n" "$KEELUME_TEST_SECRET"\n',
                           encoding="ascii")
            git.chmod(0o700)
            run({0, 3}, ["doctor"], dict(env, PATH=str(governance)))
    print("Stage 0 CLI privacy checks passed.")


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve(strict=True))
