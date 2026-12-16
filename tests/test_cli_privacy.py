"""Check that the installed CLI keeps planted private values out of everything it prints."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ACCOUNT = "keelume-account-canary"
SECRET = "keelume-secret-canary"
GOVERNANCE = "keelume-governance-canary"


def verify(executable):
    with tempfile.TemporaryDirectory(prefix="keelume-privacy-") as temporary:
        root = Path(temporary).resolve()
        checkout = root / ACCOUNT / "checkout"
        governance = root / GOVERNANCE
        checkout.mkdir(parents=True)
        governance.mkdir()
        installed = Path(shutil.copy2(executable, checkout / executable.name))
        private = [ACCOUNT, SECRET, GOVERNANCE, str(root)]
        environment = {k: v for k, v in os.environ.items()
                       if not k.upper().startswith("GIT_") and k.upper() != "KEELUME_DIR"}
        environment.update(USER=ACCOUNT, USERNAME=ACCOUNT, LOGNAME=ACCOUNT,
                           HOME=str(root / ACCOUNT), USERPROFILE=str(root / ACCOUNT),
                           KEELUME_TEST_SECRET=SECRET)

        def run(expected_code, *args, **overrides):
            result = subprocess.run([installed, *args], cwd=checkout, capture_output=True,
                                    env={**environment, **overrides}, timeout=30)
            output = (result.stdout + result.stderr).decode("utf-8")
            if result.returncode != expected_code or not output.strip():
                raise AssertionError(f"keelume {args[0]} gave exit {result.returncode} or no output")
            if any(value.casefold() in output.casefold() for value in private):
                raise AssertionError(f"keelume {args[0]} printed a planted private value")
            return output

        offline = {"PATH": str(governance), "KEELUME_DIR": str(governance)}
        run(0, "--help", **offline)
        run(0, "--version", **offline)
        for command in ("impact", "check"):
            run(0, command, "--help", **offline)
            error = run(3, command, "--base", "HEAD", KEELUME_DIR=str(governance))
            if "KEELUME_DIR" not in error:
                raise AssertionError(f"{command} ignored the external policy setting")
            run(3, command, "--base", "HEAD", PATH=str(governance))
            for value in private:
                run(3, command, value)
                run(3, command, "--base", value)
    print("CLI privacy checks passed.")


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve(strict=True))
