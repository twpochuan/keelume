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
        environment = dict(os.environ, USER=ACCOUNT, USERNAME=ACCOUNT, LOGNAME=ACCOUNT,
                           HOME=str(root / ACCOUNT), USERPROFILE=str(root / ACCOUNT),
                           KEELUME_DIR=str(governance), KEELUME_TEST_SECRET=SECRET)

        def run(expected_code, *args, **overrides):
            result = subprocess.run([installed, *args], cwd=checkout, capture_output=True,
                                    env={**environment, **overrides}, timeout=30)
            output = (result.stdout + result.stderr).decode("utf-8")
            if result.returncode != expected_code or not output.strip():
                raise AssertionError(f"keelume {args[0]} gave exit {result.returncode} or no output")
            if any(value.casefold() in output.casefold() for value in private):
                raise AssertionError(f"keelume {args[0]} printed a planted private value")
            return output

        run(0, "--help")
        run(0, "--version")
        run(0, "doctor")
        for value in private:
            run(3, "doctor", value)
        run(3, "doctor", PATH=str(governance))
    print("CLI privacy checks passed.")


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve(strict=True))
