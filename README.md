<div align="center">

# Keelume

**Keep building without forgetting what matters.**

Catch missing tests and see which requirements changed, right in your local Git repository.

[![CI](https://github.com/twpochuan/keelume/actions/workflows/ci.yml/badge.svg)](https://github.com/twpochuan/keelume/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/twpochuan/keelume?label=release&color=blue)](https://github.com/twpochuan/keelume/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

[Try it locally](#try-it-locally) · [Pick up where you left off](#pick-up-where-you-left-off) · [Optional CI](#optional-ci) · [Limits](#what-a-pass-means) · [CLI reference](docs/REQUIREMENTS.md)

</div>

---

Six months after fixing a tricky bug, you rewrite your importer. Every test passes.
**Did the regression test for that bug actually run?**

Keelume is an offline command-line tool. Pick a few tests you can't afford to lose and record
them in Git. If one goes missing from a run, you get its name. If you removed it from the list,
you can check whether you recorded why.

**No GitHub account, remote, CI pipeline, or coding agent required.**

## A missing test can't fail.

Your CSV importer once read `"Lee, Sam",42` as three fields. You fixed it, wrote
`test_quoted_comma`, and saved the requirement in Git.

Later, you rename `test_names.py` to `names.py`. The test is still there, but pytest no longer
discovers it. The only other test passes.

| What you run locally | What you learn |
| --- | --- |
| `python3 -m pytest -q` | One test passed. Exit 0. |
| `keelume check --run` | `INCOMPLETE`. The report names `pytest:test_quoted_comma` as missing. Exit 2. |

The report gives you a test name to look up. In this case, renaming the file back is enough.

## Plans change. What still holds?

What if you also removed the test from the list and committed the change?

```diff
 [surface_checks]
-parser = ["pytest:test_plain", "pytest:test_quoted_comma"]
+parser = ["pytest:test_plain"]
```

Compare today's work with `csv-v1`, a local tag you made when both cases passed.

```sh
keelume impact csv-v1 HEAD
keelume check --base csv-v1 --run
```

`impact` reports `verification_only_changed`. The rule about quoted commas stayed the same.
The list of required tests changed. Here's the relevant part of the `check` report.

```text
verdict: VIOLATION
violations: 1
  unauthorized_change: "INV-CSV"
```

**Did I forget it, or did I decide to drop it?** Restore an accidental omission. For an intentional
change, record the reason with `keelume decide`. You can find it next time without searching old chats.

## Try it locally

![macOS Apple Silicon](https://img.shields.io/badge/macOS-Apple%20Silicon-000000?logo=apple&logoColor=white)
![Linux x86_64 and ARM64](https://img.shields.io/badge/Linux-x86__64%20%7C%20ARM64-FCC624?logo=linux&logoColor=black)
![Windows x86_64 MSVC](https://img.shields.io/badge/Windows-x86__64%20MSVC-0078D6)

Download the [v2.1.0 archive](https://github.com/twpochuan/keelume/releases/tag/v2.1.0) for your platform.
Linux requires glibc 2.35 or later. Compare the archive's SHA-256 with
[SHA256SUMS](https://github.com/twpochuan/keelume/releases/download/v2.1.0/SHA256SUMS) before extracting.
Put `keelume` on your PATH and run `keelume doctor` to check the binary and Git.

<details>
<summary><strong>Run the CSV example from scratch, entirely on your machine</strong></summary>

Use a fresh POSIX shell with Git configured for local commits, Python 3 and pytest.
Run these blocks in order in the same shell. Everything goes into a temporary repository with no remote.

**1. Save a working version.** The two TOML files describe the test command and the behavior to preserve.

```sh
unset KEELUME_DIR PYTEST_ADDOPTS
demo=$(mktemp -d) && cd "$demo" || exit 1
git init -q
keelume init --in-repo

cat > .gitignore <<'EOF'
__pycache__/
.pytest_cache/
reports/
.keelume/evidence/
.keelume/.keelume.lock
EOF

cat > test_csv.py <<'PY'
import csv

def test_plain():
    assert next(csv.reader(['Sam,42'])) == ['Sam', '42']
PY

cat > test_names.py <<'PY'
import csv

def test_quoted_comma():
    assert next(csv.reader(['"Lee, Sam",42'])) == ['Lee, Sam', '42']
PY

cat >> .keelume/keelume.toml <<'TOML'

[checks.pytest]
command = ["python3", "-m", "pytest", "--junitxml=reports/tests.xml"]
format = "junit"
output = "reports/tests.xml"
TOML

mkdir -p .keelume/invariants
cat > .keelume/invariants/INV-CSV.toml <<'TOML'
schema_version = 1
id = "INV-CSV"
revision = 1
title = "CSV parsing"
status = "active"
authority = "Maintainers"
beneficiaries = ["Import users"]
statement = "A comma inside a quoted field stays in that field."

[surface_checks]
parser = ["pytest:test_plain", "pytest:test_quoted_comma"]
TOML

git add .gitignore test_csv.py test_names.py .keelume
git commit -qm "Require both CSV cases"
git tag csv-v1
keelume check --run --report-dir reports/baseline
```

Both cases pass. The local tag gives you a stable point to compare against, even after several commits.

**2. Lose a test without deleting it.** Change only its filename.

```sh
git mv test_names.py names.py
git commit -qm "Shorten the module name"
python3 -m pytest -q
keelume check --run --report-dir reports/missing
```

pytest exits 0. Keelume exits 2 with this gap in `reports/missing/keelume-report.json`.

```json
{"code":"missing_required_id","id":"pytest:test_quoted_comma"}
```

**3. Try narrowing the list.** Remove the missing case from the requirement and commit the edit.

```sh
python3 - <<'PY'
from pathlib import Path
path = Path(".keelume/invariants/INV-CSV.toml")
path.write_text(path.read_text().replace(', "pytest:test_quoted_comma"', ''))
PY
git commit -qm "Drop the quoted comma check" -- .keelume/invariants/INV-CSV.toml
keelume impact csv-v1 HEAD
keelume check --base csv-v1 --run --report-dir reports/changed
```

The remaining case has a passing receipt. Keelume still flags the change to `INV-CSV` and exits 1
before starting pytest.

**4. Fix the oversight.** Restore test discovery and the original list in the demo repository.

```sh
git mv names.py test_names.py
git show csv-v1:.keelume/invariants/INV-CSV.toml > .keelume/invariants/INV-CSV.toml
git add .keelume/invariants/INV-CSV.toml
git commit -qm "Restore discovery and keep both cases required"
keelume check --base csv-v1 --run --report-dir reports/restored
keelume status --compact
```

Both tests pass again and `pending_count` returns to zero. You kept the original requirement,
so no new decision was needed. The four folders under `reports/` contain Markdown and JSON from each check.

</details>

### Start with one bug you don't want back

Keep your existing test runner. Keelume reads JUnit XML (pytest, cargo-nextest, Vitest),
Go test JSON and CrateLens v2 reports.

1. Run `keelume init --in-repo` in your project. An empty policy gives `INCOMPLETE` on `check`.
2. Add a test command to `.keelume/keelume.toml`. In `.keelume/invariants/INV-001.toml`, write down
   the behavior and the names of the tests that check it. The demo shows both files.
3. Ignore generated output and routine receipts. Run `keelume check --run`, then commit both TOML files.
   Save the commit ID or tag it locally.

Choose just the cases you would be surprised to lose. When you rename one, update its entry too.
[See one of Keelume's own requirements](.keelume/invariants/INV-001.toml).

## Pick up where you left off

Returning after a break? Run `keelume status --compact`. After the file rename in step 2,
you would see these lines in the same checkout.

```text
pending_count: 1
blockers: ["INV-CSV/parser"]
```

That tells you to revisit CSV parsing. After the fix, the count returns to zero.
Read the count directly. `status` exits 0 even when work remains.

**Choose the version you want to compare against.** Plain `check` compares HEAD with the working tree.
It can miss a requirement removed in a commit. Replace `csv-v1` with a tag or commit that contains
the requirements you want to preserve.

| Question | Command |
| --- | --- |
| Did the requirement change, or just its tests? | `keelume impact csv-v1 HEAD` |
| What still needs evidence or a fresh review? | `keelume check --base csv-v1` |
| Can I verify my working tree now? | `keelume check --base csv-v1 --run` |

### Working with a coding agent

You can give a fresh session the same starting point you would use yourself.

> Compare this checkout with `csv-v1`. Tell me which required test is missing and whether the list
> changed. Leave the code and requirements untouched.

A teammate can use the same records. Plans, scoped work packages and reviews are optional.
When you record implementation reviews, Keelume can flag later changes to the reviewed files.

## Optional CI

The same check can run on a pull request. Set `BASE` and `CANDIDATE` from the event's base and head
commit IDs. Fetch both commits and check out the clean head in isolation. Use a verified binary.
Review the configured commands first. They inherit the environment, so keep secrets and release
permissions out of the job.

```sh
unset KEELUME_DIR
keelume check --base "$BASE" --head "$CANDIDATE" --run
```

[Independent CI verification](CONTRIBUTING.md#independent-ci-verification) ·
[Our advisory workflow](.github/workflows/advisory.yml)

<details>
<summary><strong>See a real pytest example from our release CI</strong></summary>

We deliberately filtered one required case out of the unmodified MarkupSafe test suite.
pytest exited 0.

```text
38 passed, 39 skipped, 1 deselected in 0.17s
```

We passed the original reports to `keelume check --format json` using `--evidence`.
The combined experiment also included a skipped case and cached Go tests.
Here is the gap for the filtered case in the resulting `INCOMPLETE` report.

```json
{
  "code": "missing_required_id",
  "id": "pytest:tests.test_markupsafe::test_adding[markupsafe._native]"
}
```

[Experiment](tests/heldout.py) · [Required cases](tests/fixtures/heldout/root/invariants/INV-PYTHON.toml)

</details>

## What a pass means

A pass covers the selected requirements. An active waiver can satisfy one without a test run.
Other tests can fail. Keep running the full suite and reviewing the assertions.

| `check` exit | Meaning |
| --- | --- |
| 0 | `PASS`, or `OBSERVED` with `--allow-unconfigured` on an unconfigured project |
| 1 | `VIOLATION` |
| 2 | `INCOMPLETE` or `CONFLICT`. Look for known violations in the findings too. |
| 3 | Configuration, input or I/O error |

Use `--run` for fresh evidence. Imported reports can combine with stored receipts even if a report
contains zero cases. Neither `direct` in JSON nor the `evidence_inputs` totals identify which cases
ran this time.

Keelume only knows the requirements you record. It cannot judge whether a test proves a behavior.
Receipts are unsigned, and names on decisions and reviews are declarations.

## When is it worth the upkeep?

If you just need a reminder, a checklist may be enough. In our [handoff trial](docs/ROADMAP.md#what-the-handoff-trial-changed),
a one-page log and Keelume both led incoming agents to the right next step. Keelume reran 17 tests
to collect two new results.

Keelume is most useful when you want to repeat the comparison after each rewrite,
including the times you no longer remember which tests to look for.

---

One executable under 3 MB on each supported platform · Safe [Rust](rust-toolchain.toml) · No telemetry

[Contributing](CONTRIBUTING.md) · [Acceptance cases](docs/CORPUS.md) · [Roadmap](docs/ROADMAP.md) · [Apache 2.0](LICENSE)
