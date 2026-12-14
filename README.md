<div align="center">

# Keelume

**Keep track of what your software is supposed to do.**

A local CLI for tracking software requirements, the tests that verify them, and the decisions that change them.

[![CI](https://github.com/twpochuan/keelume/actions/workflows/ci.yml/badge.svg)](https://github.com/twpochuan/keelume/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/twpochuan/keelume?label=release&color=blue)](https://github.com/twpochuan/keelume/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

[How it works](#one-requirement-through-a-rewrite) · [Try it locally](#try-it-locally) · [Pick up where you left off](#pick-up-where-you-left-off) · [Optional CI](#optional-ci) · [Limits](#what-a-pass-means) · [CLI reference](docs/REQUIREMENTS.md)

</div>

---

Git shows you how your code changed. Your test runner tells you which tests passed.

**After six months of changes, are you still testing what you agreed to build?**

Write a requirement and the names of its tests in a small TOML file. Commit it alongside your code.
`keelume check --run` runs your existing test command and compares the results with that list.
Choose an earlier commit or tag to see what changed and whether someone recorded why.

You can do all of this offline in a local Git repository. No server, GitHub account, CI pipeline,
or coding agent required.

## One requirement through a rewrite

### What did we agree to build?

Your CSV importer should read `"Lee, Sam",42` as two fields. You already have tests for plain
and quoted names. Here's the part of `.keelume/invariants/INV-CSV.toml` that connects them to the rule.

```toml
statement = "A comma inside a quoted field stays in that field."

[surface_checks]
parser = ["pytest:test_plain", "pytest:test_quoted_comma"]
```

The `statement` tells a reader what the importer should do. The `parser` list tells Keelume which
cases to look for in the pytest report. Both pass, so you tag this version `csv-v1`.

### Are we still testing it?

During a rewrite, you rename `test_names.py` to `names.py`. The quoted comma test is still there,
but pytest no longer discovers it.

| What you run locally | What you learn |
| --- | --- |
| `python3 -m pytest -q` | One test passed. Exit 0. |
| `keelume check --run` | `INCOMPLETE`. The report names `pytest:test_quoted_comma` as missing. Exit 2. |

Renaming the file back lets pytest find the test again.

### What changed, and why?

What if someone instead removes the missing test from the list and commits the edit?

```diff
 [surface_checks]
-parser = ["pytest:test_plain", "pytest:test_quoted_comma"]
+parser = ["pytest:test_plain"]
```

Compare the current version with the tag you saved.

```sh
keelume impact csv-v1 HEAD
keelume check --base csv-v1 --run
```

`impact` reports `verification_only_changed`. The rule about quoted commas stayed the same.
The list of required tests changed. With no recorded decision for that edit, `check` reports a violation.

```text
verdict: VIOLATION
violations: 1
  unauthorized_change: "INV-CSV"
```

If the edit was accidental, restore the filename and the list. For a deliberate change, use
`keelume decide` to record the reason and commit it with the revised requirement. The walkthrough
below shows both paths.

## Try it locally

![macOS Apple Silicon](https://img.shields.io/badge/macOS-Apple%20Silicon-000000?logo=apple&logoColor=white)
![Linux x86_64 and ARM64](https://img.shields.io/badge/Linux-x86__64%20%7C%20ARM64-FCC624?logo=linux&logoColor=black)
![Windows x86_64 MSVC](https://img.shields.io/badge/Windows-x86__64%20MSVC-0078D6)

**Upgrading from v2?** If you read JSON from `check`,
[migrate your reader to schema 2](CONTRIBUTING.md#migrating-check-reports-to-schema-2) first.
Existing policies and receipts need no conversion.

Choose a **v3.0.0** binary for your platform or build it from source.

- **Download.** Look for v3.0.0 on the [Releases page](https://github.com/twpochuan/keelume/releases).
  Verify the archive's SHA-256 against `SHA256SUMS` from the same release before extracting it.
  Linux requires glibc 2.35 or later.
- **Build.** Run `cargo build --release --locked` in this checkout. The binary is in `target/release/`.

Put `keelume` on your PATH. Run `keelume --version` to confirm `keelume 3.0.0` and `keelume doctor` to check Git.

<details>
<summary><strong>Run the CSV example from scratch, entirely on your machine</strong></summary>

Use a fresh POSIX shell with Git configured for local commits, Python 3 and pytest.
Run these blocks in order in the same shell. Steps 2 and 3 return nonzero exit codes on purpose.
Everything goes into a temporary repository with no remote.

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

Keelume can reuse the passing result for the remaining test from step 2. It still flags the change
to `INV-CSV` and exits 1 before starting pytest.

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
so no new decision was needed.

**5. Record an intentional change.** Suppose users also rely on plain, unquoted imports.
Make that behavior an explicit part of the requirement. The existing `test_plain` already checks it.

```sh
python3 - <<'PY'
from pathlib import Path
path = Path(".keelume/invariants/INV-CSV.toml")
text = path.read_text().replace("revision = 1", "revision = 2")
path.write_text(text.replace('statement = "', 'statement = "An unquoted comma separates fields. '))
PY

keelume decide amend --target INV-CSV --by maintainer \
  --reason "Customers rely on imports with unquoted names as well as quoted names."
git add .keelume/invariants/INV-CSV.toml .keelume/decisions/DEC-0001.toml
git commit -qm "Require plain and quoted CSV fields"
keelume impact csv-v1 HEAD
keelume check --base csv-v1 --run --report-dir reports/amended
```

This time `impact` reports `requirement_changed`. The decision in `.keelume/decisions/DEC-0001.toml`
records the reason for revision 2. Both required tests pass and `check` returns `PASS`.

</details>

### Start with one requirement in your project

Keep your existing test runner. Keelume reads JUnit XML (pytest, cargo-nextest, Vitest),
Go test JSON and CrateLens v2 reports.

1. Run `keelume init --in-repo` in your project. An empty policy gives `INCOMPLETE` on `check`.
2. Add a test command to `.keelume/keelume.toml`. In `.keelume/invariants/INV-001.toml`, write down
   the behavior and the names of the tests that check it. The demo shows both files.
3. Ignore generated output and routine receipts. Run `keelume check --run`, then commit both TOML files.
   Save the commit ID or tag it locally.

If you rename a required test later, update its entry and record the change with `keelume decide amend`
as in step 5. Commit the updated list and the decision together.
[See one of Keelume's own requirements](.keelume/invariants/INV-001.toml).

## When a change spans several parts of the project

The CSV example needs only an invariant. Suppose a rewrite must preserve quoted commas in both a CLI
and a library. How would you notice if everyone finished the CLI work and nobody took the library change?

A **Plan** lists requirements and the positive and negative checks for each place they apply. Each
requirement needs one active or completed **work package** (WP) to own it. A WP names the paths it can
change and its dependencies. Keelume checks path limits, required reviews and whether direct
dependencies are marked done.

Imagine a Plan called `PLAN-CSV` with separate CLI and library requirements. Only the CLI has an owner.

- `keelume check --wp WP-CLI` can pass for the CLI work alone.
- `keelume check --plan PLAN-CSV` also checks the library requirement. It reports `INCOMPLETE`
  with `unowned_requirement`.

Both commands keep active invariants. For a real example, see [Keelume's own Plan](.keelume/plans/PLAN-001.toml)
and [the WP that owns both requirements](.keelume/work/WP-001.toml).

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

Give the agent room to choose an implementation. Agree separately on any change to the requirement
or its required tests.

### Working on parallel pull requests

One agent can work on the CSV library while another works on the CLI. Give each a separate checkout
and branch. Commit shared requirements and reviews so both agents and CI can read them from Git.
An ordinary bug fix can use existing records. If CI runs Keelume, contributors can open a PR
without installing it locally.

Keep a feature's active WP on its branch. On a shared branch, even an unrelated fix has to fit
the paths of the active WPs. When the work is complete, check the final WP explicitly before merging.

Two passing PRs can still disagree on how to parse a quoted name. Check the combined version against
the shared requirements before merging. On GitHub, keep the PR head and the proposed merge commit
distinct when you [compare results](CONTRIBUTING.md#parallel-pull-requests).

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

Use `--run` for fresh evidence. If a check runs and misses a required test, Keelume flags the gap.
By default, a matching receipt from an earlier run can fill a gap in an imported report.
To check the saved pytest report on its own, run this immediately after step 2 of the
[CSV example](#try-it-locally).

```sh
keelume check --no-auto-receipts --evidence pytest=reports/tests.xml
```

Keelume reports `pytest:test_quoted_comma` as missing and exits 2 without rerunning pytest.
[Verify the source of each report separately](CONTRIBUTING.md#independent-ci-verification).

Keelume only knows the requirements you record. It cannot judge whether a test proves a behavior.
Receipts are unsigned, and names on decisions and reviews are declarations.

If one job runs tests and another imports the reports, use `--evidence-map` to
[check the commit and report assignments](CONTRIBUTING.md#verify-report-assignments).
Keep the original map from a trusted producer.

Capture the result when you run the checks. Use `keelume check --run --format json` to see which checks
Keelume attempted and which inputs each requirement cites. Add `--report-dir DIR` to the same command
to save `DIR/keelume-report.json`.
A later `keelume check --format json` makes a new judgment and can reuse receipts.

## When is it worth the upkeep?

If you just need a reminder, a checklist may be enough. In our [handoff trial](docs/ROADMAP.md#what-the-handoff-trial-changed),
a one-page log and Keelume both led incoming agents to the right next step. Keelume reran 17 tests
to collect two new results.

Keelume is most useful when the same behavior needs to survive several rewrites or handoffs.
You maintain the list as requirements evolve. On the next run, Keelume can name the missing test
even if nobody remembers to look for it.

---

One executable under 3 MB on each supported platform · Safe [Rust](rust-toolchain.toml) · No telemetry

[Contributing](CONTRIBUTING.md) · [Acceptance cases](docs/CORPUS.md) · [Roadmap](docs/ROADMAP.md) · [Apache 2.0](LICENSE)
