<div align="center">

# Keelume

**Keep track of what your software is supposed to do.**

Build new features without losing what already works.

*Git-native · Works offline · CI optional*

[![CI](https://github.com/twpochuan/keelume/actions/workflows/ci.yml/badge.svg)](https://github.com/twpochuan/keelume/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/twpochuan/keelume?label=release&color=blue)](https://github.com/twpochuan/keelume/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

[How it works](#how-it-works) · [Try it locally](#try-it-locally) · [Agent handoffs](#pick-up-where-you-left-off) · [Parallel work](#plans-and-work-packages) · [CI](#optional-ci) · [Limits](#what-a-pass-means)

</div>

---

## You asked your agent to add a feature.

**What happened to everything else?**

You added cloud sync. Can people still save a draft on a plane?

You introduced discount codes. Can a customer now get a refund for more than they paid?

You rebuilt the inventory system. Can players still load an old save without losing items?

You shouldn't have to repeat everything that must keep working every time you ask for something new.

Keelume is a local CLI that checks the promises your project records in Git.
It shows which ones the available evidence supports and where verification falls short.
Compare with a trusted release and it can also flag a promise that changed without a recorded decision.

## What must stay true?

Six months ago, you shipped an editor that saves drafts offline. Today a new coding agent
is rewriting the storage layer. The old code shows how saving worked. **Did you promise users
they could save offline, or did the first version just happen to work that way?**

Keelume calls a promise that should survive a rewrite an **invariant**. Your agent can record
one in the repository in the same words you would use.

> People can save a draft even when they have no internet connection.

The next agent gets that promise with the code, even if the original conversation is gone.
It can choose a different database, redesign sync or replace the entire editor. If a proposed
design requires a connection to save, you have a product decision to make.

**Freedom in implementation. Integrity in commitments.**

## How it works

### 1. Record the promise once

The agent links the promise to specific tests in Git. Here's the relevant part of
`.keelume/invariants/INV-drafts.toml` in the editor project.

```toml
statement = "Saving writes the draft locally, even when offline."

[surface_checks]
editor = ["pytest:test_save", "pytest:test_save_offline"]
```

The agent commits the file with the code, verifies both tests and tags the working version `editor-v1`.
Every `keelume check` on this project includes its active invariants.

### 2. Check the old behavior alongside the new feature

The new test confirms that an online save uploads the draft. To see what happens to existing
behavior, the agent runs the suite against the commitments in the project.

```sh
keelume check --base editor-v1 --run
```

Keelume runs the project's test command and compares the results with the required list.
Here are three runs from the [local example](#try-it-locally).

| Version | pytest | Keelume |
| --- | --- | --- |
| Upload before saving locally | 2 passed, 1 failed | **VIOLATION** · the offline test failed |
| Same bug, offline test no longer discovered | 2 passed | **INCOMPLETE** · `pytest:test_save_offline` is missing |
| Save locally first, handle a failed upload and restore the test | 3 passed | **PASS** · both required cases passed |

In the middle row, someone renamed `test_offline.py` to `offline.py`. pytest no longer finds it.

**pytest reports `2 passed`. Keelume reports `INCOMPLETE`.**

Keelume flags the gap. The agent can then investigate and explain the result in plain language.

> I restored the missing test. It failed because the editor tried to upload before saving locally.
> I changed the order and handled the connection error. All three tests now pass.

### 3. Check whether the definition of success changed

What if someone removes the missing test from the invariant and commits the edit?

```diff
-editor = ["pytest:test_save", "pytest:test_save_offline"]
+editor = ["pytest:test_save"]
```

```sh
keelume impact editor-v1 HEAD
keelume check --base editor-v1 --run
```

`impact` reports `verification_only_changed`. The promise stayed the same and the required test list
changed. Without a matching decision, `check` flags `unauthorized_change` before starting pytest.

**The baseline matters.** Plain `check` compares the working tree with `HEAD`. Use a trusted
tag or commit as `--base` to detect edits already committed on the branch.

### 4. Keep the new behavior in future checks

At first, automatic sync was just the new feature. Now people depend on it.

Once you approve that additional promise, the agent updates the statement, raises its revision,
adds `pytest:test_auto_sync` and records the decision with `keelume decide amend`.
The next agent inherits all three required tests, even if you never mention sync again.

## Try it locally

You can run Keelume yourself or through a coding agent. No server, GitHub account or CI required.

With Keelume v3.0.0, Git, Python 3 and pytest available, give your agent this README and one request.

> Run the editor example below in a temporary Git repository. Continue past the expected
> `VIOLATION` and stop at the first `INCOMPLETE`. Why did pytest pass, and what do we still
> need to verify? Leave my project untouched.

<details>
<summary><strong>Install Keelume or upgrade from v2</strong></summary>

![macOS Apple Silicon](https://img.shields.io/badge/macOS-Apple%20Silicon-000000?logo=apple&logoColor=white)
![Linux x86_64 and ARM64](https://img.shields.io/badge/Linux-x86__64%20%7C%20ARM64-FCC624?logo=linux&logoColor=black)
![Windows x86_64 MSVC](https://img.shields.io/badge/Windows-x86__64%20MSVC-0078D6)

You'll need Git. Keelume reads JUnit XML (pytest, cargo-nextest, Vitest), Go test JSON
and CrateLens v2 reports. Each evidence input can be up to 4 MiB.

Use **v3.0.0** for this walkthrough.

- **Download.** Get the archive for your platform from [Releases](https://github.com/twpochuan/keelume/releases).
  Verify its SHA-256 against `SHA256SUMS` from the same release before extracting it.
  Linux requires glibc 2.35 or later.
- **Build.** Run `cargo build --release --locked` in a verified checkout. The binary is in `target/release/`.
  To install from that checkout with Cargo, run `cargo install --path crates/keelume-cli --locked`.

Put `keelume` on your PATH. Run `keelume doctor` to check Git. The release and this checkout can both
print `keelume 3.0.0` with `keelume --version`. Use `keelume check --help` to see which options you have.

**Upgrading from v2?** If you read JSON from `check`,
[migrate your reader to schema 2](CONTRIBUTING.md#migrating-check-reports-to-schema-2) first.
Existing policies and receipts need no conversion.

</details>

<details>
<summary><strong>Start with one invariant in an existing project</strong></summary>

Start with the behavior you most worry about losing. Your agent can set up the two files
below, or you can do it yourself. No Plan or work package is required.
If your suite already writes [several reports](CONTRIBUTING.md#independent-ci-verification),
you can import them together. With a build from this checkout, you can also
[trace a case to its sources](CONTRIBUTING.md#which-cases-depended-on-history).

1. Run `keelume init --in-repo`. Add your test command and report format to `.keelume/keelume.toml`.
2. Create `.keelume/invariants/INV-drafts.toml` with the behavior and the required test names.
3. Ignore generated reports and routine receipts. Commit both TOML files and your `.gitignore` with the code.
4. On the clean checkout, run `keelume check --run`. If it passes, save the commit ID or tag it as your baseline.

Append this to the generated `.keelume/keelume.toml`. Use your test command and an ignored output path.

```toml
[checks.pytest]
command = ["python3", "-m", "pytest", "--junitxml=reports/tests.xml"]
format = "junit"
output = "reports/tests.xml"
```

Create `.keelume/invariants/INV-drafts.toml`. Replace the example rule and case names with your own.
The `pytest` prefix in the list refers to `[checks.pytest]` above.

```toml
schema_version = 1
id = "INV-drafts"
revision = 1
title = "Local drafts"
status = "active"
authority = "Maintainers"
beneficiaries = ["Writers"]
statement = "Saving writes the draft locally, even when offline."

[surface_checks]
editor = ["pytest:test_save", "pytest:test_save_offline"]
```

`init` leaves `.gitignore` unchanged. Add these entries to keep generated files and local settings
out of Git. Commit shared policy and requirements. When [adding a tool](CONTRIBUTING.md#adding-a-tool),
keep its inputs visible. Tests can still read ignored files.

If an old rule ignores all of `.keelume/`, inspect the directory for private files first.
Replace the broad rule with the narrow exclusions below, then stage the two shared TOML files
by name and [verify the commit](CONTRIBUTING.md#what-travels-with-a-handoff).

If you copied `reports/` from an earlier example, replace it with `/reports/tests.xml`.
Keeping both rules still hides untracked source files under directories such as `src/reports/`.

```gitignore
__pycache__/
.pytest_cache/
/reports/tests.xml
/.keelume-local.toml
/.keelume/evidence/
/.keelume/.keelume.lock
```

</details>

<details>
<summary><strong>Run the editor example from scratch in a temporary Git repository</strong></summary>

Use a fresh POSIX shell with Git configured for local commits, Python 3 and pytest.
Run the six blocks in order in the same shell with `errexit` disabled.
The middle three blocks return nonzero exit codes on purpose. The upload is simulated.
Each step saves its reports outside the checkout. Read the current exit first. An input error
can leave an earlier report in place.
No network access or remote repository is needed.

**Save a working version.** The editor saves locally and can upload a draft on demand.

```sh
unset KEELUME_DIR PYTEST_ADDOPTS
demo=$(mktemp -d) && cd "$demo" || exit 1
mkdir project && cd project || exit 1
git init -q
keelume init --in-repo

cat > .gitignore <<'EOF'
__pycache__/
.pytest_cache/
/reports/tests.xml
/.keelume-local.toml
/.keelume/evidence/
/.keelume/.keelume.lock
EOF

cat > editor.py <<'PY'
class Editor:
    def __init__(self, path, upload):
        self.path = path
        self.upload = upload

    def sync(self):
        self.upload(self.path.read_text())

    def save(self, text):
        self.path.write_text(text)
PY

cat > test_editor.py <<'PY'
from editor import Editor

def test_save(tmp_path):
    path = tmp_path / "draft"
    Editor(path, lambda text: None).save("Hello")
    assert path.read_text() == "Hello"
PY

cat > test_offline.py <<'PY'
from editor import Editor

def test_save_offline(tmp_path):
    def offline(text):
        raise ConnectionError("Offline")

    path = tmp_path / "draft"
    Editor(path, offline).save("On a plane")
    assert path.read_text() == "On a plane"
PY

cat >> .keelume/keelume.toml <<'TOML'

[checks.pytest]
command = ["python3", "-m", "pytest", "--junitxml=reports/tests.xml"]
format = "junit"
output = "reports/tests.xml"
TOML

mkdir -p .keelume/invariants
cat > .keelume/invariants/INV-drafts.toml <<'TOML'
schema_version = 1
id = "INV-drafts"
revision = 1
title = "Local drafts"
status = "active"
authority = "Maintainers"
beneficiaries = ["Writers"]
statement = "Saving writes the draft locally, even when offline."

[surface_checks]
editor = ["pytest:test_save", "pytest:test_save_offline"]
TOML

git add .gitignore editor.py test_editor.py test_offline.py .keelume
git commit -qm "Keep draft saving available offline"
keelume check --run --report-dir ../reports/baseline && git tag editor-v1
```

**Introduce a regression.** Add an upload before the local write and a test that checks the upload.

```sh
python3 - <<'PY'
from pathlib import Path
path = Path("editor.py")
write = "        self.path.write_text(text)"
path.write_text(path.read_text().replace(write, "        self.upload(text)\n" + write))
PY

cat >> test_editor.py <<'PY'

def test_auto_sync(tmp_path):
    uploads = []
    Editor(tmp_path / "draft", uploads.append).save("Hello")
    assert uploads == ["Hello"]
PY

git add editor.py test_editor.py
git commit -qm "Upload each draft on save"
keelume check --base editor-v1 --run --report-dir ../reports/broken
```

The new test passes. The offline test fails with a connection error. Keelume reports `VIOLATION` (exit 1).

**Lose the test.** Rename its file so pytest no longer discovers it. Leave the broken code in place.

```sh
git mv test_offline.py offline.py
git commit -qm "Shorten the module name"
python3 -m pytest -q
keelume check --base editor-v1 --run --report-dir ../reports/missing
```

pytest exits 0. Keelume exits 2 with this gap in `../reports/missing/keelume-report.json`.

```json
{"code":"missing_required_id","id":"pytest:test_save_offline"}
```

**Narrow the list.** Remove the missing case from the invariant and commit the edit.

```sh
python3 - <<'PY'
from pathlib import Path
path = Path(".keelume/invariants/INV-drafts.toml")
path.write_text(path.read_text().replace(', "pytest:test_save_offline"', ''))
PY
git commit -qm "Drop the offline check" -- .keelume/invariants/INV-drafts.toml
keelume impact editor-v1 HEAD
keelume check --base editor-v1 --run --report-dir ../reports/changed
```

Keelume flags `unauthorized_change` and blocks execution. In this checkout it can reuse a receipt
for the remaining case and exits 1. Without that evidence, the verdict can be `INCOMPLETE` (exit 2).
The violation still appears in the findings.

**Fix the code and restore both checks.** Save locally first. The example handles a lost connection
by leaving the draft on disk for a later manual sync.

```sh
git mv offline.py test_offline.py
git show editor-v1:.keelume/invariants/INV-drafts.toml > .keelume/invariants/INV-drafts.toml
git show editor-v1:editor.py > editor.py
cat >> editor.py <<'PY'
        try:
            self.sync()
        except ConnectionError:
            return
PY
git add editor.py .keelume/invariants/INV-drafts.toml
git commit -qm "Save locally even when sync fails"
keelume check --base editor-v1 --run --report-dir ../reports/restored
keelume status --compact
```

All three tests pass. Both original cases are required. `pending_count` returns to zero.

**Make automatic sync a lasting promise.** Assume the maintainer has agreed to the new requirement.

```sh
python3 - <<'PY'
from pathlib import Path
path = Path(".keelume/invariants/INV-drafts.toml")
text = path.read_text().replace("revision = 1", "revision = 2")
text = text.replace('even when offline."', 'even when offline. Online saves also upload the draft."')
path.write_text(text.replace('"pytest:test_save_offline"]', '"pytest:test_save_offline", "pytest:test_auto_sync"]'))
PY
keelume decide amend --target INV-drafts --by maintainer \
  --reason "Writers now rely on automatic sync as well as offline saving."
git add .keelume/invariants/INV-drafts.toml .keelume/decisions/DEC-0001.toml
git commit -qm "Require automatic sync and preserve offline saving"
keelume impact editor-v1 HEAD
keelume check --base editor-v1 --run --report-dir ../reports/amended
```

`impact` reports `requirement_changed`. All three cases are now required and `check` returns `PASS`.

</details>

## Pick up where you left off

Months later, you can ask a different agent a simple question.

> We shipped `editor-v1` six months ago. Can people still save offline?
> Tell me what you checked, what changed and what you couldn't verify.

The agent can answer from the repository and fresh results.
If a design note says every write needs a connection, the agent can surface that conflict
for you to resolve. Keelume checks recorded decisions and test results. It can't settle a
disagreement between two documents.

<details>
<summary><strong>Inspect the evidence from a new session</strong></summary>

```sh
keelume status --compact
```

After the editor walkthrough's first `INCOMPLETE` result, the same checkout shows these lines.

```text
pending_count: 1
blockers: ["INV-drafts/editor"]
```

The ID points you back to the draft invariant and its tests. After the fix, the count returns to zero.
A successful `status` exits 0 even when work remains. Zero pending can also mean there were
no obligations or all were waived. With a build from this checkout, `keelume status --compact --coverage`
separates verified, waived and unresolved obligations. Verified includes reused results.
Read the original `check` report to see what ran.
A fresh clone has the shared requirements and decisions, but it may need fresh evidence.

| Question | Command |
| --- | --- |
| Did the requirement, test list or check configuration change? | `keelume impact editor-v1 HEAD` |
| What still needs evidence or a fresh review? | `keelume check --base editor-v1` |
| Can I verify my working tree now? | `keelume check --base editor-v1 --run` |

</details>

## Plans and work packages

An **invariant** keeps applying after a feature ships. A **Plan** helps divide a change into
requirements and check that each one has an owner. Each **work package** (WP) owns part of the
Plan and records its scope and dependencies. These are optional for a single invariant.

Imagine bringing offline saving to both desktop and mobile. Four tests pass, two per platform.
The reviews are current and the receipts match. Only desktop has an assigned work package.

| What you check | What you learn |
| --- | --- |
| `keelume check --wp WP-desktop` | `PASS` · exit 0. The desktop requirement is covered. |
| `keelume check --plan PLAN-offline` | `INCOMPLETE` · exit 2. Keelume flags `unowned_requirement` for mobile. |

Selecting a WP alone skips the Plan review and its other requirements. Both commands include active invariants.

A completed Plan leaves the default selection. Before closing one, check which behaviors should
remain covered and record those as invariants. Keelume doesn't promote them automatically.

<details>
<summary><strong>Coordinate parallel branches and check the combined result</strong></summary>

Each Plan requirement needs one active or completed owner and positive and negative checks on each surface.
Keelume rejects dependency cycles. Each selected WP's direct dependencies must be marked done.
Changed product files must fit within the combined allowed paths of the selected WPs. If the files
inside a WP's scope differ from the version reviewed, checking that WP flags `stale_review`.

See [Keelume's own Plan](.keelume/plans/PLAN-001.toml) and
[the work package that owns REQ-01 and REQ-02](.keelume/work/WP-001.toml).

Give each contributor a separate branch and checkout. Commit shared Plans, decisions and reviews.
If CI runs Keelume, contributors can open ordinary PRs without installing it locally.

Keep a feature's active WP on its branch. On a shared branch, unrelated fixes would also have to
fit the active WPs' allowed paths. When completing a WP, run the default check and explicitly
[check the Plan and the finished WP together](CONTRIBUTING.md#parallel-pull-requests).

With this checkout's build, use `keelume check --base "$BASE" --head "$CANDIDATE" --all-plans --wp WP-desktop`
to check every active Plan while enforcing only the named WPs' paths, implementation reviews,
issues and direct dependencies. Omitted active WPs keep their requirements. A change shared with one
gives `unselected_overlap` (exit 2). Name that WP too, or
[resolve its ownership](CONTRIBUTING.md#parallel-pull-requests) if its parent was withdrawn.

A storage change and a sync change can pass separately and still lose a draft when combined.
Check the combined version against the shared requirements before merging.

</details>

### An invariant in Keelume itself

We finished [the work on schema 2 reports](.keelume/work/WP-report.toml#L4-L10).
An older promise still applies. [INV-003](.keelume/invariants/INV-003.toml#L4-L14) requires
`check` and `status` to preserve your Git index byte for byte and write no Git objects.
The test [`a_judgment_writes_no_git_object`](crates/keelume-cli/tests/corpus.rs) checks that
promise on both success and configuration errors.

## What passed and why

After completing all six blocks of the editor example, run two checks in the same checkout.
Both say `PASS`. Did the tests run twice?

| Command | Verdict | What happened |
| --- | --- | --- |
| `keelume check --run` | `PASS` | pytest ran all three cases. |
| `keelume check` | `PASS` | Keelume reused a receipt from that run. |

Keelume can reuse a saved result, called a **receipt**, when the product tree, check ID, check
definition, operating system and CPU architecture match. Keep the original report at handoff. A later `check` makes a new judgment.

With a build from this checkout, [compare one receipt](CONTRIBUTING.md#compare-a-receipt-without-adding-evidence)
using `check --explain-receipt PATH`. You can inspect a past result without adding evidence to the current check.

<details>
<summary><strong>Trace both results in the schema 2 JSON reports</strong></summary>

After all six blocks of the [local walkthrough](#try-it-locally), try both checks with an explicit baseline and JSON output.

```sh
fresh=$(mktemp -d ../reports/fresh.XXXXXX) || exit 1
keelume check --base editor-v1 --run --format json --report-dir "$fresh"
keelume check --base editor-v1 --format json
```

Open `$fresh/keelume-report.json` to see the comparison, the selected work and
the inputs used. Compare it with the second command's output.

| Report | `execution.run` | `inputs[0].source` |
| --- | --- | --- |
| First command | `attempted` | `current_run` |
| Second command | `not_requested` | `automatic_receipt` |

Here are selected fields from the first command's [schema 2 report](CONTRIBUTING.md#migrating-check-reports-to-schema-2).

```json
{
  "schema_version": 2,
  "execution": {
    "run": "attempted",
    "checks": [{ "check_id": "pytest", "outcome": "retained" }]
  },
  "inputs": [{ "check_id": "pytest", "source": "current_run" }],
  "verdict": "PASS",
  "obligations": [{ "id": "INV-drafts/editor", "verdict": "PASS", "input_indices": [0] }]
}
```

The draft invariant cites input `0`. Look up `inputs[0]` in the same report to see that pytest
supplied a result in this run. Keep rows separate even when their hashes match.

| Source | What Keelume used |
| --- | --- |
| `current_run` | Usable output from a command Keelume ran this time |
| `mapped_import` | An imported report matching a producer map for the commit, check ID and file bytes |
| `unbound_import` | A report supplied without a producer map |
| `explicit_receipt` | A saved result you supplied explicitly |
| `automatic_receipt` | A saved result Keelume selected automatically |

One report might cover saving while only a receipt covers offline saving.
With a build from this checkout, add `--coverage` when collecting evidence and keep that report.
For example, run `keelume check --base editor-v1 --coverage --format json` with your evidence arguments.
A later lookup can use different inputs even with the same `--evidence` arguments.
Follow each required case's matching indices to `inputs` to see its sources.
An empty list means no input matched. Read the case verdict too. If Keelume scheduled a check,
a passing import cannot fill a gap in that run. Both forms of `--coverage` are unavailable in v3.0.0.

</details>

## Optional CI

You can run the same check on a pull request. Set `BASE` and `CANDIDATE` from the event's base and head
commit IDs. Fetch both commits and check out the clean head in isolation. Use a verified binary.
Review the configured commands first. They inherit the environment, so keep secrets and release
permissions out of the job.

```sh
unset KEELUME_DIR
keelume check --base "$BASE" --head "$CANDIDATE" --run
```

Choose how to supply results. The table shows options for `keelume check --base "$BASE" --head "$CANDIDATE"`.

| Goal | Options | What to look for |
| --- | --- | --- |
| Run the tests here | `--run` | Look for `current_run` inputs. Keelume can block execution before a test starts. |
| Check only the supplied reports | `--no-auto-receipts` with native `--evidence` files | Gaps stay visible even when matching saved results exist. |
| Compare imports with a producer's map | `--evidence-map map.json` with native `--evidence` files | The commit, check IDs, exact report bytes and number of copies must match the producer's map. |

Use a fresh `--report-dir DIR` outside the checkout for each attempt. On exit 3, disregard saved
reports for this attempt. Keep the test jobs' original reports and exit statuses, too.

[Independent CI verification](CONTRIBUTING.md#independent-ci-verification) ·
[Our advisory workflow](.github/workflows/advisory.yml)

<details>
<summary><strong>See a real pytest example from our release CI</strong></summary>

We deliberately filtered one required case out of the unmodified MarkupSafe test suite.
pytest exited 0.

```text
38 passed, 39 skipped, 1 deselected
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

### Use reports you already have

By default, a matching receipt can fill a gap in an imported report. To check just the file,
run this right after the test file rename and the first `INCOMPLETE` result in the
[editor walkthrough](#try-it-locally).

```sh
keelume check --no-auto-receipts --evidence pytest=reports/tests.xml
```

Keelume names `pytest:test_save_offline` as missing and exits 2 without running pytest.

Leave out `--run` and explicit receipts to isolate the import. Stored receipts can still support
review closures. A report alone cannot establish which commit it came from.

If different jobs produce and collect results, get a map from a trusted producer and
[verify the report assignments](CONTRIBUTING.md#verify-report-assignments). A map requires a
commit for `--head`, disables automatic receipts and rules out `--run` and explicit receipts.

## What does it cost to maintain?

| Change | Work for the agent or maintainer |
| --- | --- |
| Refactor code while keeping the same behavior and checks | Reuse the existing requirement. Get fresh evidence for the changed tree. |
| Rename a required test ID | Update its entry and commit a matching `keelume decide amend` decision. |
| Change an agreed behavior | After approval, update the statement, raise its revision and commit the decision with any affected checks. |
| Split work across contributors | Use a Plan and scoped WPs if you need to check ownership, dependencies or reviews. |

Changing only the required test list needs a matching decision. The invariant's revision can stay
the same. An existing script can [report named cases](CONTRIBUTING.md#named-cases-from-a-script)
in one run. If that needs extra setup, allow time to maintain it.

In our [handoff trial](docs/ROADMAP.md#what-the-handoff-trial-changed), incoming agents could distinguish
a missing test from an authorized cancellation with either a one-page decision log or Keelume.
In that trial, Keelume reran 17 tests to collect two new results.
A checklist may be enough for a short project. Keelume is most useful when a requirement has to
survive repeated rewrites and handoffs.

## What a pass means

Keelume can check that `test_save_offline` passed. If someone replaces the test body with `pass`,
the report can still look the same. Review the assertions when the tests change.

- **Scope.** A pass covers active invariants and the selected work. A waiver can cover an invariant
  without a run. Unlisted tests can still fail. Keep your full suite's exit status.
- **Coverage.** The project chooses which promises to record. Keelume cannot infer a missing
  requirement or verify behavior outside those checks.
- **Authority.** Decision and review records declare names. Your review process establishes
  who can approve a change.
- **Evidence.** Receipts are unsigned. Keelume checks files against the supplied map.
  You still need to establish who produced it.

| `check` exit | Meaning |
| --- | --- |
| 0 | `PASS`, or `OBSERVED` with `--allow-unconfigured` on an unconfigured project |
| 1 | `VIOLATION` |
| 2 | `INCOMPLETE` or `CONFLICT`. Check both `findings` and `obligations[].missing` for known failures. |
| 3 | Configuration, input or I/O error |

---

One executable per supported platform · Safe [Rust](rust-toolchain.toml) · No telemetry

[CLI reference](docs/REQUIREMENTS.md) · [Contributing](CONTRIBUTING.md) · [Acceptance cases](docs/CORPUS.md) · [Roadmap](docs/ROADMAP.md) · [Apache 2.0](LICENSE)
