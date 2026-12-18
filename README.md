<div align="center">

# Keelume

**Keep track of what your software is supposed to do.**

Build new features without losing what already works.

*Git-native · Works offline · CI optional*

[![CI](https://github.com/twpochuan/keelume/actions/workflows/ci.yml/badge.svg)](https://github.com/twpochuan/keelume/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/twpochuan/keelume?label=release&color=blue)](https://github.com/twpochuan/keelume/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

</div>

## You asked your agent to add a feature.

**What happened to everything else?**

You added cloud sync. Can people still save a draft on a plane?

You introduced discount codes. Can a customer now get a refund for more than they paid?

You rebuilt the inventory system. Can players still load an old save without losing items?

You shouldn't have to repeat everything that must keep working every time you ask for something new.

Keelume keeps those promises in Git. Your coding agent can compare them across commits
and check them against reports from the test tools you already use.

## What must stay true?

Six months ago you shipped an editor that saves drafts offline. Today a new agent is
rewriting the storage layer. The code shows how saving worked. **Did you promise people
they could save offline, or did the first version just happen to work that way?**

Keelume calls a promise that should survive a rewrite an **invariant**. Tell your agent
what matters in your own words.

> People must be able to save a draft offline. If two edits conflict, reject the overwrite.
> After you add sync, show me how you checked both.

Your agent links that promise to the tests that cover it. It can switch databases or
redesign sync. The next agent can find the promise in Git without reading this conversation.

## The tests passed. What went missing?

Before the sync change, the project required two tests. Now CI is green, but the report
lists just one passing test for offline saving. What happened to the conflict test?

| What changed in Git | What your agent can tell you |
| --- | --- |
| Both tests are still required. | **1 of 2.** "Offline saving passed. I still need a result for conflicting edits." |
| This change drops the requirement to test conflicting edits. | **1 of 1.** "The remaining test passed. Did you mean to drop the conflict check?" |

Keelume reports **INCOMPLETE** in both cases. The first needs a test result.
The second needs a decision about which behavior the project should still protect.

A test can keep its name while an assertion disappears or the expected value changes.
Review the assertions. If clients depend on an exact output, keep a compatibility test for it.

**Keep your workflow.** Use your own coding agent, test tools, CI and review process.
Ordinary fixes need no new Keelume records.

## For the agent

- **Existing v4 project?** Read the committed `.keelume/` files and [check the change](#check-a-change).
- **Adding Keelume for the first time?** [Install it](#install-keelume-410) and
  [record one lasting behavior](#record-a-lasting-behavior).
- **Upgrading from v3?** Read the [migration guide](CONTRIBUTING.md#upgrading-an-existing-project)
  before replacing the CLI. Keep the [v3 instructions](https://github.com/twpochuan/keelume/blob/v3.0.0/README.md)
  with the old binary and policy. Keelume 4 changes the policy and JSON report formats.

### Install Keelume 4.1.0

Download one archive and [SHA256SUMS](https://github.com/twpochuan/keelume/releases/download/v4.1.0/SHA256SUMS)
from the [v4.1.0 release](https://github.com/twpochuan/keelume/releases/tag/v4.1.0).

| Platform | Archive |
| --- | --- |
| macOS on Apple silicon | [keelume-v4.1.0-aarch64-apple-darwin.tar.gz](https://github.com/twpochuan/keelume/releases/download/v4.1.0/keelume-v4.1.0-aarch64-apple-darwin.tar.gz) |
| Linux ARM64, glibc 2.35 or later | [keelume-v4.1.0-aarch64-unknown-linux-gnu.tar.gz](https://github.com/twpochuan/keelume/releases/download/v4.1.0/keelume-v4.1.0-aarch64-unknown-linux-gnu.tar.gz) |
| Linux x64, glibc 2.35 or later | [keelume-v4.1.0-x86_64-unknown-linux-gnu.tar.gz](https://github.com/twpochuan/keelume/releases/download/v4.1.0/keelume-v4.1.0-x86_64-unknown-linux-gnu.tar.gz) |
| Windows x64 | [keelume-v4.1.0-x86_64-pc-windows-msvc.zip](https://github.com/twpochuan/keelume/releases/download/v4.1.0/keelume-v4.1.0-x86_64-pc-windows-msvc.zip) |

Replace `FILE` with the archive name. Run `shasum -a 256 FILE` on macOS, `sha256sum FILE` on
Linux or `Get-FileHash FILE -Algorithm SHA256` in PowerShell. Compare the hash with the entry
for that exact filename in `SHA256SUMS`, ignoring letter case in the hash. Extract only if it matches.

To build from source, use the pinned Rust toolchain and run `cargo build --release --locked`
in this checkout. The executable will be in `target/release/`.

Put `keelume` or `keelume.exe` on your PATH. Run `keelume --version` to confirm the version and
target, then `keelume --help`.

For handoffs, record the Keelume source revision or the executable's SHA-256 separately
from the project commit. Run the commands below from the root of the project you are protecting.

Use a maintained Git with both commits, the required trees and policy files already available locally.
Missing objects give exit 3. Older Git may start a local `fetch` process, but Keelume disables Git
transports so the process cannot retrieve objects from the source.

### Record a lasting behavior

Start with one regression that would hurt. Read the test inputs and assertions. In the editor,
does the save test read back the offline draft? Which test would fail if sync overwrote an edit?
If nothing checks that behavior yet, add the missing test in the project's own suite.

Find those cases in an original UTF-8 **execution** report. Verify that the job ran the tests.
A test listing can look like a passing report. Use [supported reports](docs/REQUIREMENTS.md#evidence) directly.

| Existing report | Value in `[checks]` | What to put in `[verify.INTENT]` alongside `check` |
| --- | --- | --- |
| JUnit XML | `"junit"` | `cases = [["editor.files", "test_save"]]` from the exact `classname` and `name` |
| `go test -json` | `"go-test"` | `cases = [["example.org/editor", "TestSave/offline_draft"]]` from `Package` and the full `Test` |
| CrateLens schema 2 JSON | `"cratelens-v2"` | `all = true` requires a gating PASS. Verify the commit, build settings, rules and waivers in the native job. |

Two classes may have a `test_save`. Copy both fields from the report, using `""` for an absent
JUnit class. Check how the runner reports skips. Copy Go subtest names as emitted
(`offline draft` can become `offline_draft`). A cached Go pass leaves a gap.
Name individual cases when omissions matter. Use public case IDs, since they appear in Git
and reports. `all = true` only checks what was reported.

The editor calls its JUnit source `unit` in `.keelume/keelume.toml`.

```toml
schema_version = 2
id = "editor"

[checks]
unit = "junit"
```

Add `.keelume/invariants/INV-save.toml`. Use the exact class and name from the project's report.

```toml
statement = "Save an offline draft and reject a conflicting overwrite."

[verify.offline]
check = "unit"
cases = [["editor.files", "test_save"]]

[verify.conflict]
check = "unit"
cases = [["editor.files", "test_reject_overwrite"]]
```

Commit both files. Some projects ignore `.keelume/`, so run
`git ls-tree -r --full-tree --name-only HEAD -- .keelume` and confirm the configuration
and every intended invariant are listed. This [example](tests/fixtures/dogfood) runs in CI.

### Check a change

Get two full commit IDs from the review and test records. Both must be available locally.

- **`BASE`** holds the last accepted protection for this change. Choose the version that
  required **both** editor tests. An older policy that only required saving will miss the
  loss of the conflict check. On first adoption, use the commit before the policy if available
  and compare the entire new list with the behavior people already rely on.
- **`TESTED`** is the commit the job actually checked out. Confirm it matches the exact candidate
  the review requires. A PR head and its test merge can have identical files but different SHAs.
  Comparing a commit with itself shows current results only.

For a GitHub PR test merge, check that the first parent of `TESTED` is the expected target
commit and the second is the submitted head. Resolve mismatches before accepting the reports.
The review record still determines `BASE`.

Use the original reports from the job that ran the tests on `TESTED`. Keep the native command's
exit code and the job's final outcome. With the editor's report at `unit.xml`, one command
checks the results **and** compares the commitments.

```sh
keelume check --base "$BASE" --head "$TESTED" --evidence unit=unit.xml
```

Supply each required source as `--evidence CHECK=PATH`. Repeat a check name for complementary
files from the same run. Keep retries separate. Keelume reads committed policy, ignores local
edits, runs no tests and saves no reports.

Suppose the sync change removes `[verify.conflict]` and the offline test passes.
This excerpt shows why `check` still exits 2.

```text
INCOMPLETE | Candidate evidence: PASS (1/1 requirement passed)
Review required: an existing promise or verification changed.
- INV-save/conflict unit (junit) ["editor.files", "test_reject_overwrite"]
```

Review the removal with the project owner. Approval does not change the result for these two commits.

For a handoff, add `--format json`. Verify `comparison` against both expected SHAs. Read
`impact.needs_review` alongside `evidence_verdict` and the overall `verdict`.

| What you see | What to do |
| --- | --- |
| `no_evidence` | Locate the missing report for that check. |
| `missing_required_id` | A report arrived but `matches` is empty. Check the exact pair, selection, renames and missing shards. |
| `ambiguous_case` | Check for repeated case identities within a single input. |
| `no_cases` | An input for an `all = true` check contains no results. Inspect the original report. |
| `not_executed` | Check for skips, errors, cached or unfinished runs. |
| `failed_case` or conflicting results | Inspect the native failures and sources, even on exit 2. |
| Passing evidence with review required | Read the Git diff for removed checks, replacements and changed promises. |

Starting in Keelume 4.1.0, if more than ten requirements in one check have only the
`missing_required_id` gap, text output shows their count and the first three examples.
Use `--format json` for the full list.

**One missing case can affect eleven requirements.** In a single JSON report, group
`requirements` with `gaps == ["missing_required_id"]` by `[check_id, case]`. Keep the full
`[group, name]` pair and every affected `id`. The same pair under another check counts
separately. Inspect `inputs` for that check to see which reports arrived.

For matched results, follow `requirements[].matches[].input_index` into `inputs` to find the
report by check and digest. Check `unlisted_failures` and native outcomes even on exit 0.
For reports that could be mixed up, [verify the producer and bind the files](examples/README.md).
A map can catch a later swap. It cannot detect a wrong build or report selected before hashing.

`check` exits **0** for PASS, **1** for VIOLATION and **2** for incomplete or conflicting
evidence or a pending review. **3** means no usable verdict. Keep the error, discard old
output and fix the input. To preview policy changes before testing, set `CANDIDATE` to the
proposed commit and run `keelume impact --base "$BASE" --head "$CANDIDATE"`.
Exit 0 means the comparison ran.

[Command and report contract](docs/REQUIREMENTS.md) · [Acceptance cases](docs/CORPUS.md) ·
[Contributing](CONTRIBUTING.md) · [Roadmap](docs/ROADMAP.md) · [Apache-2.0](LICENSE)
