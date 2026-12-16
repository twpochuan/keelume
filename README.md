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

A test can keep its name and lose an important assertion. Review what the tests actually check.

**Keep your workflow.** Use your own coding agent, test tools, CI and review process.
Ordinary fixes need no new Keelume records.

## For the agent

- **Existing v4 project?** Read the committed `.keelume/` files and [check the change](#check-a-change).
- **Adding Keelume for the first time?** [Install it](#install-keelume-400) and
  [record one lasting behavior](#record-a-lasting-behavior).
- **Upgrading from v3?** Read the [migration guide](CONTRIBUTING.md#upgrading-an-existing-project)
  before replacing the CLI. Keep the [v3 instructions](https://github.com/twpochuan/keelume/blob/v3.0.0/README.md)
  with the old binary and policy. Keelume 4 changes the policy and JSON report formats.

### Install Keelume 4.0.0

Download one archive and [SHA256SUMS](https://github.com/twpochuan/keelume/releases/download/v4.0.0/SHA256SUMS)
from the [v4.0.0 release](https://github.com/twpochuan/keelume/releases/tag/v4.0.0).

| Platform | Archive |
| --- | --- |
| macOS on Apple silicon | [keelume-v4.0.0-aarch64-apple-darwin.tar.gz](https://github.com/twpochuan/keelume/releases/download/v4.0.0/keelume-v4.0.0-aarch64-apple-darwin.tar.gz) |
| Linux ARM64, glibc 2.35 or later | [keelume-v4.0.0-aarch64-unknown-linux-gnu.tar.gz](https://github.com/twpochuan/keelume/releases/download/v4.0.0/keelume-v4.0.0-aarch64-unknown-linux-gnu.tar.gz) |
| Linux x64, glibc 2.35 or later | [keelume-v4.0.0-x86_64-unknown-linux-gnu.tar.gz](https://github.com/twpochuan/keelume/releases/download/v4.0.0/keelume-v4.0.0-x86_64-unknown-linux-gnu.tar.gz) |
| Windows x64 | [keelume-v4.0.0-x86_64-pc-windows-msvc.zip](https://github.com/twpochuan/keelume/releases/download/v4.0.0/keelume-v4.0.0-x86_64-pc-windows-msvc.zip) |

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

Start with one behavior worth protecting. In this editor, the test runner already produces
JUnit reports. Name that source `unit` in `.keelume/keelume.toml`.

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

Keelume reads [JUnit, `go test -json` and CrateLens reports](docs/REQUIREMENTS.md#evidence) in UTF-8.

### Check a change

Set `BASE` to the full SHA of the agreed starting commit.

- **First adoption.** Use the commit before the policy was added, if available. Review the whole new list.
- **Later changes.** Use a trusted commit with the accepted policy. For the sync change, choose
  one that required **both** tests.

A base without a policy cannot reveal a dropped requirement. Comparing `HEAD` with itself
only shows the current state.

Both commands read committed policy. They ignore local edits, run no tests and save no reports.
To see which promises or required cases changed before you have test results, run

```sh
keelume impact --base "$BASE" --head HEAD
```

Run the project's tests for the committed candidate. Keep the original reports and the job's
final exit status. For each `--evidence CHECK=PATH`, use the check name from `[checks]` and
the report from this run. The editor uses `unit` for its JUnit report at `unit.xml`.

```sh
keelume check --base "$BASE" --head HEAD --evidence unit=unit.xml
```

`check` includes the comparison, so you can skip `impact` when reports are ready.

Suppose the sync change removes `[verify.conflict]` and the offline test passes.
This excerpt shows why `check` still exits 2.

```text
INCOMPLETE | Candidate evidence: PASS (1/1 requirement passed)
Review required: an existing promise or verification changed.
- INV-save/conflict unit (junit) ["editor.files", "test_reject_overwrite"]
```

Review the removal with the project owner. Approval does not change the result for these two commits.

Repeat `--evidence` for multiple reports from the same run. Add `--format json` to trace each
requirement to the inputs that reported it.

- **0** means the declared requirements passed. For `impact` it only means the comparison ran.
- **1** means a required result failed.
- **2** means evidence is incomplete or conflicting, or a change needs review. Check for failures too.
- **3** means there is no usable verdict. Read stderr and discard any older report.

A report alone cannot prove which revision ran or whether the whole job succeeded.
For handoffs, verify the producing job and [bind its reports to a commit](examples/README.md).
A map cannot repair a mistake made when the producer selected the inputs.

[Command and report contract](docs/REQUIREMENTS.md) · [Acceptance cases](docs/CORPUS.md) ·
[Contributing](CONTRIBUTING.md) · [Roadmap](docs/ROADMAP.md) · [Apache-2.0](LICENSE)
