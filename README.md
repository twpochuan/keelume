# Keelume

Keelume checks project commitments, change scope and verification evidence in Git. It can flag a missing
test, a stale review or a requirement change without a matching decision. The CLI works offline, locally
and in CI.

## Install

Download the [v2.1.0 archive](https://github.com/twpochuan/keelume/releases/tag/v2.1.0) for macOS on
Apple silicon, Windows x64 or Linux x64/ARM64 (glibc 2.35 or later). Compare the archive's SHA-256 with
[SHA256SUMS](https://github.com/twpochuan/keelume/releases/download/v2.1.0/SHA256SUMS) before extracting.
Put the executable on your PATH and run `keelume doctor` to check the installation and Git.

## Check a change

In a Git repository with at least one commit, run `keelume init --in-repo` once to create a policy.
An empty policy gives `INCOMPLETE` until you define a commitment. See the
[example records](tests/fixtures/dogfood/) and [command reference](docs/REQUIREMENTS.md).

```sh
keelume status --compact
keelume check
```

Plain `check` compares HEAD to the work tree. It can miss a requirement removed in a commit, even when
`status` shows zero pending items. For a pull request, set `BASE` and `CANDIDATE` to the event's base and
head commit IDs. Fetch both commits and review the configured commands before running them in a clean
checkout of the head.

```sh
keelume check --base "$BASE" --head "$CANDIDATE" --run
```

## Read the result

A PASS covers the selected obligations. An active waiver can satisfy an obligation without a test run.
Other tests can still fail. Keep the full suite in CI and review the findings, gaps and notices.

In JSON v1, `direct` can include an imported report or a receipt from the same commit. It does not prove
that tests ran this time. Starting with v2.1.0, text and Markdown reports show `evidence_inputs`.
It counts distinct inputs by source. If an imported report and a receipt both contribute, the totals
cannot tell you which cases each one covered.

Receipts are unsigned and names on decisions are declarations.
See [independent CI verification](CONTRIBUTING.md#independent-ci-verification).
