# Contributing to Keelume

## Using Keelume on this repository

Start with the behavior that must survive the change. A bug fix or refactor normally needs
**no policy edit**. Add an invariant only when you have a new promise worth maintaining across
future changes. Use [the example](README.md#record-a-lasting-behavior) and exact pairs from the
native report. A focused regression test belongs with the code even if it is never named in an INV.

Choose the base from a trusted review or build record. Work in a separate checkout for each PR.
Commit the candidate and use a clean build with controlled inputs. The CLI compares committed
policy only. It cannot know that a local report came from the corresponding code.

Use Git, Python 3.12, Rust 1.100.1, cargo-nextest 0.9.152 and CrateLens 0.2.0.
Set `BASE` to the agreed commit and confirm `HEAD` is the intended candidate.
Run these commands from the repository root with a fresh output location.
Keep the producer exits, stdout and stderr even on failure. Never reuse a leftover file.

```sh
set -eu
HEAD_SHA=$(git rev-parse HEAD)
out=$(mktemp -d)
cargo build --release --locked
cli=target/release/keelume
"$cli" impact --base "$BASE" --head "$HEAD_SHA"
cargo nextest run --workspace --locked --profile ci --ignore-default-filter --retries 0 --no-fail-fast --no-tests fail
cp target/nextest/ci/junit.xml "$out/tests.xml"
cratelens check --config cratelens.toml --strict-waivers \
  --scenario dev --scenario release --format json > "$out/cratelens.json"
host=$(rustc --print host-tuple)
REPORT_DIR="$out" EXPECTED_SHA="$HEAD_SHA" python3 -B tools/check_architecture.py "$host"
"$cli" check --base "$BASE" --head "$HEAD_SHA" --format json \
  --evidence "tests=$out/tests.xml" --evidence "architecture=$out/cratelens.json"
```

The [repository checker](tools/check_architecture.py) verifies the commit, native build
settings and a [minimum set of architecture rules](#architecture-and-limits).
[Review the full policy diff](#reviewing-protection) for changes to other rules, scope and waivers.

This local example stops on a nonzero exit. CI also saves diagnostics. Run a failing command in
a fresh location to investigate. Avoid redirecting output to a source file. A shell can truncate
it before Keelume starts. For a prepared checkout, a fresh `target` or CI job keeps earlier reports
out of the input set. The producers need the components listed [below](#checks).

### What to inspect

1. Check `comparison.base_sha` and `head_sha` against the review record. Equal commits inventory
   the current state only. On first adoption inspect the entire new policy. Use `impact` even
   when an invalid input prevents `check` from returning a report.
2. Inspect `impact.removed`, `changed_statements` and additions alongside the Git diff. Changing
   a source, case or intent removes one requirement and adds another. Proving that a replacement
   is adequate belongs to the current review. Acceptance is specific to these commits.
3. Read `evidence_verdict` separately from `verdict`. Review failures even on exit 2.
   Follow `requirements[].matches[].input_index` into `inputs`. The same result can protect
   several behaviors. Input counts describe original cases, including unlisted ones.
   An empty set of requirements cannot pass. A missing report is one cause of many gaps.
4. Match each input to the original job, commit, attempt, environment, command and final outcome.
   Submit execution reports only. GoogleTest `--gtest_list_tests` XML can satisfy `all = true`
   or a matching named case without running any tests. A passing subset can coexist with a failed
   job or an `unlisted_failures` notice. Keep the original private logs. Exit 3 means no verdict.
   Discard any previous output.

Use exact JUnit class and name, or Go package and test, in that order. Include every necessary
negative case. Each verification intent selects one check. Repeat `--evidence` for complementary
files from the same attempt. Never concatenate retries. Older Go output may lack the `start`
event that separates runs. Use `all = true` for a whole report, including CrateLens. It checks
what was supplied.
A different passing suite can satisfy it. Use specific cases to detect missing tests.

For reports that travel between jobs, see the [optional producer and receiver](examples/README.md).
An independent map pins the candidate and the complete multiset of files and check IDs. Creating
the map from the receiver's own selection cannot catch a bad selection. No map proves that the
producer finished successfully. Check dependency inputs, platform and profile at the source.

### Upgrading an existing project

**Keelume 4.0.0 breaks compatibility with v3.** Before upgrading, save a known-good commit,
the old policy, the matching CLI and the original native reports. Record the CLI revision or
executable hash. A published v3.0.0 binary and a later v3 checkout may differ.

If the base commit has no tracked `.keelume/` files, v4 can report first adoption. This can
happen even if you committed the old policy in a separate repository. A passing first check
cannot tell you which old promises were lost. Compare the saved checklist with the new
commitments before accepting the migration.

- Inventory active invariants and lasting requirements from plans, including work that has ended.
  Resolve each old name against its actual native report. Check ambiguous names, whole checks,
  positive and negative roles, shared tests, waivers and exceptions. An equal count proves little.
- Use one schema 2 project and one INV per lasting behavior. Compare each old obligation with its
  new case, native control or explicit retirement. Resolve outstanding findings and ownership in
  the existing review system. Keep historical records in Git. Obtain approval for actual losses.
- Policy in a commit must use a single format. The v4 CLI rejects legacy or mixed trees with exit 3.
  A comparison across the switch is unavailable. Review that transition directly. Check the new
  commit against itself for current evidence, then use an agreed new-format base going forward.
- Unset `KEELUME_DIR` and remove `--governance-dir`. The only commands are `impact` and `check`.
  Both read committed `.keelume/` files and require `--base`. Use `keelume --version` for the
  version and target in place of `doctor`.
- Replace `--run` with the project's native test command. Pass the original reports to `check`
  with `--evidence`. A v3 judgment or receipt is never native input. Replace `--report-dir` by
  capturing stdout in a fresh file. Discard that output if the command exits 3.
- Migrate `impact` and `check` readers to [JSON schema 3](docs/REQUIREMENTS.md). Evidence maps
  still use schema 1. Have the producer bind each new set of reports to the candidate commit.
- Use UTF-8 reports. Omit the XML encoding declaration or specify UTF-8. An explicit
  `us-ascii` declaration is rejected even for plain ASCII. Configure the producer accordingly.
- JUnit now treats `status="notrun"` with or without `result="suppressed"` and
  `status="run" result="skipped"` as skips even without a `skipped` child. This covers disabled
  tests in GoogleTest 1.8.1 and runtime skips in 1.10.0. A lone `result="skipped"` still passes.
  If you use [these markers](docs/REQUIREMENTS.md#evidence) for custom data, for example with
  pytest xunit1, move that data to other attributes or properties. Elements match by local
  name. Avoid extensions that reuse `testcase`, `failure`, `error` or `skipped`.
- GoogleTest can skip tests during global setup yet report `status="run" result="completed"`.
  Keelume cannot detect that skip. For required suites, make missing prerequisites fail a
  native check or have the producer emit a skip for each affected case.

### Reviewing protection

Review both the agreed base to PR head and the actual target to merge candidate. Refresh the
candidate when either parent changes. A green head cannot establish that the combined code works.

```sh
git diff --ignore-submodules=none --no-renames --name-status -z "$BASE" "$HEAD_SHA" --
git diff --ignore-submodules=none --no-renames --name-status -z "$TARGET" "$MERGE" --
```

Read separate NUL-delimited statuses and paths. Inspect both sides of moves. Look for lost
assertions, fixtures, registration, workflow filters, architecture rules and waivers. For matched
builds compare the original reports with `cratelens diff target.json merged.json --format markdown`.
Exit zero means the diff completed. Check policy, scope and waivers even if both builds passed.
CrateLens 0.2.0 changed Rust evidence keys. Review the declaration paths and any existing
allowances. To isolate a policy change, compare both revisions with the same analyzer and compiler.

For a changed assertion, run it against a known faulty implementation in an isolated checkout.
For shared judgment, invert one rule temporarily and compare every affected command and format,
including an unaffected control. Confirm failures are for the intended reason. Keep mutations out
of production. Record the results and any untested risk in the PR.

## Checks

Rust 1.100.1 is the minimum version for source builds. Use the pinned toolchain with
`rustfmt` and `clippy` for development, CI and packaging.
For architecture checks, run `rustup component add rustc-dev llvm-tools-preview` from the
repository root. Put the extracted CrateLens 0.2.0 directory on `PATH` with its driver and
`manifest.json`. Clear conflicting `RUSTUP_TOOLCHAIN`, `RUSTC` and `CARGO` overrides.
A mismatched analysis compiler can produce INCOMPLETE.
Use Python 3.12 for repository checks. Run the commands above for the native reports.
For an ordinary local full check also run

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked --doc
cargo test --locked -p keelume-core --lib
cargo test --locked -p keelume-model --lib
python3 tools/check-english.py
python3 tools/check-budgets.py
python3 -B -m unittest discover -s tests
python3 -B tests/test_cli_privacy.py target/release/keelume
python3 -B tests/test_dogfood.py target/release/keelume
python3 -B tests/test_handoff.py target/release/keelume
```

On Windows use `python` and `keelume.exe`. Without nextest, `cargo test --workspace --locked`
runs the Rust suite including doc tests, but does not supply the JUnit evidence.

### CI and handoff

The [prose allowlist](tools/ci_scope.py) is narrow. CI verifies the whole PR diff and the actual
merge candidate before skipping native jobs. Recheck the allowlist if tests depend on a new
document. Specs, unknown scope, base changes and release verification get full CI. Title or body
edits refresh the English job. After a base change inspect the separate Recheck base jobs.

- For a confirmed prose-only change, summarize the change, verify examples and link the policy
  checks. State remaining risk. Skipped jobs supply no test evidence.
- For all other changes report production and test line counts, production files, native CI,
  relevant commands, exits and live output. Verify the advisory for the exact PR endpoints.
  State when it was skipped, unavailable or superseded. Report protection changes to the owner.
- Keep PRs focused, independently reviewed and approved by the owner before merge.
  Release tags and publication need separate explicit owner approval.

Full CI checks four [native targets](docs/REQUIREMENTS.md#command-line-and-output). Each builds,
checks formatting and Clippy, tests the workspace and both libraries separately, checks dev and
release architecture and runs the compiled binary on the [fixture](tests/fixtures/dogfood).
Keep its hand-written TOML within 35 lines per file with no duplicate lists. Review changes to the
pinned fixture digest independently. Each archive is checked after relocation outside the checkout.

Linux x86_64 runs nextest and doc tests and uploads native-junit. The other hosts use Cargo.
For a full PR run, identify the event's target commit B, PR head H and test merge M.

- **B to M.** [Linux x86_64](.github/workflows/ci.yml) verifies the checkout and both parents
  in order, then runs the built CLI's `impact` once. An unavailable comparison fails the job.
  Inspect the affected IDs in the summary and run `git diff B M -- .keelume` with the reported
  SHAs. A completed comparison can have `needs_review=true`.
  Review the loss and any replacement with the owner before merging. Success grants no approval.
- **M to M.** The same job requires the merge candidate's own commitments to pass against its
  JUnit and CrateLens reports. This self-comparison cannot reveal a removal.
- **B to H.** The independent [PR advisory](.github/workflows/advisory.yml) uses H's own reports.
  A target addition missing on H may survive in M. Check both comparisons again when a parent moves.

Read the advisory's evidence verdict, overall verdict and review flag separately. Passing evidence
with a pending review still exits 2. Keep that result after approval. Investigate missing or
conflicting evidence, confirmed failures and unlisted failures even alongside a review flag.
Check both producer exits and the final job outcomes after upload, even on a green workflow.
The advisory-reports artifact keeps diagnostics and the native reports the producers emitted.
A nonzero producer exit, inconsistent comparisons or missing `check.json` leave no usable
advisory verdict, even when `outcomes.md` shows `check 0`. Use public test data only.

The "Heldout gate and dogfood run" job runs the [heldout gate](docs/CORPUS.md#heldout-gate)
and mapped JUnit handoff. The gate uses three pinned upstream projects and exactly three
comparisons. Preserve commands, commits, versions and original report hashes. H-2 and H-3
reuse some H-1 reports to exercise the readers. They do not establish freshness for a release.

## Architecture and limits

The model owns data, the core compares and evaluates it, and the CLI owns I/O. Keep file access
in the file adapter and subprocesses in the Git adapter. Pass values to parsers and renderers.
Use safe Rust. No runtime network access or telemetry. Keep `publish = false` in every package.

[CrateLens](cratelens.toml) requires production items to be reachable from `keelume::main`.
Tests cannot keep them alive. Review fields, variants, extra inferred roots and newly allowed
dependencies, including test modules. Review the resolved `last_os_error` targets after upgrades.
The argument and policy parsers also reject OS pipes but may use in-memory error values.
Native CI and the head advisory verify the analyzer, Rust evidence version, compiler, target,
default features, both profiles and the entry point. They enforce minimum rules for reachability,
model and core purity, offline operation, unsafe code, FFI and file limits without waivers.
Keep the 450-line warning for Rust under `crates/` and the 150-line error for the binary entry.
Review new file overrides explicitly because the last match wins. Inspect compiled units,
other policy changes and grants in the original reports.
Linux x86_64 checks Cargo metadata for private packages and one binary built from
`crates/keelume-cli/src/main.rs`. Keep library names distinct from `keelume`, `cli` and `corpus`.

[The budget guard](tools/check-budgets.py) counts nonblank Rust lines other than `//` comments
under `crates/`. It separates integration tests, files beginning with `#![cfg(test)]` and
rustfmt-style top-level test modules. Review included code, skipped formatting and external paths.
Production is limited to 6,000 lines and 55 files. At 5,400 lines report per-file counts and
obtain a scope decision unless already authorized to continue within the cap. Direct dependencies,
including dev and build dependencies, must exactly match the allowlist. Only the owner may raise
limits or add dependencies. Keep product-domain terms out of the core.

Never compress code or unrelated specification entries or cases to meet a limit. Preserve necessary
behavior, readable errors, tests and comments. Explain removed responsibilities and costs shifted
to CI or scripts. Keep both specifications within 120 columns. REQUIREMENTS allows 45 lines before
the first entry and 15 per requirement. CORPUS allows 10 opening lines, 15 each for Fixture and
Heldout gate and 10 per case. Start an entry with a dash and the ID in column one. Count through
the next entry, level-two heading or end of file, including intervening blank lines. Totals are
reported for review.

Use public names for declared IDs and case pairs. Do not expose undeclared case names, private
report bodies, host paths, account names or environment values in diagnostics. Keep native evidence
private unless explicitly approved for sharing.
