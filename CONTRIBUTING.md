# Contributing to Keelume

Keelume v2 is a small command line tool that checks a change against a project's commitments, scope and verification evidence. [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) states what the binary must do and [docs/CORPUS.md](docs/CORPUS.md) lists the paired cases that accept it. Start from the requirement your change delivers.

Keep file names, code, fixtures, commit messages and pull requests in English. Use synthetic public examples in fixtures.

## Checks

Run these with the pinned Rust toolchain before opening a pull request.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 tools/check-english.py
python3 tools/check-budgets.py
python3 -B -m unittest discover -s tests
cargo build --release --locked
python3 tests/test_cli_privacy.py target/release/keelume
python3 tests/test_dogfood.py target/release/keelume
```

On Windows, run the Python commands with `python` instead of `python3`, and give the privacy and dogfood scripts `target/release/keelume.exe`.

Full CI runs on pull request code changes and pushes to `main`. A separate workflow checks title and description edits with the English job alone. Changing the base branch calls full CI on the new merge candidate. After a base change, verify that the `Recheck base` jobs for that edit passed before approving. GitHub prefixes the names of those jobs, and a later text edit can refresh the English result independently.

The English job runs the English and budget checks and the Python unit tests once on Linux. Each of the four native hosts runs formatting, Clippy, the Rust tests, a release build and the privacy and dogfood scripts. CI packages a release archive on each host and runs the unpacked binary outside the checkout. It also runs [CrateLens](https://github.com/twpochuan/cratelens) v0.1.2 against `cratelens.toml`. To run it locally, install that release with the `rustc-dev` and `llvm-tools-preview` components of the pinned toolchain.

```sh
cratelens check --strict-waivers --scenario dev --scenario release
```

## Guardrails

These six rules keep the product small. CI checks the mechanical parts of the first three, and of the fifth from Slice 1 on; review enforces the rest.

| Guardrail | What it requires |
| --- | --- |
| Reachable code only | Every production item in the three crates is reachable from the `keelume` binary, so do not land code for a later milestone. The CrateLens rule `cli-reachable-only` reports unreachable items as errors. It sets `include_tests = false`, so a test keeps nothing alive, and an implementation of a trait from another crate, derives included, counts only when its type is reachable. It does not check fields or enum variants, so review covers those. The rule relies on `publish = false` in every package. |
| Budgets | `tools/check-budgets.py` caps production Rust code lines and files for the active milestone, limits direct dependencies to `ALLOWED_DEPENDENCIES` and rejects product-domain vocabulary in the core. The caps are in the table below. Only the owner may raise a cap or extend the list. |
| Black-box specifications | `docs/REQUIREMENTS.md` stays within 260 lines and `docs/CORPUS.md` within 190, with no line wider than 120 columns. Every requirement can be tested by running the compiled binary. Leave out domain stories and Rust signatures. |
| Vertical slices | A pull request delivers working commands with end-to-end tests against the compiled binary and focused unit tests. A library-only pull request is out of scope. |
| Dogfood fixture | From Slice 1 on, CI runs the compiled binary on the hand-written fixture in `tests/fixtures/dogfood/`, Keelume's own governance root, with `tests/test_dogfood.py`. Each TOML file there stays within 35 lines and no check list appears twice. The script checks both rules, runs `status` and `check` on a fresh checkout and pins the `policy_digest`, so every host must agree on it; a change to a fixture record updates that constant too. From Slice 2 on, one Linux job also runs it with `--run` in the repository itself: `check --run` runs Keelume's own tests through cargo-nextest and its architecture policy through CrateLens, every obligation passes on their outputs with no failed case, and the receipts credit a second `check`. Keelume shows nothing that a check prints, so when that run ends INCOMPLETE the script reruns a check with a finding only if it left no output file, then prints the end of its diagnostic output. This preserves the original JUnit report. |
| Heldout gate | From Slice 2 on, the same Linux job composes three pinned public projects (hexyl, markupsafe and go-humanize) into one checkout, runs their own test tools and CrateLens on them unmodified, and makes exactly the three `keelume check --evidence` calls of `docs/CORPUS.md` on the raw outputs, with `tests/heldout.py`. It records the upstream commits, the producer commands and versions and each output's SHA-256 before the first call. |
| Owner review | One pull request per milestone. Report the production and test code line counts, file count, green four-host CI run and live command output, then wait for approval. |

| Milestone | Production code lines | Production files |
| --- | --- | --- |
| Reset | 450 | 12 |
| Slice 1 | 1,500 | 18 |
| Slice 2 | 2,600 | 30 |
| Slice 3 | 4,300 | 42 |
| Slice 4, complete v2.0 | 5,250 | 55 |

A production code line is a line of a `.rs` file under `crates/` that is not blank and does not start with `//` once its indentation is removed, except in integration tests under `crates/<name>/tests/`, files whose first line is `#![cfg(test)]`, and top-level `#[cfg(test)] mod name { ... }` blocks as rustfmt lays them out. Block comments count as code, so write comments with `//`. The guard counts test code lines by the same rule and reports them separately. The pull request that starts a milestone sets `ACTIVE` in the budget guard.

A cap is a tripwire and not a target, so never compress code or delete comments to get under it. At the 90 percent warning (3,870 lines for Slice 3), report per-file counts to the owner. Unless the owner has already authorized continuing within the cap, stop for a scope or budget decision.

The guard reads files and lines, not Rust, so review covers what it cannot see: code pulled in with `#[path]` or `include!`, a path dependency that points outside `crates/`, and long lines kept by `#[rustfmt::skip]`. Keep a multi-line string fixture in a unit test module indented, or load it with `include_str!`, because a line that starts with `}` ends the test block for the guard and the rest of the block would count as production.

Direct dependencies are limited to `ALLOWED_DEPENDENCIES` in the budget guard. The guard reads their names from `Cargo.lock`, so dev and build dependencies count too. A local package named `<name>` has its manifest at `crates/<name>/Cargo.toml` and appears once in `Cargo.lock`; local crates are never listed. Depending on a new external crate means adding its name to `ALLOWED_DEPENDENCIES` in the same pull request, which the owner reviews. An entry that no local package uses fails the check.

## Architecture

The workspace has three crates. `keelume-model` holds canonical data. `keelume-core` judges facts that its caller supplies. Neither touches files, processes, the environment, the clock or the network. `keelume-cli` owns all I/O, parses arguments and composes the adapters. The CLI gathers facts through its adapters, grouped by category under `keelume_cli::adapters`, such as `adapters::vcs::git`, and hands them to the core as plain values. Add a trait only if a judgment must itself ask the host a question.

Use safe Rust and the standard library on the pinned toolchain. The product excludes unsafe code, `libc`, JavaScript, SQLite, runtime Lean and any plugin runtime. It supports `aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` and `x86_64-pc-windows-msvc`, and it never opens a network connection.

When you add a module, add its entries to the allowlists in `cratelens.toml`, including its test module. Name the first filesystem adapter in the `only_from` lists of the `path-probes` and `portable-paths` gateways. Keep renderers and evidence parsers free of I/O: give them bytes or values, and let the CLI read files and run commands.

## Plain code

Keelume checks date windows, decisions, keyed evidence, path scope, reviews and digests. It never models a product's domain. Product tests verify product behavior.

Write the direct version first. Use `std::path`, plain `git` commands, `#[derive(Serialize, Deserialize)]` with `deny_unknown_fields`, and one small validation step at each boundary. Do not defend against a platform quirk, hostile input or crash window unless a requirement in `docs/REQUIREMENTS.md` and a test on a real host call for it. Never add test-only hooks to production code. Store each fact once: a requirement owns its checks, and a WorkPackage inherits them.

Before adding a defense, ask what concrete harm a real user would suffer without it. Identify the requirement and reproduce the consequence on a supported host.

## Privacy

Output, diagnostics, reports and written records name product files by forward-slash workspace-relative path and governance records by logical ID. Never emit an absolute path, a governance location, a user name or an environment value. Never echo argument text, decoder input or raw tool output. Use public logical IDs in policy. Producers may embed private values in test names. Keep undeclared case components opaque even in receipts and diagnostics.

## Reviewing a slice

Use the [roadmap](docs/ROADMAP.md) for the product boundary and the trial before Slice 4.
Check correctness, regression, practicality, simplicity, proportionality and maintainability.
Trace each judgment to one implementation in `keelume-core`. In an isolated copy, invert one shared rule,
rebuild the CLI and compare each affected command, report and written record with the original. Include an
unaffected control. Keep the mutation out of production. Record the commands, outcomes and any limits in the PR.
