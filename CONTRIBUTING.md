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
```

CI runs them too: the English and budget checks once on Linux, the rest on each of the four native hosts. It packages a release archive on each host and runs the unpacked binary outside the checkout. It also runs [CrateLens](https://github.com/twpochuan/cratelens) v0.1.0 against `cratelens.toml`. To run it locally, install that release with the `rustc-dev` and `llvm-tools-preview` components of the pinned toolchain.

```sh
cratelens check --strict-waivers --scenario dev --scenario release
```

## Guardrails

These six rules keep the product small. CI checks the mechanical parts of the first three, and of the fifth from Slice 1 on; review enforces the rest.

| Guardrail | What it requires |
| --- | --- |
| Reachable code only | Every production item in the three crates is reachable from the `keelume` binary, so do not land code for a later milestone. The CrateLens rule `cli-reachable-only` reports most unreachable items as errors. It counts tests and implementations of traits from other crates, derives included, as uses, and it does not check fields or enum variants, so review rejects what only those keep alive. A unit test does not justify keeping an item that no command uses. The rule relies on `publish = false` in every package. |
| Budgets | `tools/check-budgets.py` caps production Rust for the active milestone and rejects product-domain vocabulary in the core. The caps are in the table below. Only the owner may raise a cap. |
| Black-box specifications | `docs/REQUIREMENTS.md` stays within 180 lines and `docs/CORPUS.md` within 120, with no line wider than 120 columns. Every requirement can be tested by running the compiled binary. Leave out domain stories and Rust signatures. |
| Vertical slices | A pull request delivers working commands with end-to-end tests against the compiled binary and focused unit tests. A library-only pull request is out of scope. |
| Dogfood fixture | From Slice 1 on, CI runs the compiled binary on the hand-written fixture in `tests/fixtures/dogfood/`. Each TOML file there stays within 35 lines and no check list appears twice. |
| Owner review | One pull request per milestone. Report the line counts, file count, green four-host CI run and live command output, then wait for approval. |

| Milestone | Production lines | Production files |
| --- | --- | --- |
| Reset | 600 | 12 |
| Slice 1 | 1,800 | 18 |
| Slice 2 | 3,500 | 30 |
| Slice 3 | 5,200 | 42 |
| Slice 4, complete v2.0 | 7,000 | 55 |

A production line is any physical line of a `.rs` file under `crates/`, except integration tests under `crates/<name>/tests/`, files whose first line is `#![cfg(test)]`, and top-level `#[cfg(test)] mod name { ... }` blocks as rustfmt lays them out. The pull request that starts a milestone sets `ACTIVE` in the budget guard.

## Architecture

The workspace has three crates. `keelume-model` holds canonical data. `keelume-core` judges facts that its caller supplies. Neither touches files, processes, the environment, the clock or the network. `keelume-cli` owns all I/O, parses arguments and composes the adapters. The core declares each port as a trait in `keelume_core::ports`, and the CLI implements it in a module of the matching category under `keelume_cli::adapters`, such as `adapters::vcs::git`.

Use safe Rust and the standard library on the pinned toolchain. The product excludes unsafe code, `libc`, JavaScript, SQLite, runtime Lean and any plugin runtime. It supports `aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` and `x86_64-pc-windows-msvc`, and it never opens a network connection.

When you add a module, add its entries to the allowlists in `cratelens.toml`, including its test module. Name the first filesystem adapter in the `only_from` lists of the `path-probes` and `portable-paths` gateways. Keep renderers and evidence parsers free of I/O: give them bytes or values, and let the CLI read files and run commands.

## Plain code

Keelume checks date windows, decisions, keyed evidence, path scope, reviews and digests. It never models a product's domain. Product tests verify product behavior.

Write the direct version first. Use `std::path`, plain `git` commands, `#[derive(Serialize, Deserialize)]` with `deny_unknown_fields`, and one small validation step at each boundary. Do not defend against a platform quirk, hostile input or crash window unless a requirement in `docs/REQUIREMENTS.md` and a test on a real host call for it. Never add test-only hooks to production code. Store each fact once: a requirement owns its checks, and a WorkPackage inherits them.

For scale, the path adapter needs about 60 to 90 lines, the Git adapter 120 to 160, the governance store 100 to 130, and record decoding 150 to 220.

## Privacy

Output, diagnostics, reports and written records name product files by forward-slash workspace-relative path and governance records by logical ID. Never emit an absolute path, a governance location, a user name or an environment value. Never echo argument text or raw tool output: print only the fields you parsed.
