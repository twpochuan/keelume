# Contributing to Keelume

Keelume accepts two kinds of integrations. A tool that already produces evidence can emit a version 1 receipt. A consumer can read a version 1 report and its exit code. A contributor who needs a new built-in capability can implement one of the six Rust ports. See the adapter contract and examples in [docs/ADAPTERS.md](docs/ADAPTERS.md).

Start from the relevant acceptance criterion and its positive and negative cases in [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) and [docs/CORPUS.md](docs/CORPUS.md). Describe which user-visible result your change affects. Keep filenames, code, fixtures, commit messages, and the PR in English. Use synthetic public examples for reports and receipts.

For a built-in adapter, add a small implementation in the CLI category, register its ID, and supply a passing and a failing case. Keep parsers and renderers deterministic. Give them the bytes or values they need. The CLI opens files, launches commands, and writes output. Document any new module edges in the CrateLens allowlists.

Run the following checks with the pinned Rust toolchain before opening a PR.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 tools/check-english.py
```

CI also runs CrateLens in dev and release and tests installed archives on all four native hosts. Link the affected AC and give reviewers the exact command and expected result for each new fixture.
