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

## Design rules for reviewing a change

| Rule | What reviewers check |
| --- | --- |
| G01 | Store one governance entity per file. Keep shared mutable heads, pointers and append-only ledgers out of Git. |
| G02 | Evidence reuse requires the product tree and execution environment tuple. Retain the producer commit for provenance. |
| G03 | Compute requirement and verification digests per obligation. Editing a sibling or a check command must preserve unaffected reviews. |
| G04 | Move an Issue only through an explicit decision naming the qualified source and destination. Preserve its origin and blockers. |
| G05 | Use the shared obligation, evidence and decision engine for every host and CLI path. |
| G06 | Read the schema version before strict field decoding. Enforce the downgrade fence and keep golden wire examples. Bump the version for incompatible changes. |
| G07 | Implement judgments in pure safe Rust and exercise them with unit, property and paired corpus tests. Avoid runtime proof or VM sidecars. |
| G08 | Keep domain-specific constants, SQL and language-specific bytecode out of core. Extend the adapter category or use a v1 receipt. |
| G09 | Keep twelve top-level commands. Validate before side effects inside the command. Keep host wrappers thin. |
| G10 | Use one verdict precedence throughout. Only explicit non-release `check --allow-unconfigured` may return `OBSERVED` with exit 0. |
| G11 | Use safe, portable Rust APIs and regular-file locks. Reject unsafe code, libc, POSIX-only assumptions, directory locking and redundant durability loops. |
| G12 | Run real unit tests in the core and parsers. Add an index or cache only when measurements justify it. |
| G13 | Provide positive and negative cases. Stage 2 must consume at least three real unmodified evidence sources in at most three Keelume calls with zero custom conversion scripts. |

The acceptance criteria and corpus define the expected result for each rule. CrateLens checks code boundaries and CI runs the executable cases for the current stage. Describe any rule whose behavioral evidence is due in a later stage.
