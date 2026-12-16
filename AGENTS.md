# Working on Keelume

Keelume compares lasting commitments between Git commits and checks the native evidence for
the candidate. Keep the cost of an ordinary change low. The [contract](docs/REQUIREMENTS.md)
and [acceptance cases](docs/CORPUS.md) describe the observable behavior of the compiled CLI.

## Start with the change

- Identify what a real user would lose. Check the [roadmap](docs/ROADMAP.md), current invariants
  and relevant native tests. Keep work planning and review in the existing project tools.
- Choose the implementation. Ordinary fixes and refactors require no new records. Protect a
  lasting new behavior once, in one invariant, with the exact cases that exercise it.
- Use an agreed baseline. After committing, run this checkout's `impact --base REF` and
  `check --base REF` with the original reports for that commit. Follow the
  [handoff guide](CONTRIBUTING.md#using-keelume-on-this-repository). Uncommitted edits are excluded.
- Make removals, replacements, deferrals and weaker tests or controls explicit for the owner's
  decision. Implementation permission alone does not change the definition of success.
  Recheck the combined candidate when parallel branches meet.

## Deliver a reviewable change

- Use English in all files, fixtures, diagnostics, commits and PR metadata.
  Run `python3 tools/check-english.py` before pushing.
- Use separate branches and checkouts for independent work. Keep each PR focused.
  Product changes must reach the binary and include end-to-end tests. No library-only PRs.
- Run the [checks](CONTRIBUTING.md#checks). Use the short report only for a CI-confirmed
  [prose-only change](tools/ci_scope.py). Otherwise report production and test line counts,
  production file count, four-host CI, live commands, exits and relevant output.
  Verify the advisory endpoints, native job results and verdict or explain its absence.
- Use GitHub pull requests and independent review. Keep the PR head comparison advisory.
  Do not change hooks or required check settings. Obtain owner approval for scope expansion
  and merges. Release PRs, release tags and publication require explicit owner approval.

## Keep the product small

- Use the pinned toolchain, safe Rust and `std`. Keep the product offline and telemetry-free.
  No unsafe code, `libc`, JavaScript, SQLite, runtime Lean, plugin runtime or test-only hooks.
- Keep model and core free of I/O and product-domain logic. The CLI gathers facts through
  `keelume_cli::adapters`. Validate at the boundary. Give the core plain values and keep each
  judgment in one place. Only add a trait when a judgment must ask the host a question.
- Require a concrete failure, observable requirement and real-host test for a new defense.
  Keep public identifiers separate from private diagnostics, host paths and environment values.
- Keep every production item reachable from `keelume::main`. Preserve the CrateLens rules,
  review fields and enum variants manually and keep default dev and release builds covered.
- Preserve readable code, necessary behavior, errors and tests. Never compress unrelated
  requirements or cases to meet a limit. Explain where responsibility moves when deleting code.
  Count maintenance costs in scripts and CI as well.
- [Budget checks](tools/check-budgets.py) enforce 6,000 production lines, 55 files, the direct
  dependency allowlist and the core vocabulary restriction. At 5,400 lines report per-file
  counts to the owner. Only the owner can raise limits or extend the list.
- Keep specifications within 120 columns. Allow 45 opening lines and 15 per requirement in
  REQUIREMENTS. Allow 10 opening lines, 15 each for Fixture and Heldout gate, and 10 per case
  in CORPUS. Keep observable CLI behavior there. The hand-written dogfood fixture allows up to
  35 lines per TOML file with no repeated check list.
