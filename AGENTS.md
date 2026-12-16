# Working on Keelume

Keelume is a small, single-binary Safe Rust gate for project commitments, change impact and verification evidence. It runs locally and in CI on four native targets. `docs/REQUIREMENTS.md` is the black-box contract, `docs/CORPUS.md` holds its acceptance pairs, and `CONTRIBUTING.md` explains every check named here.

## Protect the commitment

Choose the implementation and verification approach within the project's explicit constraints. If a requirement,
required check, dependency or review would be weakened, deferred or removed, surface the change for the owner's
decision. Permission to implement a change does not grant permission to redefine success.

Before adding a workflow rule, identify a mistake it would still catch from a highly capable agent. Prefer
the cheapest reliable check. Keep the evidence and the decision available to the next contributor.

## How work is delivered

- Use English for file names, source, identifiers, comments, documentation, fixtures, diagnostics, commit messages, and pull request titles and descriptions. Run `python3 tools/check-english.py` before pushing.
- Use this checkout's Keelume and tracked `.keelume/` records by default. Follow [the handoff guide](CONTRIBUTING.md#using-keelume-on-this-repository). GitHub pull requests, native CI and owner review remain authoritative. Keep Keelume advisory and leave hooks and required checks alone.
- Start with `status --compact` and use `check --base` with the target commit. Use local `--run` for diagnosis or when a closure needs a receipt. Keep native checks unchanged.
- Keep ordinary fixes and refactors within existing promises free of new records. For a new behavior worth protecting long term, add one [invariant](CONTRIBUTING.md#choosing-what-to-record) using existing checks. Keep work planning in the pull request.
- Preserve existing commitments, paired checks, decisions, reviews, deferred issues and closure evidence. When protection changes, inspect `impact` and compare the actual obligations and required cases against the agreed base. Confirm the owner's decision on this change.
- Keep each pull request focused on one reviewable outcome. Use the short report only when every changed path is on the [prose allowlist](tools/ci_scope.py) and CI confirms that scope. Verify changed examples, link policy checks and explain remaining risk.
- For all other PRs, including mixed or unknown changes, report production and test line counts, production file count, four-host CI results and live CLI output. Verify the advisory base, head, verdict and findings. See [checks](CONTRIBUTING.md#checks).
- Independently authorized work can proceed in [parallel pull requests](CONTRIBUTING.md#parallel-pull-requests). Use separate branches and checkouts. Keep feature-specific active WPs off main. On a PR that completes a WP, check it explicitly with its Plan alongside the default check. Verify the combined candidate when changes meet.
- Pause each PR for owner review. Get explicit owner approval before merging, expanding scope, pushing a release tag or publishing a release.

## Guardrails

1. Every production item must be reachable from the `keelume` binary. The CrateLens rule `cli-reachable-only` in `cratelens.toml` enforces this: tests keep nothing alive, and neither does a derive or another trait implementation on an unused type. It does not check fields or enum variants, so review covers those. Leave unused code out.
2. `tools/check-budgets.py` caps production Rust code lines and files, limits direct dependencies to `ALLOWED_DEPENDENCIES` and bans product-domain vocabulary in the core. The limits are 6,000 lines and 55 files, with a warning at 5,400 lines. Only the owner may raise a cap or extend the list.
3. Keep both specifications within 120 columns. In `docs/REQUIREMENTS.md`, allow 45 lines before the first
   requirement and 15 per requirement. In `docs/CORPUS.md`, allow 10 lines for the opening, 15 each for
   Fixture and Heldout gate, and 10 per acceptance case. Never compress unrelated requirements or cases
   to meet a limit. Describe only observable CLI behavior. Leave out domain stories and Rust signatures.
4. Product changes must reach a working command and have end-to-end tests against the compiled binary. Never open a library-only pull request.
5. Full CI runs the compiled binary on a hand-written fixture whose TOML files stay within 35 lines each and never repeat a check list.

## Before writing code

Ask "What concrete harm would a real user suffer without this defense?" Identify the observable requirement and a real-host case before adding it. Leave speculative defenses out. At 90 percent of the production line cap, report the per-file counts to the owner. See the [roadmap](docs/ROADMAP.md) when proposing product changes.

## Write it plainly

- Use the pinned toolchain, safe Rust and `std`. Add no unsafe code, `libc`, JavaScript, SQLite, runtime Lean or plugin runtime. Keep Keelume offline with no telemetry.
- The model and the core stay free of I/O. The CLI gathers facts through adapters, grouped by category under `keelume_cli::adapters`, and hands them to the core as plain values. Add a trait only when a judgment must itself ask the host a question.
- Keep product-domain logic out of Keelume. It checks dates, decisions, keyed evidence, path scope, reviews and digests. Product tests verify product behavior.
- Prefer a few lines of standard library code to a defensive framework. Do not guard against a platform quirk, hostile input or crash window unless a requirement in `docs/REQUIREMENTS.md` and a test on a real host call for it. Never add test-only hooks to production code.
- Derive serialization plainly, validate once at the boundary, and store each fact in one place.
- Print or write workspace-relative forward-slash paths and logical IDs only. Never emit absolute paths, governance locations, user names or environment values.

## Before opening a pull request

1. Can a person hand-write every TOML file involved in under two minutes, with no duplicated check lists?
2. Is every production item used by a command, and do CrateLens and `tools/check-budgets.py` pass with headroom to spare?
3. Is the change free of defensive bloat and of product-domain logic?
4. Did you run the compiled `keelume` binary in a real checkout? Include commands, exit codes and relevant output in the full report.
