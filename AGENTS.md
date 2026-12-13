# Working on Keelume

Keelume v2 is a small, single-binary Safe Rust gate for project commitments, change impact and verification evidence. It runs locally and in CI on four native targets. `docs/REQUIREMENTS.md` is the black-box contract, `docs/CORPUS.md` holds its acceptance pairs, and `CONTRIBUTING.md` explains every check named here.

## How work is delivered

- Use English for file names, source, identifiers, comments, documentation, fixtures, diagnostics, commit messages, and pull request titles and descriptions. Run `python3 tools/check-english.py` before pushing.
- Use this checkout's Keelume and tracked `.keelume/` records by default. Follow [the handoff guide](CONTRIBUTING.md#using-keelume-on-this-repository). GitHub pull requests, native CI and owner review remain authoritative. Keep Keelume advisory and leave hooks and required checks alone.
- Start with `status --compact`. For routine edits, use `check --base` with the target commit. For [prose-only changes](CONTRIBUTING.md#checks), verify changed examples and policy checks. For other PRs, verify the advisory base, head, verdict and findings. Use local `--run` for diagnosis or when a closure needs a receipt. Keep native checks unchanged.
- Reuse existing work. Update a PLAN and scoped WP for substantive changes and inspect `impact` when requirements or checks change. Preserve decisions, independent reviews, deferred issues and closure evidence.
- Keep routine PRs short. Link existing results and explain any remaining risk. Add a governance step only when it addresses a concrete mistake that existing work would miss.
- Deliver one pull request per milestone: Reset, then Slices 1 to 4. Each one ships working commands, tested end to end against the compiled binary. Never open a library-only pull request.
- Stop after each pull request for owner review. For milestones, report production and test line counts, the production file count, green four-host CI and live command output. Wait for approval before the next milestone.
- Keep `README.md` brief until the release stage. Never merge a release pull request, push a release tag or publish a release without explicit owner approval.

## Guardrails

1. Every production item must be reachable from the `keelume` binary. The CrateLens rule `cli-reachable-only` in `cratelens.toml` enforces this: tests keep nothing alive, and neither does a derive or another trait implementation on an unused type. It does not check fields or enum variants, so review covers those. Do not keep code alive for a later slice.
2. `tools/check-budgets.py` caps production Rust code lines and files for the active milestone, limits direct dependencies to `ALLOWED_DEPENDENCIES` and bans product-domain vocabulary in the core. Slice 4 allows 5,250 production lines in 55 files and warns at 4,725 lines. Only the owner may raise a cap or extend that list, and a cap is a tripwire, not a target.
3. `docs/REQUIREMENTS.md` stays within 260 lines and `docs/CORPUS.md` within 190, with no line wider than 120 columns. Both describe only what can be observed by running the binary: no domain stories and no Rust signatures.
4. Every pull request is a vertical slice of the command line.
5. From Slice 1 on, CI runs the compiled binary on a hand-written fixture whose TOML files stay within 35 lines each and never repeat a check list.
6. Every milestone ends with an owner review.

## Before writing code

Ask "What concrete harm would a real user suffer without this defense?" Identify the observable requirement and a real-host case before adding it. Leave speculative defenses out. At 90 percent of the active production line cap, report the per-file counts to the owner. See the [roadmap](docs/ROADMAP.md) before planning the next slice.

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
4. Did you run the compiled `keelume` binary in a real checkout? Record commands, exit codes and output for milestones. For routine edits, summarize the result and link the checks.
