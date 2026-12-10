# Keelume v2 requirements

Keelume checks a product change against its commitments and evidence. A team can
start with one invariant and add Plans and WorkPackages (WPs) as the work grows.
An agent can use the same commands in a local checkout and on a CI runner.
Each AC identifies its delivery stage. [CORPUS.md](CORPUS.md) defines its acceptance pairs.

## Stage 0. Foundation and guardrails

### AC01. Independent histories, offline operation and privacy

The Apache-2.0 product starts with a parentless Git commit on `main`.
Product source, public specifications, tests and distribution tools belong here.
Keep project plans, approvals, reviews, receipts and handoffs in a separate private
Git repository. Identify a verified product revision there by its exact Git commit.
Builds, CI and distribution must work from a public checkout alone.
Ignore `.keelume/`, `.keelume-local*`, `.cpb/`, `.codegraph/`, `/target/` and OS clutter.
Keep private checkout paths and record contents out of product history and archives.
Use lightweight private records through Stage 1 readiness, then self-host with v2.

The Keelume runtime works fully offline with zero telemetry. It initiates no network
connections and sends no usage data. CI distribution downloads occur outside the CLI.
Use `keelume_cli::paths` as the trusted normalization and redaction boundary. Emit
a path only after establishing its workspace-relative identity, with forward slashes.
Refer to governance by logical entity ID. Host paths, checkout roots, governance roots
from `--governance-dir` or `KEELUME_DIR`, OS usernames, raw environment values and
secrets must never reach reports, receipts, diagnostics or written governance files.
Treat external text, command output, arguments and parser errors as untrusted input.
Use a safe diagnostic when a value cannot be represented without exposing host data.

Use English in filenames, code, comments, identifiers, fixtures, documentation,
workflow definitions, commit messages, PR text and private governance records.
On every push and PR, `tools/check-english.py` checks all Git-tracked files with
Python's standard library. CJK, Hiragana, Katakana, Hangul, Bopomofo, Cyrillic,
Arabic or fullwidth CJK punctuation must fail the guard with exit 1.

### AC02. Hexagonal workspace and compiler-resolved boundaries

Pin Rust 1.97.1. Build three crates. The model holds canonical data and the core
judges supplied facts. Both are pure. The CLI owns filesystem, Git and host I/O.
Exclude unsafe code, libc, Node.js/JS, runtime Lean 4 and SQLite.
Stage 0 ships the executable entry points `--help`, `--version` and `doctor`.
A release archive must support version and doctor outside a checkout.

The model owns canonical types and versioned wire structures. The core defines
six I/O-free traits in `keelume_core::ports`. Pure logic can use in-memory
implementations. The CLI composes concrete implementations by category.

| Core port | CLI adapter category | Built-in implementations across Stages 0-2 |
| --- | --- | --- |
| `VcsPort` | `adapters::vcs` | `git` supplies repository facts for refs and WORKTREE. |
| `GovernanceStore` | `adapters::store` | `toml-fs` reads and writes governance records. |
| `EvidenceParser` | `adapters::evidence` | `cratelens-v2`, `junit`, `go-test` and `keelume-receipt` parse supplied bytes. |
| `CommandRunner` | `adapters::runner` | `process` executes a declared check. |
| `SignatureVerifier` | `adapters::signature` | `none` for optional verification and `openssh` for signed decisions. |
| `ReportRenderer` | `adapters::render` | `text`, `json` and `markdown` render supplied facts without I/O. |

Stage 0 provides the traits, versioned model types, Git adapter and renderer
skeletons. Add a built-in implementation as a file of at most 450 lines, one
category registry entry and one positive/negative fixture pair. Preserve existing
core/model contracts when extending a category. Update the module allowlist
to match the new dependency edges. Dynamic loading via dlopen, a WASM VM and
embedded scripting engines are outside the supported extension mechanisms.
Ship `CONTRIBUTING.md`, [ADAPTERS.md](ADAPTERS.md), a PR template and issue
templates in Stage 0. Document both the Rust and external JSON extension routes.

Use CrateLens policy version 1. Apply the following rules in dev and release.

| Policy | Required behavior |
| --- | --- |
| `offline-runtime` | Deny networking APIs to all workspace crates. Run normal commands against local data. |
| `no-unsafe` | Gateway for `@unsafe` and `@ffi` with empty `only_from`. |
| `pure-model`, `pure-core` | Forbid `std::fs::**`, `std::process::**`, `std::env::**` and `std::time::**` in each pure crate. |
| `pure-renderers`, `pure-evidence-parsers` | Forbid filesystem, process, environment, time and network I/O in the renderer category. Apply the same boundary to the evidence category at Stage 2. |
| `crate-direction` | The ordered crate layers are `keelume_model`, `keelume_core`, `keelume_cli`. Dependencies may point to lower layers. |
| `module-cycles` | Require an acyclic module graph. |
| `portable-paths` | Only `keelume_cli::paths` may call `Path::components`, `Path::canonicalize` or `std::fs::canonicalize`. |
| `process-commands` | Only `keelume_cli::adapters::vcs::git` may use `std::process::Command::**`. Stage 2 adds only `adapters::runner::process` and `adapters::signature::openssh` in the CLI. |
| Manifest and size | Forbid patches and all three build scripts. Warn above 450 lines in `crates/**/*.rs`. Error above 150 lines in CLI `main.rs`. |
| Module inventory | Maintain exact `allow_internal` and `allow_external` dependencies for each module of each crate, with zero unreferenced rules. |

### AC03. Native CI and distribution gates

Use exactly these native build and smoke hosts. Linux artifacts target glibc <= 2.35.

| Target | Hosted runner | Archive |
| --- | --- | --- |
| `aarch64-apple-darwin` | `macos-15` | tar.gz |
| `x86_64-unknown-linux-gnu` | `ubuntu-22.04` | tar.gz |
| `aarch64-unknown-linux-gnu` | `ubuntu-22.04-arm` | tar.gz |
| `x86_64-pc-windows-msvc` | `windows-2022` | zip |

CI runs fmt, locked workspace clippy with all targets and warnings as errors,
locked workspace tests, and the English guard. Each host runs the live
`twpochuan/cratelens@v0.1.0` action in dev and release with strict waivers.
Generate `SHA256SUMS` for the four archives. Verify the digest, extract into a
clean location, and invoke the extracted `keelume --version` and `keelume doctor`.
Protect `main` with required passing CI after the initial green Stage 0 push.
Provide draft version PR and tag-triggered release workflows from Stage 0.
Record the commit and run URLs privately. Stage 0 ends at owner review.

## Stage 1. Model, judgments and local CLI

### AC04. Progressive adoption and storage

`init` supports a committed in-repository `.keelume/` or a separate governance
root. Resolve an explicit `--governance-dir DIR` ahead of `KEELUME_DIR` and the
default repository location. An explicitly selected missing root is a configuration
error for readers. Initialization must preserve existing records on retry.
An untracked `.keelume-local.toml` describes machine-local auxiliary paths.
Local settings must never authorize shared product changes or redefine obligations.

Use one file per entity, versioned records and strict fields. Reject unknown fields,
duplicate IDs, invalid relationships and unsupported schema versions. Writers leave
readers a complete old or new record and avoid losing concurrent updates.
Canonical SHA-256 semantic digests must agree across native hosts for equivalent data.

| Record | Content |
| --- | --- |
| `keelume.toml` | Schema version 1, project identity, default surfaces and declared check commands. |
| `invariants/INV-*.toml` | Statement, beneficiaries, surfaces, required checks, status and scoped exceptions. |
| `plans/PLAN-*.toml` | Goal, milestones, requirement IDs and active state. |
| `work/WP-*.toml` | Plan binding, owned obligations, dependencies, allowed paths, surfaces and required checks. |
| `issues/ISS-*.toml` | Immutable origin, current binding, disposition and blocking state. |
| `decisions/DEC-*.toml` | Authorized actor, target, action, reason and applicable expiry. |
| `reviews/REV-*.toml` | WP, verifier, two conclusions and their respective semantic digests. |
| `spikes/SPK-*.toml` | Exploration, observations, active/adopted/dropped state and adoption reference if applicable. |
| `evidence/EV-*.json` | Optional normalized receipt with candidate provenance, policy identity and results. |

### AC05. Plans, WPs and persistent invariants

A project containing only its configuration and one active invariant is valid.
Each Plan may decompose requirements across multiple WPs. `depends_on` describes
prerequisites. A cycle is a configuration error. An unmet prerequisite is a violation.
A WP's ownership and path scopes apply to its proposed change. Report the path
and affected WP when a change exceeds scope, including the old path of a rename.
A Plan can add commitments. Omitting an active invariant in a new Plan leaves
that invariant binding across Plans. A WP cannot privately relax a project rule.

### AC06. Authorized decisions and exceptions

`decide` records an authorized amendment, withdrawal, exception, approval or
release against an identified target with actor and reason. Record the particular
change authorized so a decision cannot silently authorize a different weakening.
Changing or deleting a frozen invariant, requirement, acceptance check or
verification command needs a matching owner decision. Keep prior provenance.
A scoped exception binds a decision, reason and expiry date. A six-seat weekend
exception leaves the four-seat weekday limit in force. Evaluate dates using the
explicit evaluation date supplied to the core. An exception applies through its
expiry date. On the next date the original rule applies throughout its scope.
Missing date evidence for a time-dependent conclusion cannot produce a pass.

### AC07. Cold handoff and obligation-level impact

`status` identifies active invariants, Plans/WPs, dependencies, open obligations,
blocking Issues, active Spikes and concrete missing inputs from stored data.
A fresh agent can locate the work and next needed evidence without chat history.
`impact` compares obligations by stable identity and canonical semantic digests.
Classify each as `unchanged`, `changed`, `removed` or `unknown`. Show affected
obligations and retain valid review of unaffected ones when a Plan changes.
Unknown impact yields INCOMPLETE. A formatting-only edit preserves the digest.

### AC08. Independent review and issue continuity

`review` records independent `requirement_coverage` and
`verification_sufficiency` conclusions with their corresponding inputs.
Changing only the test method makes the verification conclusion stale while
preserving the requirement conclusion. Refresh each affected conclusion before release.
An Issue has an immutable `origin_ref`. A matching authorized decision may
forward its `current_binding` to another WP while preserving its original evidence.
Forwarding leaves an unresolved blocker open. Report unauthorized forwarding,
origin replacement and outstanding blockers as violations.

### AC09. Git candidates, local scope and deterministic reports

Use Git to identify commits, inspect changed paths and calculate the product
`tree_sha`. Exclude configured in-repository governance from the product tree.
A local check defaults to `WORKTREE`, including index and working-tree changes
and relevant new product files. A dirty checkout defaults its base to `HEAD`.
An explicit base anchors the cumulative change even across intervening commits.
The report identifies the evaluated base, head and source of candidate identity.
Local iteration permits a dirty candidate. Recorded receipts and release checks
require a clean committed candidate. Report the missing condition otherwise.

Use text, canonical `keelume-report` JSON (`schema_version = 1`) and Markdown.
The stable output protocol is one report on stdout with the matching process
exit code. A consumer can decode it independently of the Rust libraries.
Pin the product `tree_sha`, policy/invariant digest and observed test counts before detailed findings.
Show commitment and scope changes first among findings. Report unavailable
counts explicitly. Identical inputs must produce stable cross-platform JSON.
Use these verdicts for the strongest applicable finding and retain lesser findings.

| Exit | Verdict | Typical evidence |
| --- | --- | --- |
| 3 | CONFIG_ERROR | Invalid config, missing explicit governance root, invalid CLI arguments or malformed base report. |
| 2 | INCOMPLETE | Missing, contradictory or untrusted evidence, skipped required test, uncovered surface or unknown impact. |
| 1 | VIOLATION | Confirmed scope or commitment breach, failing required check, open blocker or unmet prerequisite. |
| 0 | PASS / OBSERVED | All required obligations satisfied / explicitly unconfigured or non-gating observation. |

Stage 0 exercises the privacy boundary on its shipped outputs and diagnostics.
Stage 1 requires the four-host privacy matrix across text, JSON and Markdown for
PASS/OBSERVED (0), VIOLATION (1), INCOMPLETE (2) and CONFIG_ERROR (3).
Apply it to each writer as it ships, including Stage 2 normalized receipts and hooks.
Stage 1 ends with paired fixtures and deterministic reports on four native hosts.
Self-hosting begins once the Stage 1 command and schema contract is ready.

## Stage 2. Direct execution, evidence and integration

### AC10. Agent roles and external policy authority

The Maker can change the scoped product. The Verifier independently inspects
`impact`, executes `check --run` and records `review`. The human authorizes
`decide`, including when the agent records approval given in chat.
For no-CI enforcement, keep the governance Git repository outside the Maker's
writable sandbox and give the Verifier access to a trusted policy revision.
Protect invariants, Plans, Decisions and command definitions together. Selecting
an external path relies on the host to enforce the stated permissions.
The digest in each report identifies the actual evaluated policy. A receipt for
a different policy must not establish coverage under an altered policy.

### AC11. Direct execution and candidate sealing

`check --run` starts declared executable/argument vectors directly, captures
exit status and actual output, and parses the results. Use portable process APIs.
Calculate the product `tree_sha` before and after the run. A different tree yields
INCOMPLETE even when all commands exit successfully. Preserve the conflicting
identities and observed test counts. Bind results to the evaluated policy digest.
Read evidence from that invocation. Preexisting XML and a verbal success claim
cannot substitute for executing a check in direct-run mode.
Dirty WORKTREE execution produces an iteration report. Seal formal evidence
only for an unchanged clean committed product candidate.

### AC12. Native evidence intake and multi-surface coverage

Parse CrateLens JSON schema version 2, JUnit XML, Go `go test -json` event
streams and Keelume Receipt JSON natively. Preserve source provenance, check ID,
surface, candidate, outcome and available counts. Never invent test counts
for a structural tool. Distinguish zero collected tests from an inapplicable count.
Match required checks to every obligated surface. A passing web download test
cannot cover a scheduled export job without evidence for that surface.
Missing checks, skipped required cases, zero collected tests, contradictory
receipts or mismatched candidates yield INCOMPLETE. Confirmed failures yield
VIOLATION subject to verdict precedence. Aggregates must not mask failed cases.
The stable `keelume-receipt` JSON input protocol accepts `schema_version = 1`
through `--evidence receipt:<path>`. An external producer needs no Rust changes,
registration or rebuild. Apply the same policy, candidate and coverage checks
to its evidence. Detect unsupported schema versions explicitly. Require the
correct record type for each protocol.

### AC13. PR evidence reuse, report comparison and combined release

Record `commit_sha` and product `tree_sha` with receipts. A PR merge or squash
can reuse evidence for a different commit if its product tree, applicable policy
and required checks match. Report the producer commit and candidate commit.
Reject reuse when the tree differs even if check names and counts match.
`diff` compares two saved reports offline, identifying changes to verdict,
commitments, scope and missing evidence. Invalid input is CONFIG_ERROR.
`release-check` evaluates a single clean committed candidate across selected
WPs, blocking Issues, dependencies, reviews, surfaces and the release decision.
One integrator may reuse a matching observation across WPs with the same
obligation. Every distinct obligation still needs supporting evidence.

### AC14. Cumulative local gates and host Stop hooks

`hook install|status|uninstall` manages portable Git pre-commit and pre-push
hooks and reports their state. Installation and removal must preserve unrelated
user hooks. An optional `--run-checks` requests direct execution.
Use a trusted explicit base for the cumulative diff. A later clean commit after
`git commit --no-verify` still contains the earlier out-of-scope change relative
to that base. Pre-push, a Verifier, CI or a host completion hook must detect it.
A host Stop or TaskCompleted adapter invokes `check --format json`, consumes one
versioned report on stdout and uses the process exit code from AC09. Codes 1,
2 and 3 block completion and carry findings. Code 0 permits completion under the
configured gating mode. A host needing enforcement must require configured checks.

### AC15. Authenticated decisions

`--require-signed-decisions` verifies applicable decisions using OpenSSH
`ssh-keygen -Y verify` and trusted `allowed_signers`. Bind the signed payload
to the decision and the authorized actor. A missing or invalid signature,
changed payload or untrusted signer cannot authorize the proposed operation.
Report the verification result. Do not silently downgrade a requested signature
check when the verifier or trust information is unavailable.

### AC16. Scoped exploration and adoption

`spike start|note|adopt|drop` manages isolated exploration and observations.
An active or dropped Spike provides no release credit and changes no invariant.
Adoption links the observation to an explicit formal commitment. The resulting
WP and evidence pass through ordinary review and verification.

### AC17. Hotfix provenance and merge-back

`hotfix start|check` identifies the deployed tag from which the change was cut.
Keep the fix and its evidence bound to that baseline. Verify that the accepted
fix is present on the development line before treating merge-back as complete.
A green test solely on the hotfix branch cannot establish merge-back.

### AC18. Portable action and agent contract

Ship a thin root composite `action.yml` with Python 3.9+ support. Select the
native release archive, verify SHA-256 before extraction, relocate and run it.
The action works on a clean host without checkout or `actions/setup-python`.
On untrusted fork PRs report through `GITHUB_STEP_SUMMARY` with read-only access.
Keep `skills/keelume/SKILL.md` to at most 200 lines. Describe the Maker, Verifier,
human approval boundary and host Stop/TaskCompleted JSON and exit-code contract.
Stage 2 ends with paired enforcement fixtures and four-host clean-room action tests.

## Stage 3. Release and public introduction

### AC19. Owner-authorized release promotion

Successful default-branch CI may propose a draft release candidate PR.
Explicit owner approval is required for merging that PR, creating a release tag
and publishing a GitHub Release. CI success alone grants none of these actions.
Validate that the selected tag identifies the reviewed commit and package version.
Rerun qualification for that tag on all four AC03 hosts. Publish the exact smoked
archive bytes and their matching `SHA256SUMS` only after every gate passes.
Verify the live action against the published assets, including tamper rejection.

### AC20. External Quickstart and public command contract

Retain a brief English README placeholder throughout Stages 0 through 2.
Review the externally drafted Quickstart in Stage 3. Exercise its local and CI
examples against the published CLI and action on a clean project.
The full command surface below is staged. Stage 0 advertises its actual skeleton.

```text
keelume init [--in-repo | --governance-dir DIR]
keelume status [--governance-dir DIR] [--as-of DATE] [--format text|json|markdown]
keelume impact BASE HEAD [--governance-dir DIR] [--format text|json|markdown]
keelume check [--base REF] [--head REF|WORKTREE] [--wp ID]... [--run] [--evidence SPEC]...
              [--as-of DATE] [--governance-dir DIR] [--require-signed-decisions]
              [--report-dir DIR] [--format text|json|markdown]
keelume diff BASE.json HEAD.json [--format markdown|json]
keelume decide amend|withdraw|exception|approve|release --target ID --by ACTOR
               --reason TEXT [--expires DATE] [--governance-dir DIR]
keelume review --wp ID --by ACTOR --requirement-coverage pass|fail
               --verification-sufficiency pass|fail [--notes TEXT] [--governance-dir DIR]
keelume spike start|note|adopt|drop ID [...]
keelume hotfix start|check ID --from-tag TAG [...]
keelume release-check --candidate REF [--run] [--evidence SPEC]... [--require-signed-decisions]
                      [--as-of DATE] [--governance-dir DIR] [--format text|json|markdown]
keelume hook install|status|uninstall [--governance-dir DIR] [--run-checks]
keelume doctor
```

Dates are ISO calendar dates (`YYYY-MM-DD`). Reserve the twelve command names
above. New adopters must be able to reach their first check with one invariant.
