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
Stage 0 uses Git and GitHub Actions. Prepare the separate private repository for
Stage 1 handoff. Legacy Keelume governs Stages 1 and 2 there, with Plans, WPs,
independent four-seat review and verification receipts. Production builds, public
CI and release workflows run without this repository or a governance installation.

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
skeletons, a version-first wire decoder, and nonzero Rust unit tests in both pure crates.
Add a built-in implementation as a file of at most 450 lines, one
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

## Stage 1. Commitments, judgments and local operation

### AC04. Versioned governance records and portable writes (B05)

`init` accepts an in-repo `.keelume/` or a separate governance Git repository.
An explicit `--governance-dir` takes precedence over `KEELUME_DIR` and the project default.
Preserve existing data on retry. Read the project fence before evaluating or writing.
One invariant suffices to start. Use one file per entity with the following responsibilities.

| Record in governance root | Normative content |
| --- | --- |
| `keelume.toml` | Project identity, `schema_version`, `min_keelume_version`, `required_features`, surfaces and named `[checks.*]` definitions. |
| `invariants/INV-*.toml` | Revision, authority, beneficiaries, statement, status, surfaces, `[surface_checks]` and exceptions. |
| `plans/PLAN-*.toml` | Revision, goals, requirements with typed behaviors and surface checks, milestone exits and status. |
| `work/WP-*.toml` | Revision, Plan, owners, dependencies, in/out scope, allowed paths, behaviors, surfaces, acceptance criteria, risk and authors. |
| `issues/ISS-*.toml` | Revision, original and current responsibility, user origin, disposition, rationale and revisit conditions. |
| `decisions/DEC-*.toml` | Immutable actor, action, target revision and digest, reason, expiry or responsibility mapping where applicable. |
| `reviews/REV-<TARGET>-<SEAT>.toml` | One record per Plan or WP and named seat. Bind actor, target revision, two conclusions and their obligation digests, findings and carried notes. |
| `spikes/SPK-*.toml` | Isolated observations, active/adopted/dropped state and adoption reference. |
| `evidence/EV-*.json` | Immutable normalized receipt binding producer, obligations, policy, commit, product tree, execution tuple, source digests and results. |

Use two-phase version-first decoding. Enforce hard size and depth budgets of 4 MiB and
128 levels. Inspect `schema_version` before applying strict version-specific fields.
An unsupported version yields `unsupported_schema_version` (3), including when the
payload has fields unknown to this binary. Reject duplicate TOML/JSON keys, unknown
fields in a supported schema, duplicate IDs and dangling references. Enforce the
minimum binary version and required features for reads and writes (C08/C09).
Advance the wire version for schema changes and retain golden snapshots.

Mutable INV/PLAN/WP/ISS records have strictly increasing `revision: u64`. DEC, REV
and EV bindings identify `(entity_id, revision, content_digest)`. An A -> B -> A edit
advances revision and cannot resurrect an earlier approval (C06). Persist updates
under a dedicated untracked regular `.keelume.lock` file with bounded retry/backoff
on each host. Under lock, compare `expected_revision` and `expected_digest`.
Write a same-directory temporary file, call `sync_data()`, then atomically replace.
Create immutable records with `OpenOptions::create_new(true)`. An identical retry
succeeds idempotently. A different payload at that ID yields `OperationConflict` (3).
Partial or concurrent writes must preserve a complete, readable prior or new record.

### AC05. Zero-orphan Plan closure and actual WP scope (B01, B12)

Once a PLAN is active, trace each Requirement -> Behavior -> Surface -> AC -> Check
in both directions and each requirement, behavior and milestone exit to an active WP
or an explicit authorized deferral/withdrawal. Behaviors have `positive`, `negative`
or `boundary` kind. Every WP owns a requirement or declares an `integration_outcome`.
Each AC names its requirement IDs and has paired positive and negative checks. The
checks must detect both a removed entry point (C07) and an always-rejecting stub (#917).
An unowned requirement/behavior is INCOMPLETE. Dangling REQ/BEH references and cycles
in `depends_on` are CONFIG_ERROR. An unmet declared prerequisite is VIOLATION.

Require disjoint `in_scope` and `out_of_scope`. Overlap is CONFIG_ERROR.
`allowed_paths` bounds the actual touched paths including both sides of renames.
Check protected paths before allowed paths. Concurrent WPs may declare overlapping
ceilings. Flag actual file collisions during multi-WP and release checks.
Validate the objective `risk_tags` floor against touched paths and invariant classes
(authority, security_integrity, false_green, migration, packaging, runtime).
The project configuration maps objective `risk_tags` to a floor of 1, 2 or 4
independent review seats for a Plan or WP. Enforce the configured floor and seat
focuses for that target. A Maker cannot lower the floor by omitting an applicable tag.

### AC06. Persistent per-surface invariants, decisions and exceptions (B02)

A new Plan inherits every active project invariant, including omitted ones. Keep
distinct authority holders with identical thresholds independent (C02). Require a
non-empty inventory of surfaces with explicit per-surface `[surface_checks]`.
A global rule needs an explicit global surface/check. Bind each result to its
invariant, surface and obligation digest. A new beneficiary or surface opens its
own evidence gap. Retain fulfillment on unaffected obligations (C03, C12).

`decide` records a targeted authorized action, actor, reason, revision and digest.
Cross-check every exception with a live unrevoked exception DEC for the same target,
scope and dates. Apply inclusive `valid_from <= as_of <= expires_on`. Pin the actual
evaluation date. A missing date for a temporal judgment yields INCOMPLETE.
Before a future-effective rule starts, emit a non-blocking `upcoming` notice (C19).
After expiry, enforce the current parent rule. A weekend six-seat exception cannot
raise the weekday four-seat cap. Conflicting overlapping authorizations yield CONFLICT.
Evaluate evidence, exceptions and decisions at one governance revision and date.
Explicitly supersede or revoke older authority at that cut. Never combine parts of an
older broad authorization with a newer narrow one (C10, C16).

### AC07. Cold/warm handoff and obligation digest isolation (B07, B08)

`status` recovers active invariants, Plans/WPs, blockers, missing inputs, deferred
work, carried-review knowledge and active Spikes without chat history. Bounded
`status --compact --role maker|verifier|owner` includes `policy_digest`,
`pending_count`, `truncated`, `next`, role-specific `next_permitted` and blockers.

`requirement_digest(O)` is canonical SHA-256 over exactly `O.id`, `O.revision`,
`O.statement`, `O.beneficiaries`, `O.surfaces` and `active_exceptions_for(O)`.
`verification_digest(O)` covers exactly `O.id`, `O.surface_checks`,
`check_commands_for(O)` and `acceptance_criteria_for(O)`. Use the revision of the
normative obligation slice. Bumping its Plan container or changing a sibling/test
must not change that slice's revision or propagate a second-hop dependency.

| Impact classification | Effect |
| --- | --- |
| `unchanged` | Carry both conclusions, notes and findings. |
| `verification_only_changed` | Carry requirement coverage and reopen verification sufficiency. |
| `requirement_changed` | Reopen both conclusions. Strengthening (N => O only) invalidates old PASS for N. Weakening (O => N only) needs a matching human DEC even when old evidence implies the weaker requirement. |
| `removed` | Require a human DEC for removal and preserve pending findings. |
| `unknown` | Report INCOMPLETE when implication or identity cannot be established. |

Compute each change independently. No whole-Plan or whole-document hash, unrelated
reference, sibling scenario or check command can invalidate requirement coverage
in the Plan 35->38 regression. Frozen-baseline changes remain subject to AC10.

### AC08. Review independence, findings and human gates (B04, B09)

For each Plan or WP, `review --seat SEAT --by ACTOR` records that seat's judgment
in its own file. For example, independent architecture and verification reviewers
of WP-001 write `REV-WP-001-arch.toml` and `REV-WP-001-verification.toml`.
Concurrent writes to different seats preserve both records. Give each seat a
separate, focused review context for its assigned lens, such as correctness,
adversarial behavior, verification or architecture. Count distinct actors in
distinct required seats. One actor submitting under two seats earns no extra credit.
Require `Maker != Verifier` against recorded authors/implementers. Self-review
yields VIOLATION. Unknown identities, missing seats or stale conclusions block credit.

Each seat records its own `requirement_coverage` and `verification_sufficiency`
conclusions against the target revision and each reviewed obligation's lineage
and digests. Determine carry-forward per seat, obligation and conclusion using AC07.
A new pass in one seat cannot renew a stale judgment or clear a blocker in another.
Embed `[[findings]]` with id, severity (blocking/major/minor), obligation, status
(open/resolved/invalidated) and resolution reference. Carry open findings through
renames, removals and supersession, retaining the originating seat. Closing a blocker needs a verified fix and
independent re-review or explicit human invalidation. Green tests alone cannot close it.

An Issue's `origin_ref` and `user_origin` are immutable. Advance `current_binding`
only by explicit fine-grained DEC `rebinds = [{ from, to }]` between identified
responsibilities. Evaluate the current binding after forwarding. Raw `AC3` equality
and transitive closure over unrelated grouped entries (#820) confer no authority.
Dispositions are open, resolved, deferred, not_adopted and withdrawn. Deferred and
not_adopted require a reason and `revisit_conditions`. Deferred work resurfaces at
handoff. Withdrawn work is closed by authority. Preserve unresolved blockers and
human gates through the Issue/Decision lineage even across removed/re-added links
or rewritten Plans and WPs (C04). Forwarding alone leaves a blocker open.

### AC09. Candidate identity, paths and unified judgments (B03, B06, B13, B16)

Default local checks to `WORKTREE` including the index, unstaged edits and relevant
new product files. A dirty candidate defaults its base to HEAD. An explicit base
covers the cumulative change. Compute the product `tree_sha` in an isolated temporary
`GIT_INDEX_FILE`, preserving the actual index. Exclude configured in-repo governance.
Inspect tracked flags and unmerged stages with `git ls-files -v` and `git ls-files --unmerged`.
The shorthand `ls-files -v --unmerged` alone lists only unmerged paths. Reject
assume-unchanged, skip-worktree or unmerged entries as INCOMPLETE. Disable fsmonitor
(`-c core.fsmonitor=false`). Guard clean/smudge filters and resolve symlink/submodule
identity without silently hashing different bytes. A formal receipt or release check
requires a clean committed candidate. Dirty execution produces iteration reports only.

Apply component-boundary matching (`src` excludes `src-old`). Reject NUL, traversal,
absolute, drive, UNC and device prefixes in logical paths. Inspect lexical,
canonical-parent and target paths for escapes and aliases to protected directories.
Use pure-Rust NFC normalization and case folding to protect reserved names on every
host, including `.GIT`, `.Keelume` and decomposed spellings. Normalize the macOS
`/var` alias consistently. Untracked `.keelume-local.toml`/personal ignores and nested
ignore rules cannot mask tracked or staged files, declared deliverables or check
inputs. Ignore untracked `.DS_Store` and `Thumbs.db` noise.

Apply this single five-valued lattice at item, surface, invariant, WP, Plan and release
levels. Keep sibling obligations isolated, typed `missing[]` gaps and all confirmed
breaches. A CONFLICT retains both opposing witness chains and their exact `overlap`.
Set `evidence_method` to `none`, `direct` or `reused` from the actual evidence.
Use `null` and a reason for unmeasured values. Use zero only for measured zero.
Stage 1 aligns the unreleased v1 model and golden receipt/report examples to carry
`assertions: Option<u64>` in test results and an explicit reason identifying each
unmeasured metric. Preserve the difference between missing and measured-zero
assertions through decoding, rendering and round trips.

| Exit | Verdict | Examples |
| --- | --- | --- |
| 3 | CONFIG_ERROR | Unsupported or invalid schema/config, operation conflict, missing root, invalid arguments. |
| 2 | INCOMPLETE / CONFLICT | Missing/untrusted evidence or uncertain impact / contradictory witnesses or authority. Preserve each underlying verdict. |
| 1 | VIOLATION | Confirmed breach, failing required check, unmet dependency, unauthorized weakening, open blocker. |
| 0 | PASS | All required keyed obligations, surfaces, reviews and evidence hold. |

Unconfigured gating yields CONFIG_ERROR (3). An initialized project with zero active
commitments yields INCOMPLETE (2). Only explicit non-release `check --allow-unconfigured`
may label an unconfigured observation `OBSERVED` (0), outside the lattice. It never masks
configured failures. Release forbids this switch. Informational help/version/doctor
success describes the invocation only and grants no governance approval.
Use identical verdict semantics for text, canonical schema-1 JSON, Markdown and exit
codes. Pin trust tier, governance-file diffs, policy digest, real test counts,
`tree_sha` and commitment/scope changes before detailed findings.
Canonical JSON must be deterministic across hosts for the same facts.
Exercise privacy canaries through all supported formats, verdicts (including CONFLICT)
and failure paths on all four hosts as each report, diagnostic or writer ships.
Stage 1 requires the paired corpus, independent review and pure Rust property tests.

## Stage 2. Direct execution, evidence and integration

### AC10. Agent authority, commitment guard and trust tiers (B06, B08)

The Maker works inside WP scope. An independent Verifier runs checks and performs
review. The human authorizes `decide`, including approvals given in chat. Guard
`keelume.toml` `[checks.*]`, invariants, Plans, decisions, WP scope and frozen ACs.
Replacing a check command with a trivial success or widening path scope without the
matching DEC yields VIOLATION even if product tests pass. Show governance diffs first.
Report the effective trust tier as `advisory-in-repo`, `signed-decisions` or
`external-governance-dir`. An external root provides authority when host permissions
place it outside Maker writes. A writable path alone provides no stronger assurance.
Preserve decision signatures and policy identity across reuse. Unaffected obligation
evidence may carry after a policy change only after reconciling its exact bindings.

### AC11. Direct execution, bounded return and cleanup (B06)

Before spawning any declared check, apply A06 V6 preflight to schema, commitment
guard, protected paths and WP scope, dependencies and check definitions. Return the
applicable verdict on invalid preflight without running any command.
Execute the configured argument vector directly. Bind results to the pre/post product
`tree_sha` and `(check_id, command_digest, os, arch, tool_version)`. Recheck the
tree and policy bindings before sealing. Mid-run tree changes yield INCOMPLETE.
Capture real output with two concurrent bounded readers. Default to a 300s
wall-clock timeout and cap stdout and stderr separately at 4 MiB each.
Allow per-check overrides in `keelume.toml`. Reject a timeout above the 3600s
hard cap in preflight. Timeout, cancellation, signal interruption, truncated
output or incomplete capture yields INCOMPLETE. No stale output can replace this run.

The built-in safe-Rust runner supports foreground commands only. Background or
detached descendants are prohibited. On abort it kills and reaps its direct child
using safe standard process APIs. Default to one 5s post-abort budget for both
direct-child reaping and pipe draining, with a per-check override in `keelume.toml`. Its
authority does not extend to arbitrary process trees. If inherited pipes remain
open, a descendant's state is uncertain, or reaping cannot be confirmed in time,
return INCOMPLETE within the bound, with a safe diagnostic and no sealed receipt.
Never join reader threads indefinitely. Commands requiring descendant containment
must use a portable containment-capable adapter qualified on all four hosts.

### AC12. Keyed evidence, source integrity and independent observations (B06, B16)

Parse CrateLens JSON v2, JUnit XML (cargo-nextest, pytest, vitest), Go event streams
and schema-1 Keelume receipts. External producers use `--evidence receipt:<path>`
without recompiling. External consumers read one schema-1 `keelume-report` on stdout
and its exit code. Use exact raw-byte SHA-256 on each artifact (C15). Report external
originals as `available`, `substituted` or `unavailable`, retaining the observed digest
on substitution. Unobserved assertions or counts are null with a reason (C27).
A structural check can have inapplicable test counts. If policy requires positive
assertion counts, absent counts cannot satisfy that obligation.

Match exact per-surface `required_ids`, check identity, policy, product tree and
execution tuple. Credit a passing scheduled export only to that surface. Counts alone
cannot satisfy coverage. Reject skipped, zero-collected, xfail, setup/teardown errors
and empty Go packages as proof of pass. Execute Go with `-count=1`. Reject cached
markers, including `(cached)`, as INCOMPLETE. A confirmed required failure is VIOLATION.
Poison duplicate locators with `ambiguous_locator` (INCOMPLETE) and deduplicate
identical input files and run IDs before counting independent witnesses. Contradictory
trusted witnesses yield CONFLICT. Parsing establishes execution. Negative cases and
verification-sufficiency review establish the test's meaning.

### AC13. PR reuse, offline comparison and whole-inventory release (B10)

Bind producer `commit_sha`, product `tree_sha`, execution tuple and obligation digests.
A merge, squash or rebase with an identical applicable tree and bindings may reuse
evidence. Identify both commits and distinguish reuse from direct observation.
Wrong tree, environment or relevant policy invalidates affected evidence only.
`diff` compares two saved reports offline, including verdict, commitment, scope and gaps.
Malformed base input yields CONFIG_ERROR.

`release-check` requires a named `--integrator` and one shared clean candidate. Reconcile
all active invariants, active Plans/behaviors/WPs, dependencies, issues, findings,
surface checks and each target's configured review floor. Require current passing
conclusions from every required independent seat and reconcile their open findings.
Each distinct obligation needs evidence. Matching WPs may share an observation.
A fresh release reviewer must be independent of WP authors, implementers and
reviewers who issued passing WP judgments in any seat. Technical eligibility grants no
publication authority. With `--require-release-decision`, require a separate matching
human DEC with `action = "release"`. A subset of WPs cannot establish project readiness.

### AC14. Cumulative Git gates and warm-chat refresh (B08)

Install, inspect and uninstall portable pre-commit/pre-push hooks without erasing
unrelated hooks. `--run-checks` requests direct execution. Use a trusted base
across all intervening commits. Skipping a hook with `--no-verify` cannot skip the
cumulative pre-push, independent Verifier, host or CI check.
Wire bounded `status --compact` at both turn entry (`UserPromptSubmit`, also
`SessionStart`) and turn end (`Stop`/`TaskCompleted`). Refresh warm chats on each
prompt (C25). Completion consumes the check JSON/exit-code contract, requires
verified PASS, and blocks on 1, 2, 3 or an unconfigured observation.

### AC15. Authenticated decisions

With `--require-signed-decisions`, verify decision bytes, signer and authorized actor
using OpenSSH `ssh-keygen -Y verify` and trusted `allowed_signers`. Reject missing
or invalid signatures, altered payloads and untrusted signers. Unavailable verifier
or trust data yields a non-pass without downgrading the requested trust tier.

### AC16. Spikes, boundary changes and meaningful decisions (B14)

`spike start|note|adopt|drop` records isolated exploration. An active or dropped
Spike grants no release credit and waives no invariant. Adoption requires an explicit
INV/PLAN/WP commitment and DEC, then ordinary review and verification. Changes to
data access, auth, persistence or external contracts must fail closed at the boundary.
For ambiguous work require human disambiguation before execution. Present at least
two choices with genuinely distinct observable consequences (C17/C18/C20/C22).

### AC17. Hotfix lifecycle and rollback (B11)

`hotfix start` binds exact deployment tag ancestry and `rollback_ref`. `hotfix check`
enforces the active invariant floor except for explicit unexpired DEC exceptions.
`hotfix verify-merge-back --merged-into BRANCH` verifies the accepted commit or patch
is present on the development line and its current invariants hold there.

### AC18. Portable action, skill and real heldout gate (B15)

Ship a thin root composite `action.yml` using Python 3.9+. Verify archive SHA-256
before extraction and run the relocated binary on each native host without project
checkout or setup-python. Use `GITHUB_STEP_SUMMARY` with read-only access on forks.
Keep `skills/keelume/SKILL.md` <= 200 lines and cover the roles, trust, two hook
phases, Spike boundaries and human disambiguation in AC10, AC14 and AC16.
Qualify the semantic corpus plus >= 3 real uncustomized multi-ecosystem test outputs
in <= 3 Keelume CLI calls with zero bespoke glue scripts. Select from cargo-nextest
JUnit XML, pytest JUnit XML, `go test -json -count=1` and live CrateLens JSON v2.
Observe PASS on valid evidence, VIOLATION on an injected defect and INCOMPLETE on
missing, skipped or cached cases. Synthetic-only or positive-only runs do not qualify.
During Stage 2, compare advisory v2 shadow self-checks against authoritative legacy
judgments. Sample at least the final five consecutive Stage 2 product commits/PRs,
including a negative-control branch with an injected breach or missing required
check and a merge/squash case that reuses candidate evidence. Require 100% agreement
on PASS versus block, zero missed blocking breaches or gaps, zero panics and zero
privacy-canary leaks. Record private results for owner approval alongside four-host
packaging and real uncustomized multi-ecosystem heldout qualification.

## Stage 3. Governance cutover, release and public introduction

### AC19. Owner-authorized release promotion

Switch private governance to v2 only after Stage 2 passes the four-host, heldout
and AC18 shadow parity/stability gates and the owner explicitly approves cutover. Preserve
all Stage 1-2 private legacy receipts intact and verify a clean v2 self-hosting check.
After successful default-branch CI, automation may open a draft candidate PR.
Require explicit owner approval to merge it, create a tag and publish a release.
Verify the tag, version and reviewed commit. Qualify that revision on all four
hosts, then publish exactly the smoke-tested bytes plus the matching SHA256SUMS.
Verify the live action against real release assets, including tamper rejection.

### AC20. External Quickstart and the twelve-command contract

Keep the brief English README placeholder through Stage 2. In Stage 3 review the
externally drafted Quickstart and verify its examples on a clean local/CI project.
The public command families below are staged. Stage 0 ships help, version and doctor.

```text
keelume init [--in-repo | --governance-dir DIR]
keelume status [--compact] [--role maker|verifier|owner] [--governance-dir DIR]
               [--as-of DATE] [--format text|json|markdown]
keelume impact BASE HEAD [--governance-dir DIR] [--format text|json|markdown]
keelume check [--base REF] [--head REF|WORKTREE] [--wp ID]... [--plan ID] [--run]
              [--evidence SPEC]... [--allow-unconfigured] [--require-signed-decisions]
              [--as-of DATE] [--governance-dir DIR] [--report-dir DIR] [--format text|json|markdown]
keelume diff BASE.json HEAD.json [--format markdown|json]
keelume decide amend|withdraw|exception|approve|rebind|release --target ID --by ACTOR
               --reason TEXT [--expires DATE] [--rebind FROM=TO]... [--governance-dir DIR]
keelume review (--plan ID | --wp ID) --seat SEAT --by ACTOR --requirement-coverage pass|fail
               --verification-sufficiency pass|fail [--finding JSON]...
               [--notes TEXT] [--governance-dir DIR]
keelume spike start|note|adopt|drop ID [...]
keelume hotfix start|check|verify-merge-back ID --from-tag TAG [--rollback-ref REF]
               [--merged-into BRANCH] [...]
keelume release-check --candidate REF --integrator ACTOR [--run] [--evidence SPEC]...
                      [--require-signed-decisions] [--require-release-decision]
                      [--as-of DATE] [--governance-dir DIR] [--format text|json|markdown]
keelume hook install|status|uninstall [--governance-dir DIR] [--run-checks]
keelume doctor
```

Dates use `YYYY-MM-DD`.

## Anti-regression guardrails

| ID | Design restriction and acceptance consequence |
| --- | --- |
| G01 | Store independent records. Reject global Git chains, mutable head.json/pointer.json and append-only JSONL state ledgers. |
| G02 | Bind evidence to product tree and execution tuple as well as commit. Test reuse through a merge/squash/rebase. |
| G03 | Hash each requirement and verification slice independently. Whole-Plan hashing and sibling back-propagation fail the isolation fixtures. |
| G04 | Forward Issues only by explicit responsibility rebinding. Forbid raw-ID forwarding and grouped transitive closure. |
| G05 | Maintain one obligation/evidence/decision engine. Reject parallel ledgers, state models or duplicate verification subsystems. |
| G06 | Decode version first, bump changed wire schemas, keep golden snapshots and reject unsupported readers/writers. Forbid scattered lazy migrations. |
| G07 | Use deterministic pure Safe Rust with exhaustive unit, property and paired corpus tests. Exclude runtime Lean sidecars and opaque-byte VMs. |
| G08 | Keep generic core free from domain SQL, fixture/library constants and language-specific bytecode manipulation. Extend through adapters and receipts. |
| G09 | Keep twelve command families and fail fast within each. Exclude prepare/submit ceremonies, schema proliferation and large Python host wrappers. |
| G10 | Apply the AC09 lattice consistently. Reject unconfigured default exit zero, invented evidence methods/counts and green release observations. |
| G11 | Exclude unsafe, libc, POSIX-only syscalls, directory locks and F_FULLFSYNC amplification. Qualify on all four native hosts. |
| G12 | Run nonzero core and parser unit/property tests in CI. Avoid reverse-index caches until profiling justifies one. |
| G13 | Require paired positive/negative cases and real uncustomized multi-ecosystem qualification under the AC18 call budget. |
