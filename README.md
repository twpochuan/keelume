# Keelume

**Plans change. Commitments hold.**

[![Rust Core](https://img.shields.io/badge/core-Rust%20%28local%2C%20zero%20network%29-dea584.svg)](#how-its-built) [![Works with: Codex | Claude Code | Antigravity | your own harness](https://img.shields.io/badge/works%20with-Codex%20%7C%20Claude%20Code%20%7C%20Antigravity%20%7C%20your%20own%20harness-6f42c1.svg)](#how-its-built) [![Zero Telemetry](https://img.shields.io/badge/telemetry-none-2ea44f.svg)](#faq) [![Platform: macOS ARM64 · Linux planned](https://img.shields.io/badge/platform-macOS%20ARM64%20%E2%80%A2%20Linux%20planned-0969da.svg)](#status-and-limits) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Shipping v1 with a coding agent is fast. Changing v1 into v5 without quietly breaking what already works is where things fall apart.**

After a few sessions, context compactions, and requirement pivots:
- An old requirement disappears across small edits without anyone agreeing to drop it.
- An agent reports *"Done — all tests pass"* even though a required test was skipped or ran on an earlier commit.
- A "quick fix" modifies files outside the task, or builds on assumptions from a plan that already changed.
- Switching sessions, models, or harnesses leaves the next agent guessing what was actually approved and whether yesterday's interrupted save landed.

`AGENTS.md` and spec files are polite reminders — once the plan moves, the agent can still summarize them away.

**Git tracks what changed in your code. Keelume checks which approved commitments still hold when the plan changes.** It is a local, zero-network Rust CLI that keeps committed governance records in Git (`.keelume/`), recomputes what still applies after a plan revision, checks edit scope on governed writes and saves, and binds verification results to the exact submitted commit.

You talk to your agent; the agent operates Keelume's versioned CLI and JSON contract and brings you commitment changes and releases to approve. With no host plugins, hooks, or accounts, it works with **Codex**, **Claude Code**, **Antigravity**, or your own harness (any agent that can run Keelume locally and access the authorized workspace). A new operator reads the active commitments from the same authorized Project and acquires applicable write authority to continue, while session transfer and host orchestration stay external.

**When to skip it:** Do not use Keelume for throwaway v0 prototypes where speed matters more than preserving behavior. Turn it on once v1 has users or data you cannot break while iterating toward v2 and beyond — APIs, file formats, billing rules, migrations, or game save formats.

[Example](#when-the-plan-changes) · [What it checks](#what-keelume-checks-in-code) · [How it's built](#how-its-built) · [Comparison](#comparison-with-existing-tools) · [Get started](#get-started) · [Status and limits](#status-and-limits) · [FAQ](#faq)

---

## When the plan changes

Instead of relying on conversation memory, Keelume checks the repository record in local Rust and returns deterministic outcomes:

```text
plan impact  1 unchanged · 3 changed · 1 unknown · 2 no_qualified_predecessor
edit         workspace_edit_denied              outside allowed paths: billing/tax/report.py
evidence     R6 → AC2 → V2                      unsatisfied (required test skipped)
query op     original Save request              Exact (write already recorded)
release      Cutover (R7)                       blocked: work_package_not_currently_qualified
```

<sub>Illustrative summary showing outcomes from different operations in the scenario below; exact JSON fields and error shapes depend on each command contract.</sub>

### Illustrative walkthrough

Suppose your agents built SaaS billing under **Plan v1** across five WorkPackages (for a runnable terminal walkthrough on the actual distribution, see [Get started](#get-started)):
- **Ledger** (`R1`: every posting balances to the cent)
- **Seat billing** (`R2`: bill active seats monthly)
- **Usage API v1** (`R3`: stay backward compatible — depends on Seat billing)
- **Invoicing** (`R4`: match Ledger to the cent — depends on Ledger + Seat billing)
- **Tax report** (`R5`: follow finance's tax policy note — depends on Ledger)

Three weeks later, pricing moves to metered API calls. You tell your agent what changed (illustrative):

```text
> Switch pricing to metered API calls. Enterprise contracts keep seat
  pricing until renewal. Nobody gets billed twice during the switch.

Plan v2 drafted & independently reviewed. Exact diff vs approved Plan v1:
  changed  R2  "Each active seat is billed monthly"
               -> "Seats billed only on enterprise contracts until renewal"
  added    R6  Every billable API call is metered exactly once   (Metering)
  added    R7  No customer is billed twice for the same period   (Cutover)
  changed  Invoicing & Usage API v1 now depend on Metering, not Seat billing
Approve these commitment changes?

> Approved.

Plan v2 active — impact computed before code is edited:
  unchanged  Ledger        spec approval carries over; release still checks current acceptance & Evidence
  changed    Seat billing  R2 changed — must revise & re-verify
  changed    Invoicing     upstream input changed — R4 must pass again
  changed    Usage API v1  R3 still applies, backing data moved
  unknown    Tax report    binding tax policy note lacks a pinned version
  new*       Metering / Cutover  (*formal status: no_qualified_predecessor)
```

```mermaid
flowchart TD
    ledger["Ledger · R1\nunchanged (spec carries over)"]
    seats["Seat billing · R2\nchanged"]
    meter["Metering · R6\nnew (no_qualified_predecessor)"]
    inv["Invoicing · R4\nchanged"]
    api["Usage API v1 · R3\nchanged"]
    cut["Cutover · R7\nnew (no_qualified_predecessor)"]
    tax["Tax report · R5\nunknown (unpinned binding note)"]
    ledger --> inv
    ledger --> tax
    meter -->|"usage totals"| inv
    meter -->|"usage totals"| api
    seats --> cut
    meter --> cut
    classDef kept fill:#dcfce7,stroke:#16a34a,color:#14532d
    classDef moved fill:#fef3c7,stroke:#d97706,color:#78350f
    classDef added fill:#dbeafe,stroke:#2563eb,color:#1e3a8a
    classDef open fill:#f3f4f6,stroke:#6b7280,color:#111827,stroke-dasharray:5 3
    class ledger kept
    class seats,inv,api moved
    class meter,cut added
    class tax open
```

What this gives a project over multiple iterations:
- **Diffs always anchor to the last approved version.** Intermediate drafts cannot gradually erase `R2` across multiple revisions.
- **Concurrent worktrees stay isolated.** Disjoint WorkPackages (such as `Seat billing` and `Metering`) can run in separate Git worktrees on the same Project under independent, overlapping write leases; intersecting scopes are refused before writes apply.
- **Per-worktree local tool directories.** Local tools that require a repo-root directory (such as `.codegraph/`) can be configured privately per worktree via `workspace tool-directories`. Editing local tool files uses schema 2 `workspace edit` with an authorized named beneficiary, active Attempt lease and current `expected_tool_choice` — without widening product `allowed_paths` or committing personal tool files. Tool-generated outputs remain governed by OS permissions.
- **Session-independent recovery.** A fresh session re-orients with `status project` and `query active`. If a write reply (such as a `Save`) is lost mid-flight, pass the **complete original request** to `query operation` to inspect whether the write is `Exact`, `Conflict`, or `Missing` (plus any pending recovery indicators) — never generate a fresh `operation_id` and retry until the original outcome is known, since `Missing` at query time can still reflect an in-flight write.

---

## What Keelume checks in code

Lifecycle: `Plan` → `WorkPackage` (scope, behavior scenarios, AC, verifications) → `Attempt` (bounded lease) → `Submit` (fixed Git commit) → `Evidence` + independent review → acceptance → `Release` (human decision).

| Condition | Checked in code | Observed error / status |
|---|---|---|
| Unowned requirements or cyclic dependencies | Compiles the Plan into a coverage DAG before freeze/approval (responsibility-contract format/coverage issues are checked independently) | `coverage_failure` (e.g. compiler cause `dependency_cycle`) |
| Missing scenarios or underdeclared risk | Requires behavior scenarios linked to AC and verifications; derives risk floors (up to 4 review seats for high-risk WP specs) | `behavior_contract_incomplete` / `risk_underdeclared` |
| Unapproved commitment edits | Diffs every revision against the last approved baseline; commitment changes/removals (and Plan additions) plus releases cannot be delegated | Approval refused until human decision |
| Out-of-scope file edits | `keelume workspace edit` enforces active lease, exact match/hash and allowed scope before writing; Attempt path checks at Checkpoint, Save and Submit verify the cumulative Git diff | `workspace_edit_denied` (on `workspace edit`, with scope reason) / `path_outside_scope` (on Attempt path policy) |
| Mismatched base, skipped tests or failed runs | Checks Git/Attempt base preconditions (`stale_base`) and pre-run Evidence input bindings (`observation_mismatch`); records per-Verification obligation status when tests are skipped, fail, or HEAD moves during execution | `stale_base` / `observation_mismatch` / per-Verification `unsatisfied` or `unknown` |
| Repeated runner defects or duplicate full runs | Surfaces substantiated recurring runner refusals across Attempts and reusable completed full results from the managed runner on identical fixed candidate and inputs | Local recurring-work signal |
| Self-review or unresolved blocking findings | Excludes declared participants from reviewing; blocking Findings require accepted corrective work or an approved Plan change | Not ready / Refused |
| Private plans or changed excerpt recipients | Private Projects keep governance in a separate Git object store; governed material disclosure refuses missing purpose, changed recipients or broadened excerpts | `disclosure_pending` |
| Stale capsule context | Reads carrying an outdated execution capsule binding digest are refused instead of silently returning newer state | `execution_context_stale` |
| Unqualified Release | Read top-level Release `ready` first, then inspect per-WorkPackage `block_reasons[]` (qualification, acceptance, dependencies, Evidence), requirement checks, and release-wide `finding_release_allowed` and `issue_gate` — a Release can still be blocked even when every WorkPackage reports `ready` | Top-level `ready: false` + per-WP `block_reasons[]` (e.g. `work_package_not_currently_qualified`) / `finding_release_allowed` / `issue_gate` |

<sub>Code checks only what is declared. Whether a requirement is appropriate or a test assertion is strong remains the judgment of independent reviewers and the project owner.</sub>

---

## How it's built

The name comes from *keel* — the part of a boat that holds its line when changing course.

- **Single local binary, no network in core.** No daemon, no cloud service, no telemetry, no `tokio`, no SQLite, and no `libgit2`. Committed governance records live under `.keelume/` and are tracked in Git.
- **Host-neutral CLI and JSON contract.** Keelume does not install hooks into `~/.codex` or `~/.claude`, does not require host accounts, and does not bundle an agent orchestrator. For **Codex**, **Claude Code**, and **Antigravity**, the same portable binary and JSON contract are available from any terminal, IDE, or desktop app that can run Keelume in the authorized workspace. You choose which agent, model, reviewer or external tool (such as [Herdr Core](https://github.com/herdrdev/herdr-core)) runs each step. To protect a host's built-in editor, an external integration must call Keelume's authorization check and enforce its decision before writing.
- **Functional core / imperative shell.** Divided into six Rust crates with pure, zero-I/O decision logic in `keelume-engine`. Keelume is used to govern its own repository alongside a custom `rustc` architecture check.
- **Explicit `unknown` and unresolved outcomes.** When Keelume cannot verify a fact — such as an unpinned binding policy document or an unverified prerequisite — it reports `unknown` rather than treating it as a pass. Unconfirmed write outcomes stay unresolved and are inspected through the operation's recovery contract (for example, `query operation` returning `Exact`, `Conflict`, or `Missing`).

---

## Comparison with existing tools

| Tool | What it handles | What Keelume adds |
|---|---|---|
| **[Spec Kit](https://github.com/github/spec-kit), [OpenSpec](https://github.com/Fission-AI/OpenSpec), [Kiro](https://kiro.dev/docs/specs/)** | Authoring specs and tasks; tracking spec-text deltas (OpenSpec) or checking requirement conflicts (Kiro) | Code-enforced approval gates (owner + AC + scenarios + verification) and recomputing which earlier approvals and results still apply after a Plan changes |
| **`AGENTS.md` and skills** | Instructions the agent tries to follow | Deterministic refusals with error codes when scope, approvals or verification conditions are not met |
| **[Beads](https://github.com/gastownhall/beads) and [Entire](https://github.com/entireio/cli)** | Cross-session task tracking; linking agent transcripts to commits | Which approved commitment a commit fulfilled, who reviewed it, and whether it still qualifies after later plan changes |
| **CI and GitHub rulesets** | Merge-time checks and branch protection | Local per-task file scopes, pre-commit AC-to-verification binding, and commit-pinned evidence reconciliation |

Keelume does not import or sync external spec files; if you use both, choose which record is authoritative. If your plan rarely changes and fits comfortably in one person's head, specs and CI are usually enough.

---

## Get started

**Requirements:** Apple Silicon macOS (`aarch64-apple-darwin`), Git, plus Node.js 22+ and Python 3 for the verified local package lifecycle (or Rust 1.97.1 if building from source). Your **Codex**, **Claude Code**, **Antigravity**, or other agent client needs permission to run Keelume locally and access the target workspace.

Keelume installs into a private directory you choose outside any repository and makes no changes to host accounts or unrelated repos. For a complete standalone terminal walkthrough using a verified archive, see [CONTRIBUTING.md](CONTRIBUTING.md#run-a-private-project-from-the-archive).

### 1. Install a local edition and initialize a test repo

Prepare a scratch Git repository that **already has at least one commit** (initializing an empty `git init` repo with no commits fails with `unborn_head`). Open that target repository in **Codex**, **Claude Code**, **Antigravity**, or your own harness and paste:

```text
Read <full path to README.md in the Keelume release checkout> and follow
"Setup reference for agents": keep the Keelume release checkout, the installed
edition directory (outside any repo), and this target repository as three
separate absolute paths. Verify and install the local Keelume edition (or build
from source if no archive is provided; ask before installing Rust), confirm
`keelume --json --version`, verify this target repo already has a first commit,
and initialize `.keelume` if `status project` shows it is absent. Report the
edition path, version, and `status project` output. Do not approve anything on
my behalf.
```

### 2. Start from an existing repo (no history backfill required)

```text
Using Keelume at <edition path>, inspect this repo's current code and tests
read-only, then draft a first Plan starting from today's commit.
Change I want now: <one sentence>.
Commitments that must hold if the plan changes: <1–3 behaviors>.
Verification: <one runnable check>.
List likely impact and open questions, get an independent review, and ask me
to approve. Do not approve or select anything on my behalf.
```

### 3. Verify scope enforcement

Once an Attempt is active with a valid lease, choose an ordinary file clearly outside the WorkPackage's `allowed_paths`. Ask your agent to confirm the Attempt's lease is active and submit an otherwise-valid schema 1 `keelume workspace edit` that would change that file's content. Confirm that Keelume returns `workspace_edit_denied` with the out-of-scope reason **and** that the file's content stayed unchanged (an expired lease or wrong schema also fails, so check both the refusal reason and the file).

<details>
<summary><strong>Files created, Private Projects, local tool directories, and removal</strong></summary>

<br>

| Location | Contents | In Git? |
|---|---|---|
| `<edition_dir>/` (chosen outside any repo) | Verified `keelume` executable, paired `skills/keelume` guides, reference Evidence tools and install receipt (`package.json`) | No |
| `.keelume/` | Shared governance records: commitments, decisions, reviews, evidence results and shared reports (`.keelume/.runtime/` is excluded by `.keelume/.gitignore`) | Yes (see raw runs below) |
| `.keelume/materials/evidence/runs/` | Raw test outputs, intended to stay local. Not excluded by the default `.keelume/.gitignore` — check your project's Git ignore rules and staging area before committing so only intended shared records are included. Retained while active producers, unresolved operations or required readers need them. | Keep local (check ignore rules & staging) |
| `.keelume-local/` | Private captures and local work files | Keep private. Check the exact path with `git check-ignore -v -- <path>` and inspect staged files with `git diff --cached --name-only` before committing. |

- **Git portability and authority:** Git carries committed shared governance records under `.keelume/`. Cloning or pulling Git does **not** transfer an operator's active write lease or runtime authority; a new operator acquires applicable authority locally.
- **Public code, private governance:** `project privacy` stores `.keelume/` in a separate private Git repository with its own object store so only explicitly selected source files and named-recipient excerpts reach a public checkout. When committing governance changes, commit to the designated governance root so private governance records are not committed into a public source repository.
- **Per-worktree local tool directories:** `workspace tool-directories` records a worktree's private tool choice inside that physical worktree's Git admin directory, while the tool's own files live in the user-selected repo-root directory (such as `.codegraph/`). Writing tool config additionally requires an authorized named beneficiary, active Attempt lease, current `expected_tool_choice` and schema 2 `workspace edit` (ordinary product edits use schema 1). Tool-generated outputs remain governed by OS permissions, and product deliveries and other worktrees stay unaffected.
- **Cleaner PR diffs:** Adding `.keelume/** linguist-generated=true` to `.gitattributes` collapses `.keelume/` files in GitHub PR diffs without changing what is tracked.
- **Removal:** Run `prepare-local.mjs remove` to remove only files owned by that edition and empty owned directories (unrelated files stay untouched). Existing `.keelume/` governance records stay in your repository.

</details>

<details>
<summary><strong>Setup reference for agents (keelume/1)</strong></summary>

<br>

Use absolute paths. Keep **three distinct paths** straight:
- `RELEASE_CHECKOUT`: the clean checkout of the Keelume release tag (contains `tools/release/prepare-local.mjs`).
- `EDITION`: a private install directory outside any repository.
- `TARGET_REPO`: the Git repository you want Keelume to govern (must already have at least one commit).

Check outputs according to the tool being called:
- For **`tools/release/prepare-local.mjs`** (`install`, `check-install`, `remove`): the JSON receipt has **no `ok` field** — verify exit status `0`, the matching action receipt, and `installed: true` (for `install` / `check-install`) or `installed: false` (for `remove`).
- For **`keelume`** CLI commands: verify **both** process exit status and JSON `ok`, and retain complete outputs.
- Verified target: `aarch64-apple-darwin`. Do not initialize over legacy `.cpb` governance.
- Shell variables do not persist across separate tool calls; re-set `KEELUME_BIN` and `TARGET_REPO` in each call.

**1. Obtain the executable** — either install from a verified local release archive (see [CONTRIBUTING.md](CONTRIBUTING.md#run-a-private-project-from-the-archive)):

```sh
# Run from the clean checkout of the release tag ($RELEASE_CHECKOUT):
cd "$RELEASE_CHECKOUT"
node tools/release/prepare-local.mjs install "$TAG" "$ARCHIVE" "$ARCHIVE_SHA256" "$EDITION"
node tools/release/prepare-local.mjs check-install "$TAG" "$ARCHIVE" "$ARCHIVE_SHA256" "$EDITION"
KEELUME_BIN="$EDITION/keelume"
```

Or build from source outside the checkout with Rust 1.97.1:

```sh
cd "$RELEASE_CHECKOUT"
keelume_target="/absolute/path/outside-the-checkout/keelume-build"
CARGO_TARGET_DIR="$keelume_target" cargo +1.97.1 build --locked --release -p keelume-cli --bin keelume &&
  KEELUME_BIN="$keelume_target/release/keelume"
```

Verify the executable and read its paired `SKILL.md` (`$EDITION/resources/skills/keelume/SKILL.md` for installed editions, or `skills/keelume/SKILL.md` in source checkouts):

```sh
"$KEELUME_BIN" --json --version
"$KEELUME_BIN" --json help init project
```

**2. Initialize the target project once:**

First confirm `$TARGET_REPO` already has a first commit (`git -C "$TARGET_REPO" rev-parse --verify HEAD` exits `128` on an empty repo). Running `keelume init project` on a repository without a first commit fails with `unborn_head` (exit `5`). If `.keelume/` already exists, run `status project` first: if it succeeds, skip initialization; if it fails, inspect the existing governance state before taking action.

Follow the runnable initialization sequence in [CONTRIBUTING.md](CONTRIBUTING.md#run-a-private-project-from-the-archive) (which creates `init.json` exclusively once outside the repository, saves the complete CLI reply to a file, and points to interrupted recovery). For an ordinary single-checkout repository, pass `$TARGET_REPO` for both `--project-root` and `--implementation-root` (for separate governance roots or Private Projects, follow the paired `SKILL.md`). If an earlier `init.json` already exists after an interruption, do **not** overwrite it or generate a new `operation_id` — recover using that original request per the paired `SKILL.md` and [recovery guide](skills/keelume/references/recovery-and-handoff.md).

Commit `.keelume/` in the designated governance root (checking Git ignore rules and staging first so raw local outputs are not staged), verify with `status project`, and follow the paired `SKILL.md`. To remove an installed edition, run `node tools/release/prepare-local.mjs remove "$TAG" "$ARCHIVE" "$ARCHIVE_SHA256" "$EDITION"` from `$RELEASE_CHECKOUT`.

</details>

---

## Status and limits

### What works today

- Host-neutral `keelume/1` CLI and JSON core with verifiable portable archive install, check and removal (`prepare-local.mjs`).
- On Apple Silicon macOS, an engineering build read the acceptance records for two existing WorkPackages. In fresh worktrees at their accepted commits, it found each WorkPackage's recorded verification satisfied. To check support for **Codex**, **Claude Code**, and **Antigravity**, match your archive’s SHA-256 to the CLI verification results in the release notes. Check the tested versions and platforms, which governed operations each client completed, and where write protection applied.
- Starting from an existing Git repository without history backfill, plan-change impact classification, cross-Plan rule recovery, and named-recipient material disclosure gating (`disclosure_pending`).
- Multi-Project isolation, disjoint concurrent worktrees under overlapping leases, per-worktree local tool directories (`workspace tool-directories` and schema 2 `workspace edit`), Private Projects, lifecycle-managed cleanup of finished raw outputs, and recurring-work / reusable-verification signals for the managed runner.

### Current limits

- **Platform and distribution:** Verified on Apple Silicon macOS (`aarch64-apple-darwin`); Linux support is planned. The release notes list available prebuilt archives. Reference verification adapters currently cover Rust (`cargo-nextest`) and Python (`pytest`); other languages require an [adapter](tools/reference-evidence/README.md).
- **Single machine, solo-maintained:** Teammates can read `.keelume/` via Git, but merging concurrent governance changes across separate clones or machines is not yet supported. Currently in internal use and invited private trials; issues are welcome, unsolicited PRs are paused for now.
- **Not a security sandbox; cooperative identity:** Write checks apply to requests sent through `keelume workspace edit` and to cumulative Git diffs at `Checkpoint`, `Save` and `Submit` (pre-edit interception of a host's built-in editor is the responsibility of any external integration). Verification commands run unsandboxed. Actor and reviewer identifiers are cooperative labels that prevent accidental self-review, not cryptographic authentication.
- **Known overhead and unmeasured external ROI:** End-to-end operation latency and `.keelume/` snapshot growth on long histories are known bottlenecks. Net time, token or defect savings on external repositories have not yet been measured.

If your platform, test runner or workflow is not covered yet, [open an issue](../../issues) with your setup and use case.

---

## FAQ

**Won't this slow down early iteration like Waterfall?**
Do not use Keelume on throwaway v0 prototypes. Enable it once v1 has users or data where breaking existing behavior costs more than checking it. For work that still needs rapid trial-and-error (UI polish, prompt tuning, game feel), keep exploratory spikes outside governed worktrees until you are ready to commit a change.

**Can an agent approve its own changes or weaken tests?**
Not for commitments or releases: changing or removing approved commitments (and Plan additions) plus releasing always require a human decision and cannot be delegated. Code verifies that required tests actually ran on the submitted commit without skips or failures; independent reviewers check whether the tests cover the requirement (weak assertions missed in review remain a real limit).

**Do I need a WorkPackage for small personal edits or local tool config?**
Your own editor is not blocked. For repo-root auxiliary tool directories (such as `.codegraph/`), configure the directory once per worktree with `workspace tool-directories` and authorize the beneficiary so agents can update local tool config via schema 2 `workspace edit` without expanding product `allowed_paths`. Free-form product spikes are best run outside governed worktrees.

**Does Keelume send code or transcripts over the network?**
No. Keelume's own core has no network client and sends no telemetry. Local `git` and your declared verification commands run as external processes; your agent client, declared verifications and any external tools retain their own network behavior.

**What is the practical overhead?**
Additional model calls for independent reviews (1 reviewer for ordinary specs, up to 4 for high-risk WP specs, plus release review), a verification manifest per submitted commit, human decisions on commitment changes and releases, per-operation wait time, and a `.keelume/` record that grows with revisions.

---

## Guides and license

Run `keelume --help` or `keelume --json --version` from any directory.

- [Keelume skill](skills/keelume/SKILL.md) · [Public workflow & CLI contracts](skills/keelume/references/governance-workflow.md) · [Recovery & handoff](skills/keelume/references/recovery-and-handoff.md) · [Engineering guidance](skills/keelume/references/engineering-guidance.md)
- [Reference verification adapters](tools/reference-evidence/README.md) · [Developing & packaging Keelume](CONTRIBUTING.md) · [Maintainer notes](AGENTS.md)

**License:** [Apache License 2.0](LICENSE) — created by [@twpochuan](https://github.com/twpochuan).
