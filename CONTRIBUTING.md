# Contributing to Keelume

Keelume is a small command line tool that checks a change against a project's commitments, scope and verification evidence. [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) states what the binary must do and [docs/CORPUS.md](docs/CORPUS.md) lists the paired cases that accept it. Start from the requirement your change delivers.

Keep file names, code, fixtures, commit messages and pull requests in English. Use synthetic public examples in fixtures.

## Using Keelume on this repository

Start with the binary built from this checkout and the tracked [.keelume](.keelume/) records. These are advisory.
Keep the usual pull request, native CI and owner decision. No hook or extra required check is installed.
Clear any external root override before working here.

```sh
unset KEELUME_DIR
cargo build --locked
k=target/debug/keelume
"$k" status --compact
```

Compact status exits zero even with pending items. With this checkout's binary, add `--coverage` to
separate zero obligations, evidence-backed passes, waivers and unresolved work. Use full `status`
for deferred issues or a truncated list.
A fresh checkout usually lacks local evidence.

- For small edits within existing commitments, including routine CI maintenance, skip new records.
- For a bug fix, use the existing requirement and add a regression test where needed.
- For a new or revised commitment, read the relevant decisions and reviews, update or create a Plan
  and assign each requirement to a scoped WP. Keep the paired checks in the Plan.

These active Plans retain regression checks after their WPs finished. The completed WPs limit paths
only when selected.

| Plan | Completed WP | Coverage |
| --- | --- | --- |
| [PLAN-001](.keelume/plans/PLAN-001.toml) | [WP-001](.keelume/work/WP-001.toml) | Findings, status, comparison bases and receipt reuse |
| [PLAN-001](.keelume/plans/PLAN-001.toml) | [WP-withdrawal-target](.keelume/work/WP-withdrawal-target.toml) | Catch a new withdrawal paired with the wrong decision |
| [PLAN-002](.keelume/plans/PLAN-002.toml) | [WP-002](.keelume/work/WP-002.toml) | Comparison details and visible violations in reports |
| [PLAN-002](.keelume/plans/PLAN-002.toml) | [WP-report](.keelume/work/WP-report.toml) | Check report context, execution and evidence sources |
| [PLAN-002](.keelume/plans/PLAN-002.toml) | [WP-coverage](.keelume/work/WP-coverage.toml) | Required case sources and compact obligation counts |
| [PLAN-002](.keelume/plans/PLAN-002.toml) | [WP-report-sources](.keelume/work/WP-report-sources.toml) | Protect original evidence and native outputs from report writes |
| [PLAN-evidence](.keelume/plans/PLAN-evidence.toml) | [WP-no-auto-receipts](.keelume/work/WP-no-auto-receipts.toml) | Check explicit inputs without automatic receipts |
| [PLAN-evidence](.keelume/plans/PLAN-evidence.toml) | [WP-evidence-map](.keelume/work/WP-evidence-map.toml) | Check report assignments against a producer map |
| [PLAN-evidence](.keelume/plans/PLAN-evidence.toml) | [WP-receipt-comparison](.keelume/work/WP-receipt-comparison.toml) | Compare one receipt without adding evidence |
| [PLAN-evidence](.keelume/plans/PLAN-evidence.toml) | [WP-junit-disabled](.keelume/work/WP-junit-disabled.toml) | Treat disabled JUnit cases as unexecuted |
| [PLAN-evidence](.keelume/plans/PLAN-evidence.toml) | [WP-junit-identity](.keelume/work/WP-junit-identity.toml) | Keep JUnit case names independent of attribute order |
| [PLAN-scope](.keelume/plans/PLAN-scope.toml) | [WP-scope](.keelume/work/WP-scope.toml) | Show selected work, empty checks and unfinished prerequisites |
| [PLAN-scope](.keelume/plans/PLAN-scope.toml) | [WP-peer-visibility](.keelume/work/WP-peer-visibility.toml) | Keep active and named work visible and identify pinned receipt sources |
| [PLAN-scope](.keelume/plans/PLAN-scope.toml) | [WP-parallel](.keelume/work/WP-parallel.toml) | Check shared requirements while limiting path authority to named WPs |
| [PLAN-help](.keelume/plans/PLAN-help.toml) | [WP-help](.keelume/work/WP-help.toml) | Discover commands offline and run the printed examples |
| [PLAN-help](.keelume/plans/PLAN-help.toml) | [WP-tool-handoff](.keelume/work/WP-tool-handoff.toml) | Keep tool inputs visible and interpret saved results |
| [PLAN-help](.keelume/plans/PLAN-help.toml) | [WP-project-location](.keelume/work/WP-project-location.toml) | Locate project TOML errors without revealing values |

At handoff, identify which checks must remain in the default selection. Prefer an invariant for lasting
behavior. Before marking a Plan done, verify continued coverage of its commitments or record the owner's
decision to change them. Completing a WP alone leaves its Plan active.

Choose how to implement and test within the agreed constraints. Describe the observable behavior that
must survive the change and how the checks distinguish success from failure. If a promise or its proof
needs to change, surface that decision separately. Keep explicit project checks in force.

Use `decide` to record actual authority and reasons. New Plans and WPs need unscoped approval for the
version that reaches the PR head. Use `review` after an independent reader checks the assertions and
the committed candidate. Identify AI reviewers as such in the notes. Never represent an agent as the owner.
These records are unsigned. Review changes to the policy and its commands before running them.

**Each `review` replaces the entire seat.** Save the current record and compare any branch versions.
Have one reviewer consolidate the seat. For each open blocker, retain its status and severity or provide a
[supported closure](docs/REQUIREMENTS.md#reviews-and-issues). Preserve the finding ID, obligation
and optional `check` even across seats on the same target. A recorded closure can stand even when
resubmitting its receipt on a new tree would fail. After writing, reread the seat and inspect
the verdict and findings from `check`.

Keep the PR comparison. It can miss a blocker present only in an intermediate commit.
To trace a finding across seats, set `BASE` and `CANDIDATE` to the PR base and head SHAs
and `TARGET` to the Plan or WP ID. For in-repo records, run this from the repository root.

```sh
git log --full-history -m -p "$BASE..$CANDIDATE" \
  -- ".keelume/reviews/$TARGET/"
```

This shows only reachable commits in that range. It cannot prove a blocker never existed
or was properly closed. If you know the commit that recorded it, use
`"$k" check --base "$BLOCKER_COMMIT" --head "$CANDIDATE"` for diagnosis.
For [external governance](#external-governance), inspect its own history.
Keelume uses that checkout's HEAD and working files.

### Comparing a pull request

Use the PR's independently verified base and head SHAs for acceptance. Plain `check` compares
against HEAD and can miss a requirement removed in a commit. Use the work tree to include
the latest local attempt.

Use this local preview only to compare WORKTREE with the current `main`. Confirm that `origin`
is the intended target repository and avoid concurrent fetches that could overwrite `FETCH_HEAD`.

```sh
base=$(git fetch origin refs/heads/main &&
       git rev-parse --verify 'FETCH_HEAD^{commit}') &&
"$k" check --base "$base"
```

If `main` has advanced, changes your branch has yet to pick up can look like deletions.
For the PR commands below, set `base` to the actual PR base SHA.

If this checkout reports `keelume.toml: invalid TOML record near line N` (exit 3), inspect the
surrounding table for syntax and field errors. For example, a check cannot set `cwd`. The line
may come from the base revision and need not be the first error. Keelume omits the line when
the location is unclear and keeps the source text private.

Keep the [native checks](#checks). Read the verdict, findings, notices and gaps. If the only issue is
`no_evidence` because checks have not run for this tree, leave the local result as INCOMPLETE and let
the PR advisory collect evidence when it runs. Exit 2 can mean CONFLICT or INCOMPLETE. Missing evidence can leave the
verdict INCOMPLETE even with a VIOLATION such as `unauthorized_change`. Investigate failures and timeouts.

When requirements or checks change, run `"$k" impact "$base" HEAD` at the checked-out PR head.
One missing governance side makes impact unknown (exit 2). By default, `check` selects active Plans and WPs.
Explicit selectors replace that selection. For example, run `"$k" check --base "$base" --plan PLAN-001 --wp WP-001`
separately to revisit adoption. This leaves out the other Plans and applies WP-001's old scope and review.
Active invariants and global guards still apply.

`--plan` selects all its requirements and its active WPs. A WP selects the requirements it owns. Check the
whole Plan for unassigned work. Changed paths must fit the union of the selected WPs' `allowed_paths`
when any WPs are selected. Dependencies form a directed acyclic graph. Keelume checks that each selected
WP's immediate prerequisites are marked done. It does not recursively revalidate completed work.

For diagnosis or a new closure receipt, use `"$k" check --base "$base" --run` with cargo-nextest 0.9.152
and CrateLens v0.1.3 on PATH. Start from a clean candidate for receipts. A later `check --base "$base"`
reads them locally. With an in-repo policy and `--head "$CANDIDATE"`, Keelume combines imported reports
with eligible receipts in the candidate commit. For each check it executes, `--run` excludes automatic
receipt history. A required case missing from that run remains a gap.

When the [PR head needs verification](#checks), the **Keelume advisory** workflow builds the CLI from that
head and checks it against the PR base. The job can succeed even when the verdict is VIOLATION.
Read the summary and the `advisory-reports` artifact from that run. The job uses a fresh directory
and publishes the check reports together only if the saved JSON matches stdout, its comparison and
verdict match the PR commits and check exit, and the first two Markdown lines match that comparison
and verdict. An unavailable check can still leave `impact.json` alone.
A later lookup of the same commit can still see an older committed pass. Required CI separately
checks the merge candidate.

In the text and Markdown summaries, `evidence_inputs` counts distinct inputs across checks. A run with a
failing test contributes to `current_run` if it produced usable results. A timeout contributes no such input.
`imported_report` counts native reports. Receipts are grouped by whether their recorded commit matches
the candidate (HEAD for WORKTREE). When the reference is unavailable, `unknown_commit_receipt`
counts receipts separately and appears only when nonzero.
The CLI prints `counts: null` when there are no measured results,
including when all obligations are waived and no inputs count. The GitHub advisory summary displays
`No measured results` in that case.

Case totals count results across those inputs. A report with one passing test and a receipt with that
test and one other pass contribute three results for two tests. Read each obligation for gaps.

### Which cases depended on history?

Build this checkout for `--coverage`. The v3.0.0 release lacks this flag. Without it both commands
keep their existing output. For a check, include the flag when collecting evidence. A later lookup
can have a different set of inputs.

```sh
"$k" check --base "$base" --coverage --format json
"$k" status --compact --coverage
```

In each obligation, look up `cases[].matches[].input_index` in the same report's `inputs`.
A case with two matches has two sources, even if both outcomes are `pass`. A null outcome
means multiple results in one input. An empty list means no effective input matched the locator.
Read the case verdict alongside the matches. If a check appears in `execution.checks`, an import cannot
fill a gap in that run, even if the check never started. A blocked run schedules no checks. Its imports
can still support cases, but the blocking findings prevent an overall PASS.

Rows name declared locators and required IDs. Two locators can name the same test.
A bare check without required IDs contributes no case rows. A waived obligation has none either.
Read the [whole obligation](#inputs-cited-by-each-obligation) for its verdict, cited inputs
and `missing` entries. Compact `coverage` counts obligations.
Its `verified` includes eligible receipts, and `unresolved` excludes separate findings in `pending_count`.

**Start with the saved result.** Check the [original exit and comparison](#what-travels-with-a-handoff)
and the final status of the latest applicable native job. A lookup with `--head HEAD` can return an
earlier PASS even after a local failure. Disregard old files on exit 3. To see what happened, read the report
from that attempt. For a new judgment, check again with eligible receipts or verified native reports.
A run on edited product files can pass without leaving a receipt. Rerun the necessary checks when
inputs change or you cannot establish that the evidence applies.

<details>
<summary>Find a common gap and trace a case in the same report with jq</summary>

All three queries must read the same report. For a local run, replace `check.json` in every
example with that attempt's `keelume-report.json` path.
These optional queries help you read a [schema 2 report](#migrating-check-reports-to-schema-2).
Keep the original verdict, findings and native results. The queries do not decide acceptance.

**Which check needs attention?** Group gaps by check and reason. A single missing report can
leave thousands of entries. A conflict can have no gaps. An `unpaired_requirement` gap names
a requirement and surface, so its check is `null` here. One side can already have a passing check.

```sh
jq '
  if .schema_version != 2 or (.obligations | type) != "array" or
     any(.obligations[]; (.input_indices | type) != "array")
    then error("Expected a schema 2 check") else . end
  | {context: del(.obligations), total: (.obligations | length),
     waived: ([.obligations[] | select(.verdict == "PASS" and .input_indices == [])] | length),
     unresolved: ([.obligations[] | select(.verdict != "PASS")] | length),
     gaps: ([.obligations[] as $o | $o.missing[]
       | {check: (if .code == "unpaired_requirement" then null else .id | split(":")[0] end),
          code, obligation: $o.id, id}]
       | group_by(.check, .code)
       | map({check: .[0].check, code: .[0].code, entries: length,
              obligations: (map(.obligation) | unique | length),
              first: .[0].id, first_obligation: .[0].obligation}))}
' check.json
```

Subtract `waived` and `unresolved` from `total` to count verified obligations. If the total is zero,
check the policy and selection. Use `context` to compare the endpoints, tree and inputs behind
similar totals. Even an uncited input contributes to `context.counts`. jq still reads the full report.
Each group shows one example gap (`first`) and its `first_obligation`. Use that obligation ID
in the [obligation query](#inputs-cited-by-each-obligation) on the same report.

**Where did a result come from?** Use a report collected with `check --coverage`.
Replace `tests` with a check ID or a full declared locator such as `pytest:test_save_offline`.

```sh
jq -c --arg id 'tests' '
  if .schema_version != 2 or (.obligations | type) != "array" or
     any(.obligations[]; (.cases | type) != "array")
    then error("Expected a schema 2 check with case detail") else . end
  | . as $r | .obligations[] as $o | $o.cases[]
  | .matches |= map(. + {source: $r.inputs[.input_index].source})
  | select(if $id != "" then .id == $id or (.id | split(":")[0]) == $id
           else .verdict == "PASS" and (.matches | length) > 0 and
             all(.matches[]; .outcome == "pass" and
               (.source == "automatic_receipt" or .source == "explicit_receipt")) end)
  | {overall: $r.verdict, obligation: $o.id, state: $o.verdict, id, verdict, matches,
     witness_input_indices: ($o.witness_input_indices // [])}
' check.json
```

To list passing cases matched only by receipts, use `--arg id ''`. This can return many rows.
A declared name can match a suffix. Consult the native report for the actual test name.
Conflict witness indices belong to the whole obligation. Missing `cases` means detail is unavailable.
No rows can also mean there are no obligations, no case entries or no matching names.

</details>

### Migrating check reports to schema 2

**Breaking change in v3.0.0.** Update readers before upgrading from v2.1.0. Keelume v3.0.0 writes only
schema 2 for `check --format json` and for `keelume-report.json` under `--report-dir`, even with text
or Markdown on stdout. Keep the exit status and read only files from this invocation. An input error
can leave an older report in place.

Require the integer `schema_version` 2 before reading the new fields. Keep a schema 1 reader for
archived v2 reports. The formats of `status`, `impact`, governance records and receipts are unchanged.
The `--evidence-map` input has its own schema 1. Existing policies keep their minimum version.
Running `init` on a new project with v3.0.0 sets `min_keelume_version` to `3.0.0`.

- Read `comparison.base_sha` and `head_sha` for the product commits. WORKTREE has a null `head_sha`.
  Its `receipt_reference_sha` can still identify HEAD. For external governance, `external_base_sha`
  identifies the policy checkout's base when available. Its working files can differ from that commit.
- Read `selection.mode` and `selection.targets` for the effective Plans and WPs. Active invariants
  still apply. OBSERVED has null `selection`.
- Check `execution.run` for `not_requested`, `unconfigured`, `blocked`, `no_checks` or `attempted`.
  Inspect `execution.checks` for each outcome. An attempt can fail to start the process.
  A `not_run` result can also mean the process produced no usable report. Retained results can include failures.
- Replace `evidence_method` with the cited inputs' `source`. A schema 1 `direct` could include a receipt.
  Schema 2 distinguishes `current_run`, `unbound_import`, `mapped_import`, `explicit_receipt` and
  `automatic_receipt`. For receipts, `receipt_relation` is `same_commit`, `other_commit` or `unknown`.
  Enabling automatic receipts alone says nothing about which inputs counted.

#### Inputs cited by each obligation

Replace each obligation's `evidence` digests with zero-based `input_indices` into this report's `inputs`.
Keep rows separate even when they share a digest. Only conflicting evidence adds `witness_input_indices`,
a subset of those indices. The `witnesses` list now holds exception decision chains only.

Use the same `check.json` as above, or the same local report path.
Leave `--arg wanted ''` empty to list all obligations, or use an exact ID such as
`--arg wanted 'INV-002/crates'`. Check that the requested row appears. A missing ID returns
`[]` and `jq -e` still exits 0. Use the original check verdict and exit for acceptance.

```sh
jq -e --arg wanted '' '
  if .schema_version != 2 then error("Expected Keelume check schema 2") else . end
  | .inputs as $rows
  | [.obligations[]
    | select($wanted == "" or .id == $wanted)
    | {
      id, verdict, missing,
      cited: [.input_indices[] as $i | {index: $i} + $rows[$i]],
      witness_input_indices: (.witness_input_indices // []),
      witnesses, overlap
    }]
' check.json
```

Match witness indices to `index` in the same report. Indices can differ across reports.
Citations cover all effective inputs for the listed checks, including inputs with gaps.
To establish coverage without automatic history, [verify the reports alone](#independent-ci-verification).

### Parallel pull requests

People and agents can work from the same committed policy in separate branches and checkouts. Give
each PR its own base, head and verification results. Keep shared requirements, decisions and reviews in
Git so a fresh checkout can recover the work. Local attempt markers and ignored receipts stay local.
Choose descriptive IDs such as `INV-csv-quotes`, `PLAN-csv`, `WP-csv-cli` and `ISS-csv-export`.

**Keep feature-specific active WPs off main.** If the only active WP allows `src/a`, an unrelated
change to `src/b` triggers `out_of_scope` and stops `--run` before any test starts. For work spanning PRs,
use a shared feature branch or agree on the scope of each independently deliverable change.

Mark a WP done only when its work is complete. For a WP already in the base, raise its revision
and obtain the owner's `amend` for the change. A new WP needs approval for its final version.
Refresh the implementation review. The default selection skips a done WP's own path and review checks.
Its unfinished prerequisites can still produce notices. Select the WP explicitly to enforce its direct dependencies.

**On the PR that completes a WP**, keep the default check and also check the same base and candidate
with the Plan and WP together, for example `--plan PLAN-csv --wp WP-csv-cli`. Include any other WPs
needed to cover the PR. The Plan alone omits the done WP. The WP alone omits the Plan review.
Both checks can use the same eligible evidence. Later unrelated PRs need no such extra check.

Keep both exits and reports. Read `selection` to verify which Plans and WPs were included.
Active invariants still apply. A completed WP can own a checked requirement while its own
implementation review is outside the selection.
A zero pending count in `status --compact` describes the default judgment only.

Read `empty_selection` as zero obligations, even if the verdict is PASS. For `unfinished_prerequisite`
on `WP-B -> WP-C`, inspect the status of C before claiming the chain is complete. Select B separately to
check its direct dependencies. Explicit selection replaces the default. When WPs are selected,
their allowed paths form a union.

**For work beside other active WPs**, this checkout also supports a narrower choice of path owners.
Keelume selects Plans and WPs from the governance records loaded for
this check. It does not inspect other branches for additional work
packages. Check the agreed product base and the governance records
before treating a passing result as an integration decision.

```sh
keelume check --base "$BASE" --head "$CANDIDATE" --all-plans --wp WP-csv-cli --coverage
```

Use a configured project and name at least one WP. Repeat `--wp` for additional owners. Omit `--plan`.
The `all_plans` notice marks this explicit selection. It includes every active Plan and the parents
of the named WPs, even done Plans. Check their reviews and all their requirements. Each omitted
active WP keeps its own requirements, even under a done or withdrawn parent. That alone adds
no parent review or sibling requirements. Read `obligations` alongside `selection.targets`.

Only named WPs grant paths and need implementation reviews. An open issue on a named WP or an
unfinished direct dependency prevents PASS. Active invariants, issues on checked invariants, Plans
and requirements, global guards and blocking findings still apply. See `omitted_active_wp` for each skipped WP.
Overlapping declarations alone require no extra review. A changed path shared with an omitted active WP
gives `unselected_overlap` (exit 2). A run can still collect evidence. Name the other WP and review
the shared edit. A withdrawn WP or parent prevents that selection (exit 3). Reconcile ownership
and the records first, or follow the applicable full check process. An edit outside the named WPs
still gives `out_of_scope` and blocks execution, even alongside an overlap.

When verification runs, the advisory checks the default selection on the PR head. Native PR CI tests
the proposed merge. If the target branch advances, compare the actual commits again.
Keelume compares two endpoints directly. Pairing a newer base with an old head
can make another PR's changes look like reversions. Update the branch or check a clean merge candidate
against the intended base. Verify the combined result even when both heads passed separately.

Read the PR head verdict alongside its findings and notices. The advisory counts a passing
obligation with evidence as verified, including eligible receipts. A passing obligation with no
cited inputs counts as waived. All other obligations are unresolved, including conflicts.
Findings count separately.
An attempted run can leave no usable result for a check. A retained result can include failures.
Check the native job outcome even on PASS. An `unlisted_failed_case` notice names the check
to inspect. Several failures can share one notice.

When the PR binary lists `[--coverage]` in `check --help`, the advisory requests
[case coverage](#which-cases-depended-on-history) in the same run. Case detail counts required
references. The same test can appear more than once. With no obligations, detail is inapplicable.
Older reports without `cases` show unavailable detail. Empty lists contribute zero references.
A bare check can fail even when every named case passes. In `check.json` from the
`advisory-reports` artifact, inspect the gaps and follow each
`obligations[].cases[].matches[].input_index` into that report's `inputs`.
For a bare check, use the [obligation query](#inputs-cited-by-each-obligation)
on the same file to follow `input_indices` and read `missing`.
The artifact excludes raw JUnit and architecture output.

Independent branches can allocate the same decision ID or update the same review seat. Resolve the
conflict against the accepted history. Keep the accepted decision. Trace *every* reference to the
colliding ID, including withdrawals that Git merged automatically, exception `decision` fields and
invalidation `resolution_ref` fields. Reissue only authorized changes with `decide` under free IDs.
Preserve any withdrawal of the proposal and check the intended targets on the combined candidate.
With a governance base, this checkout flags `withdrawal_mismatch` if a new withdrawal names a decision
whose digest differs. It still withdraws that ID. Reissuing against the wrong target can produce
a matching digest, so compare the actual decisions with the original intent.
Reassess a conflicting review on the combined candidate.
Confirm the resulting obligations, reviews and findings before asking the owner to merge.

### Adding a tool

Keep settings, fixtures, source and other inputs visible. Ignore only disposable output. For example,
`/.example-tool/cache/` in the root `.gitignore` leaves `.example-tool/config.toml` visible. Ignoring the
whole tool directory can leave a passing receipt eligible while the next run fails on the hidden setting.
Even `--head HEAD --run --no-auto-receipts` runs in the checkout where the child can read ignored files.
Use a fresh checkout with controlled inputs for independent verification.

Check both contributors' worktrees before changing exclusions.
Inspect the matching patterns. Only the cache should be ignored.
At each worktree root, set `BASE` to the agreed commit. Use the diff to identify tracked paths
for inspection, including both sides of renames. Check status for visible untracked files.

```sh
git diff --ignore-submodules=none --no-renames --name-status "$BASE" --
git -c status.showUntrackedFiles=normal status --short --untracked-files=all --ignore-submodules=none
git rev-parse --path-format=absolute --git-path info/exclude
git check-ignore -v -- .example-tool/cache/state.db .example-tool/config.toml
```

By default, `git check-ignore` skips tracked paths. Add `--no-index` to inspect matching
rules for them. A pattern starting with `!` can re-include a path.

Linked worktrees share Git's `info/exclude` even though their attempt markers are separate. A separate
clone has its own exclude file. Keep private scratch outside the checkout. For shared output, review a
narrow `.gitignore` change with the project. The rule itself can be outside a WP's scope.

For this checkout alone, `ignore = ["scratch"]` in a top-level, untracked `.keelume-local.toml` filters
literal paths in Keelume's WORKTREE snapshot. Tracked and staged files still count. So do Git-visible
files under any active WP or a WP named with `--wp`, including a done WP. When checking one WP,
a file in another active WP outside the selected scope can block the run with `out_of_scope`.
Git can still hide untracked files even inside those paths. Add `/.keelume-local.toml` to the root
`.gitignore` before staging. `init` leaves it to you. A staged or tracked settings file gives exit 3
when judging or running in the worktree.

Before relying on a receipt or running a check, verify the tools and inputs it needs.
A clean parent checkout can hide an uninitialized submodule, even when its directory
is empty. Confirm that each required submodule is its own checkout at the commit
recorded by the candidate. Git commands in an uninitialized directory can report
the parent repository instead. Check the nested worktree and actual inputs, including
ignored files and changes hidden by index flags. Verify the tool and compiler versions
separately. Different versions can produce identical reports.

A local exclusion can hide an input under an unnamed done WP. Older builds could
also miss inputs under unselected active WPs. Receipts do not show which files a
check read. A stored pass or failure can outlive a change to those inputs or tools.
If they changed or their earlier state is unknown, correct any exclusions that hide
required inputs and use a clean checkout with controlled inputs.
Run `keelume check --base "$BASE" --run --no-auto-receipts` against the agreed base.
Keep the original selection flags. For each expected check, look for `retained` in
`execution.checks` and a `current_run` input with the same `check_id`.
Check the verdict and native results separately.
Use the fresh result. A local rerun leaves committed receipts unchanged and cannot establish what
ran on another host. An in-repo `check --head HEAD` without `--run` can still credit an older receipt
from that commit. Review affected closures separately.

| When a file appears | Effect on verification |
| --- | --- |
| A check adds or changes a visible product file | `tree_changed` voids the run. The leftover file can block the next run. |
| A check already has an `output` file | Keelume can remove it before execution only if Git ignores it and neither HEAD nor the index tracks it. Local Keelume ignore alone can give exit 3 on the second run. |
| `--report-dir` writes JSON and Markdown after judgment | Visible reports can affect the next check. Use a fresh, empty directory outside the product and policy trees per attempt. |

Even a blocked run or a check without `--run` can replace `keelume-report.json` and `keelume-report.md`.
Keep both paths separate from native outputs, supplied evidence, receipts and maps. Before a producer
reuses an output path, save the original file, exit status and diagnostics privately.
Use distinct outputs for checks whose originals you need. A later check in the same run
can replace an earlier output.

With a build from this checkout, `--report-dir` exits 3 if either report would replace an explicit
input, receipt, map or any declared native output. This also applies without `--run`. If Keelume cannot
locate a required path, try a shorter path or omit `--report-dir` and read stdout. A late refusal can
leave a command's effects and an invalidated attempt, with no new receipt or report.
Keep unrelated files and intermediate links out of the two report paths. A report replaces its final
link. Keelume checks the named source and its resolved file, but a chain through that link can break.

Keep Git's index, including any alternate `GIT_INDEX_FILE`, separate from outputs and governance files.
In this checkout, `check` protects the selected entry and its initial and current targets from its
scheduled outputs, attempt markers, reports, receipts and locks (exit 3 on conflict). Other commands
can still write governance files and locks there. For missing paths, names that differ only in case
or Unicode spelling can conflict even on a case-sensitive volume. Choose a distinct name and avoid
chains of links through output paths.

Reused process IDs can collide with staging files left by an interrupted run. For report collisions,
use a fresh report directory. Otherwise, verify that the staging entry is no longer in use before
moving it aside.

For `out_of_scope`, compare the path in `findings` with the combined `allowed_paths` of the WPs in
`selection.targets`. Both sides of a rename count. A `blocked` run started no checks. Separate unrelated
work or agree on a scope change. An edit inside scope can still cause `stale_review` even when tests run.
With no WP selected, a new visible file can still change the tree and invalidate receipt credit.

### Independent CI verification

For a project that needs independent verification, protect the workflow and pin a verified Keelume binary
outside the candidate checkout. Set `BASE` and `CANDIDATE` from the PR event, check out a clean PR head
and use the runner's trusted clock for the default UTC date. Review policy, commands and test changes independently.
Use repository permissions and owner review to establish authority. Keelume cannot authenticate a name in Git.
For an in-repo policy, clear any external root override. Checks inherit the environment. Run them
in isolation without secrets or release permissions.

```sh
unset KEELUME_DIR
out=$(mktemp -d) || exit 1
keelume check --base "$BASE" --head "$CANDIDATE" --run --report-dir "$out"
```

Save both commit IDs, the requested operation, the exit code and the reports even on failure. A preflight
violation can prevent execution. Check `execution.run` in [schema 2](#migrating-check-reports-to-schema-2).
Read findings and obligation gaps even on exit 2. Keep the full suite's own exit status.

To reuse existing reports with `--evidence CHECK=PATH`, verify two things before relying on them.

1. Before hashing, compare the actual job, commit, check definition, command, flags and configuration
   with the expected ones. For example, check CrateLens `--strict-waivers`, compiler host, target and
   profile separately. Withhold an assignment when required context is missing or mismatched.
   Eight labels for two profiles on four hosts cannot prove four-host execution from a local `--run`.
   For that matrix, import the actual jobs' reports.
2. Check coverage from those reports alone. By default, even an empty report can combine with a
   committed receipt. Keep the check-to-file mapping with the job. To identify the cases that
   matched history, request [case coverage](#which-cases-depended-on-history).

Use `--no-auto-receipts` to check imported reports on their own.
Supply all required check IDs together. For example, if the policy requires both `dev` and `release`,
passing either report alone leaves the other check incomplete.

```sh
keelume check --base "$BASE" --head "$CANDIDATE" --no-auto-receipts \
  --evidence dev=dev.json --evidence release=release.json
```

If the same check must pass on each host or profile, run a separate check for each matrix entry.
Within one entry, repeat `--evidence` for complementary reports from the same attempt.

```sh
keelume check --base "$BASE" --head "$CANDIDATE" --no-auto-receipts \
  --evidence unit=reports/Standard.xml --evidence unit=reports/Discount.xml
```

With `--run`, a check reads one configured output file or stdout. A job that wrote both XML files
and printed progress to stdout can show `not_run` if Keelume tried to read that progress as XML.
Check the native job and its files before running it again. The example above checks the files
without scheduling a run. These imports are unbound. For a handoff,
[verify the assignments](#verify-report-assignments) and retain the final native exit.
Even a mapped report can pass after a failed teardown. An unlisted JUnit `<error/>` can count
as skipped without a notice.

Keelume checks for ambiguous names within each report. Two tests named `test_retry` in one report
make `unit:test_retry` ambiguous. In separate shards, either test alone can satisfy that short name.
List both `unit:test_web::test_retry` and `unit:test_task::test_retry` to catch a missing case.
A bare `unit` check without `required_ids` cannot detect a missing shard.

For a reports-only check, omit `--run` and `--evidence receipt=PATH`. Both still supply evidence if
requested. Stored receipts still undergo validation and can support review closures. A waiver can
satisfy an invariant without execution. Check the expected case list and native suite status separately.

A native import lasts one invocation. It creates no receipt. An explicit receipt needs a matching product
tree, check ID, check definition and OS/architecture. A different commit alone is fine.
In schema 2, `rejected_receipts` lists the reasons a well-formed explicit receipt was ineligible.
Its `evidence_ordinal` counts all `--evidence` arguments from one, including native reports.
Automatic history and eligible duplicates do not appear in this list.

### Upgrading a JUnit check

Verify that each required case ran. CTest 4.3.4 can list a disabled case with `status="disabled"`,
omit `<skipped/>` and exit successfully. Keelume v3.0.0 can count that case as passed. A build from
this checkout treats that exact decoded value on the testcase's own unqualified `status` attribute
as skipped. A failure or error still takes precedence. If a pytest xunit1 test uses that attribute
for a business value, use another name or a property.

Use each testcase's own unqualified `name` and `classname` for its identity. Older builds can take
the first `x:name` or `x:classname` instead. This checkout ignores such prefixed attributes in either
order. A missing or empty `name` makes the report malformed. A missing or empty `classname` leaves
the name alone. This can change which cases match and even clear an ambiguity. Check both newly
passing and newly failing results. XML elements still match by local name, so inspect any mixed
dialects for elements such as `x:testcase`.

Avoid mixing reader versions. For example, one case with `x:name="refund" name="smoke"` can earn
credit for `refund` in an older receipt and `smoke` on a fresh import. Together they can satisfy both
requirements without warning, even with identical report bytes. An evidence map checks the commit,
assignments and hashes. It cannot establish that two tests ran.

For affected checks, keep the original reports, native job outcomes and reader and writer revisions.
Older receipts store interpreted IDs, outcomes and a digest. Upgrading cannot tell which old passes
were disabled or credited to the wrong case, including cases you only started requiring later.

- Check the originals or rerun with an updated reader and writer. If older readers remain in use,
  have the trusted producer omit prefixed identity attributes and emit `<skipped/>` for disabled cases.
  Keep those cases in the report and bind it to the job.
- To check a fresh batch, use `--no-auto-receipts` with verified reports and no explicit receipts.
  Supply all required checks. This leaves stored receipts and review closures in place. A run can
  still write receipts. If a write encounters the same receipt ID with different case IDs or outcomes,
  `receipt_mismatch` leaves the original receipt untouched. Keep uncertain receipts out of later decisions.
- Check new and existing `resolution_ref` entries against actual execution separately. If a closure
  lost its support, review the whole seat and preserve its other findings when reopening the item.
  If the original target or check can no longer be referenced, keep the history and ask the project
  owner to resolve the migration before relying on that closure.

### Compare a receipt without adding evidence

An older passing receipt supplied through `--evidence receipt=PATH` can fill a gap or turn a recent
failure into a conflict. To inspect it while keeping the current verdict, use a build from this checkout.
Set `EV` to the existing receipt or a trusted copy outside the checkout. A visible new copy in the
product tree can itself change the comparison. Choose the product commit you want to compare from as
`BASE` and the candidate as `CANDIDATE`. Omit `--head` to include local work.

```sh
"$k" check --base "$BASE" --head "$CANDIDATE" --explain-receipt "$EV" --format json
```

Read the ordinary verdict first. The final `receipt_comparison` shows which identity fields differ
from the candidate. A null `check_id` means the check is undeclared. The receipt declares the native
output digest `raw_sha256`. Compare it with a trusted original report. An empty `identity_mismatches`
cannot show that this unsigned receipt is authentic, latest, credited or passing. Check `inputs` for
credit. The same receipt can still count independently through automatic selection or explicit evidence.

`changes` counts paths only when the selected product base (default HEAD) matches the receipt's tree
after removing governance and local settings. Keelume never chooses a base from the receipt's commit.
A null value means the match or the counts could not be established. Check your base and look for
`hidden_index_entry` or `dirty_submodule`. Invalid UTF-8 paths can also prevent a count.
If `path_count` and `md_suffix_count` are both two, two changed paths end in lowercase `.md`.
Both sides of a rename count. Links and mode changes count too. A test can read a Markdown file.
The suffix alone cannot establish that the change leaves behavior unaffected.

Keep the agreed base and head for acceptance, even when `changes` is null.
Add `--explain-receipt` to the same static check, keeping its selection
and evidence arguments. A different base can hide changes.
Use any alternate comparison for diagnosis only.

Use `--explain-receipt` once per invocation in a configured project.
You can keep `--coverage`, `--no-auto-receipts` or a valid `--evidence-map` and its inputs.
Comparison contributes no evidence or review closure and changes no map assignment.
It requires stdout only and excludes `--run` and `--report-dir`.

### Named cases from a script

If a script prints only a final PASS, a receiver cannot tell which cases ran. The script can emit
JUnit XML during the same run, without a new test framework. Use an XML writer and a fresh path
outside the checkout for each run. Record a pass only after the case succeeds. If an assertion
stops the script, save the failure and completed cases when possible. Never generate passing rows
from the expected list or a green job.
For Python, [keep assertions enabled](examples/README.md#in-each-existing-job) in subprocesses
too. Both `-O` and `PYTHONOPTIMIZE` can disable `assert`.

```xml
<testsuite name="editor">
  <testcase classname="drafts" name="save"/>
  <testcase classname="drafts" name="offline"><failure/></testcase>
</testsuite>
```

Set the script's `command` and `format = "junit"` under `[checks.unit]` even for imports.
Require both `unit:drafts::save` and `unit:drafts::offline` on the invariant's surface.
Set `BASE` to the agreed commit and `REPORT` to the XML file from this run. Inspect that file alone with
`keelume check --base "$BASE" --no-auto-receipts --evidence "unit=$REPORT"`.

With only these cases required, the failure gives VIOLATION (1). Omitting the offline case gives
INCOMPLETE (2), even if the script exits 0. A skip (`<skipped/>`) or error (`<error/>`) also leaves
the case unverified. If `save` fails first and `offline` never runs, exit 2 can include both
`failed_case` and `missing_required_id`. This import cannot prove which commit ran. Keep the native
exit status, diagnostics and original XML for [handoff](#verify-report-assignments).

### Verify report assignments

A report from the test merge can pass every case while the PR head still fails. Use
`--evidence-map` to compare imports against a trusted producer's expected files.

**In the job that ran the tests**, save the native exit and original report bytes for each attempt,
including failures. Confirm the tested commit and checkout state before and after the run. Keep the
job context with the map so the receiver can verify the assignments and recover the original diagnosis.
Hash the exact bytes you validated.
For example, in a clean checkout tested at HEAD, a trusted job that just ran the `unit` check can
save this map. Set `OUTPUT` to a fresh, empty private directory outside the product and policy trees
for each attempt. Exclusive creation refuses an existing map or link. If generation fails, stop the
handoff and keep the original report.

```sh
python3 - "$REPORT" "$OUTPUT/map.json" <<'PY'
import hashlib, json, pathlib, subprocess, sys
commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
digest = hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest()
row = {"check_id": "unit", "raw_sha256": digest}
with open(sys.argv[2], "x", encoding="utf-8") as output:
    print(json.dumps({"schema_version": 1, "commit_sha": commit, "inputs": [row]}), file=output)
PY
```

**At handoff**, get the expected map from the trusted job and the candidate ID from the change under
review. Generating the map from the files you received would preserve any mix-up. Run the following in
the product checkout with a temporary directory outside the product and policy trees.

```sh
review=$(mktemp -d) || exit 1
keelume check --base "$BASE" --head "$CANDIDATE" --evidence-map "$OUTPUT/map.json" \
  --evidence "unit=$REPORT" --report-dir "$review"
```

Supply one row per native argument. Order may change. A wrong commit, swapped checks, missing file or
unexpected repetition exits 3 before writing reports. A matching delivery that omits a required case
still gives INCOMPLETE (2). The option excludes automatic receipt credit and rejects `--run`, explicit
receipts and WORKTREE. Keep the exact map and compare its raw SHA-256 with `evidence_map_sha256`
in the Markdown or schema 2 JSON report. Ignore stale reports after any input error.

For a matrix, confirm the expected jobs, check definitions, hosts, profiles and artifact sources before
combining their rows. Give independent slots distinct check IDs or verify them separately. Swapping two
inputs under the same ID preserves the set of pairs. Two jobs can also produce identical bytes.
The map cannot authenticate the producer, prove both jobs ran or identify an external policy revision.

The [optional handoff example](examples/README.md) checks native jobs, controls and mapped reports.

### External governance

An external policy has its own history. Keep the trusted governance base and candidate IDs alongside
the product pair. From the product checkout, use a separate, clean governance checkout at the intended
revision with only the expected records on disk, including ignored files.

```sh
keelume impact "$GOV_BASE" "$GOV_HEAD" --governance-dir "$GOV" --format json
keelume check --base "$BASE" --head "$CANDIDATE" --governance-dir "$GOV"
```

The first command classifies changes between two governance commits. Inspect the actual changes and
their authority separately. The second compares product commits, but reads governance from the external
checkout's own HEAD and working files. Match `comparison.external_base_sha` to the intended governance
HEAD and inspect any working changes. The check never inherits the first command's baseline. A policy
reduction already committed there can escape that comparison.

With `--head HEAD`, an in-repo check reads policy and automatic receipts from the product commit.
An external root supplies both from disk, including uncommitted policy edits and receipts. For example,
after a successful run with a new local receipt, a lookup at that commit can still lack evidence
in-repo and pass with the same receipt in an external root.

Use `--no-auto-receipts` to exclude automatic credit in either mode. Stored receipts still appear in
`governance_changes` when they differ from the governance base. An eligible receipt supplied with
`--evidence "receipt=$EV"` can still count. Check `inputs[].source` to see which evidence counted.

### What travels with a handoff

Commit the policy, commitments, decisions, independent reviews and unresolved or deferred issues with the
change. Keep local settings, locks and routine receipts (including failures) out of Git.
If a blocking resolution needs an EV, inspect it for privacy and stage just its referenced file with
`git add -f -- .keelume/evidence/EV-<id>.json` using the actual ID. Never edit a committed receipt.
A new closure needs matching tree, check and host evidence. Only the worktree remembers its latest attempt.
Repeat the check on the receiving host when fresh local proof is needed. A committed pass can predate a failure.
Two receipts can have the same ID and differ only in `commit_sha`. In a Git conflict, compare all
fields and keep the target branch's original receipt. Investigate any other difference before relying on it.

**Read the original invocation and exit first.** On exit 3 inspect stderr and disregard saved reports for
this attempt. An older PASS can survive an input error. Other errors can follow writes. On 1 or 2 inspect
both `findings` and `obligations[].missing`. On 0 distinguish PASS from OBSERVED. A later lookup without
`--run` shows `not_requested`. Omitting a commit `--head` selects WORKTREE.

Compare the original [schema 2 report](#migrating-check-reports-to-schema-2) with expectations from
the reviewer or trusted job. Keep the same endpoints, policy, selectors, date and evidence mode for replay.

| Question | What to verify |
| --- | --- |
| Which version and policy? | Match `comparison.base_sha`, `comparison.head_sha`, `tree_sha`, `trust_tier` and `policy_digest`. Distinguish PR head from test merge. Review `governance_changes` and the [separate external baseline](#external-governance). |
| Which commitments? | Compare `selection.mode`, `selection.targets` and the exact set of `obligations[].id`, including active invariants. Zero pending can mean no obligations or only waived ones. Pending includes findings. |
| On which date? | Check `as_of` against trusted UTC today for acceptance. Use the recorded date for historical replay. An exception valid through December 14 can leave a missing case on December 15 with identical inputs. |
| What ran and counted? | Check `execution.run`, `execution.checks` and `notices`. Follow each obligation's `input_indices` into this report's `inputs`. Compare `source`, `receipt_relation`, `raw_sha256` and `evidence_map_sha256` where applicable. Retain native exits. |

For an in-repo policy, check the commit itself. For example, after committing the README's draft
invariant, both commands should exit 0 in the checkout you intend to share.

```sh
git cat-file -e HEAD:.keelume/keelume.toml
git cat-file -e HEAD:.keelume/invariants/INV-drafts.toml
```

If either file exists only locally, run `git check-ignore -v --` followed by its untracked path to
look for an exclusion. A local check can read ignored policy files that a fresh clone never receives.
With both files committed, `no_evidence` can mean a local receipt did not travel with the commit.
With `--head HEAD`, in-repo automatic evidence comes from the commit even if a WORKTREE lookup
passes locally. For a supplied receipt, check `rejected_receipts` for reasons such as `tree_mismatch`.
Check-level citations may cover multiple cases. Use [case coverage](#which-cases-depended-on-history)
or the matching native reports to resolve overlaps.

Use the [checks](#checks) below to choose the verification report. When handing off a commitment,
include the base, head, relevant records, outstanding IDs and next decision. At the 90% budget warning,
link the CI step with per-file counts. Note concrete mistakes caught or avoidable work when observed.

## Checks

Use the short report only for a PR confined to the [prose allowlist](tools/ci_scope.py) once CI confirms
that scope. Summarize the change, verify examples, link policy checks and explain any remaining risk.

For every other PR, including code, specifications, tests, tooling, mixed or uncertain changes, give the
production and test line counts, production file count, four-host CI link and relevant CLI commands,
exit codes and output. Check the advisory comparison and findings when available. If the PR head
took the prose-only route, report that no advisory verdict was produced. The reporting rule is
independent of whether the change needs a new governance record.

For full verification, run these with the pinned Rust toolchain before opening a pull request.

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

For prose-only changes, run the policy checks and verify any changed examples locally.
The allowlist covers the README, contributor and agent guides, roadmap and existing Markdown templates.
Remove a file from the allowlist if a skipped build or test starts depending on it.

Both workflows compare the whole PR from its merge base. To skip native verification, CI also checks
that the checkout matches the event's merge commit with the expected base and head as parents, in order.
Both comparisons, including the change from base to merge, must contain only allowlisted paths and be
nonempty. For example, if the target renames the README to `contract.md` while the PR edits it, CI
tests the merge. The advisory can still skip the prose-only PR head and produce no evidence.

When native verification is skipped, the PR reports the required matrix names on Linux without
building binaries or archives. A push to `main` compares its previous and new tips and skips both
matrices for prose alone.
Specs, acceptance cases, mixed or unknown paths and unavailable comparisons get full CI.
Base changes, manual runs, release tags and pushes to `main` with `KEELUME_CANDIDATE_VERSION` set also get full CI.
A title or description edit runs the English job alone. After a base change, verify that the
`Recheck base` jobs passed. GitHub prefixes those job names and a later text edit can refresh the
English result independently.

The English job runs the English and budget checks and the Python unit tests once on Linux. In full CI, each of the four native hosts runs formatting, Clippy, the Rust tests, a release build and the privacy and dogfood scripts. CI packages a release archive on each host and runs the unpacked binary outside the checkout. It also runs [CrateLens](https://github.com/twpochuan/cratelens) v0.1.3 against `cratelens.toml`. To run it locally, install that release with the `rustc-dev` and `llvm-tools-preview` components of the pinned toolchain.

```sh
cratelens check --strict-waivers --scenario dev --scenario release
```

## Guardrails

Keep each pull request focused on one outcome that the owner can review. Product changes must reach a
working CLI command with end-to-end tests against the binary and focused unit tests. Leave library-only
changes out.

- **Reachability.** In all three crates, the CrateLens `cli-reachable-only` rule treats unreachable
  production items as errors. With `include_tests = false`, tests cannot keep an item alive.
  Implementations of external traits, including derives, count only on reachable types. Review fields
  and enum variants manually. Keep `publish = false` in every package.
  On each native host, CI checks the CrateLens report against the checkout, profiles, host and target.
  It requires the production reachability rule without waivers and a compiled `keelume::main` entry.
  Both `dev` and `release` must report the default Cargo feature selection, with no `--features`,
  `--all-features` or `--no-default-features`. This check covers only the configured options.
  Review any warning about additional inferred roots. On Linux x86_64, CI also checks Cargo metadata
  for private packages and a single product binary. Libraries must avoid `keelume`, which can duplicate
  the binary root, and `cli` and `corpus`, which carry integration test permissions. Integration tests
  may use all three names. Review new test permissions and target kinds beyond `bin`, `lib` and `test`.
  Recheck the resolved `last_os_error` path in both parser rules when upgrading Rust or CrateLens.
- **Specifications.** Describe only observable CLI behavior. Leave out domain stories and Rust signatures.
  Keep both files within 120 columns. Never compress unrelated requirements or acceptance cases to fit a limit.
  The guard reports total lines, entry counts and the longest entry for review. File totals have no cap.
  - In `docs/REQUIREMENTS.md`, allow 45 lines before the first requirement, including headings, and 15 lines
    per requirement such as `- RUN-03`.
  - In `docs/CORPUS.md`, allow 10 lines for the opening, 15 each for `## Fixture` and `## Heldout gate`
    including their headings, and 10 per case. Each fixed section ends before the next level-two heading
    or at file end. Case IDs inside it are references. Closing hashes and a trailing parenthetical note
    on a heading do not change the section name.
  - Start entries in column one with a dash, one or more spaces or tabs, and the ID. Follow the ID and
    optional colon with whitespace or the end of the line. Count `- P13` and `- P13b` separately.
    Count physical lines from the entry marker through the line before the next entry, level-two heading
    or end of file. Blank lines count.
- **Dogfood.** Full CI runs [the fixture](tests/fixtures/dogfood/) through the [CLI test](tests/test_dogfood.py)
  on each host. Hand-written TOML files stay within 35 lines and never repeat check lists. Keep the pinned
  `policy_digest` in sync with fixture changes. The Linux integration job uses a temporary external root,
  runs cargo-nextest and CrateLens through `check --run`, requires all obligations to pass with no failed
  cases, then verifies receipt reuse. Diagnostic reruns preserve existing output files.
- **Heldout projects.** The same job runs [three pinned projects](tests/heldout.py) with their test tools
  and CrateLens. Record upstream commits, commands, versions and report hashes before the three
  `check --evidence` calls in [the heldout gate](docs/CORPUS.md#heldout-gate). Keep the raw outputs intact.
- **Owner review.** Each PR needs owner approval to merge. Independent PRs can proceed in parallel.

### Current budget

`tools/check-budgets.py` limits production Rust to 6,000 lines across 55 files, enforces the direct
dependency allowlist and rejects product-domain vocabulary in the core. Only the owner may raise limits
or extend the allowlist.

A production code line is a line of a `.rs` file under `crates/` that is not blank and does not start with `//` once its indentation is removed, except in integration tests under `crates/<name>/tests/`, files whose first line is `#![cfg(test)]`, and top-level `#[cfg(test)] mod name { ... }` blocks as rustfmt lays them out. Block comments count as code, so write comments with `//`. The guard counts test code lines by the same rule and reports them separately.

Keep room for maintenance. Never compress code or delete comments to get under a cap.
Preserve required behavior, diagnostics and regression coverage. When removing code, explain which
responsibilities remain and where they are handled. Account for maintenance work moved to scripts or CI.
If a limit would make the implementation harder to read, test or maintain, present the simplest correct
implementation and request a scope or budget decision.

At the 90 percent warning (5,400 lines), report per-file counts to the owner. Unless the owner has
already authorized continuing within the cap, stop for a scope or budget decision.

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

## Reviewing a product change

Use the [roadmap](docs/ROADMAP.md) for the product boundary and findings from the handoff trial.
Check correctness, regression, practicality, simplicity, proportionality and maintainability.
Trace each judgment to one implementation in `keelume-core`.

For changes to shared judgment, verify that the affected commands follow the same rule.
In an isolated copy, invert one shared rule, rebuild the CLI and compare each affected command, report
and written record with the original. Include an unaffected control. Keep the mutation out of production.
Record the commands, outcomes and any limits in the PR.

### Did the protection change?

A test can keep its name after losing its assertion. An architecture check can pass after a rule
disappears. Keelume can still match the requested evidence in both cases.

Use the agreed review base and topic head for the first comparison. For the second, use the actual
target commit and the merge candidate built from that target and the reviewed head. Verify both pairs
against the review or build record. Recreate the candidate if either input changes.
Run both comparisons from the repository root.

```sh
git diff --ignore-submodules=none --no-renames --name-status -z "$BASE" "$HEAD" --
git diff --ignore-submodules=none --no-renames --name-status -z "$TARGET" "$MERGE" --
```

Read each status and path as separate NUL-delimited fields. A move to a new path shows
a deletion and an addition. An existing destination may appear modified or unchanged.
Inspect the patches for changed or removed rules, waivers, test registration, fixtures and assertions,
including both sides of moves. Comparing the topic head with the merge alone can hide the topic's edits.

For matching native environments and scenarios, compare the original CrateLens JSON reports for
each pair. For example, run `cratelens diff target.json merged.json --format markdown`. Read the
policy, waivers and scope section even if both reports say PASS. Exit zero means the diff completed.

For a changed assertion, try the candidate test against a known faulty implementation in an isolated
checkout. Confirm it fails for the expected behavior and passes on the fix. A build error does not
demonstrate that the assertion works. If the old defect passes, show the result to the independent
reviewer. Keep intentional changes to the commitment explicit for the owner.
