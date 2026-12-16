# Keelume roadmap

Keep track of what must keep working as software changes. A returning maintainer or a new coding
agent should be able to answer four questions from Git and the verification results.

- Which behaviors did the project promise to protect?
- What protection changed between the agreed base and this candidate?
- Which required cases ran on this candidate, and which relied on earlier evidence?
- What failed, went missing, was waived or remains uncertain?

**Keep the extra work per change low as commitments accumulate.** Use the project's existing tools for
planning, task assignment and PR review. Ordinary fixes should add no records. Record a new lasting
behavior once, in an invariant. Reuse eligible evidence when its inputs still apply.

Test that goal with 1,000 independently specified behaviors whose failure would cause serious harm,
10,000 tests and 20 agents working in parallel. These numbers describe a workload to evaluate.
Measure the effort to find one missing case and to trace many gaps to one missing report.

`impact` compares commitments and verification definitions. Use native dependency information and
independent review to assess changes to product behavior. An unknown impact cannot justify skipping
required verification.

## What a pass means

A pass covers active invariants and the selected work. A waiver can satisfy an obligation without a run.
A passing case can depend on an earlier receipt. An unlisted failure can coexist with PASS and an
`unlisted_failed_case` notice. Keep the native job's final outcome. Even when every obligation has evidence,
a separate finding such as a stale review can prevent an overall pass.

Use the [contract](REQUIREMENTS.md) for this checkout and the
[release history](https://github.com/twpochuan/keelume/releases) for published binaries.
The v3.0.0 release and a later source build can both print `3.0.0`. Record the reviewed revision or
release artifact and check the command's help for supported options.

The v3.0.0 [schema 2 report](../CONTRIBUTING.md#migrating-check-reports-to-schema-2) identifies the
comparison, selected work, execution and inputs. Build this checkout for these additional options.

- [`check --coverage`](../CONTRIBUTING.md#which-cases-depended-on-history) links required cases to
  inputs. A case match alone cannot establish that the whole check passed.
- `status --compact --coverage` separates verified, waived and unresolved obligations. A zero total
  means there were no obligations to verify. Findings are separate.
- [`check --all-plans --wp ID`](../CONTRIBUTING.md#parallel-pull-requests) keeps shared requirements in
  scope while limiting path ownership to named work packages.
- [`check --explain-receipt PATH`](../CONTRIBUTING.md#compare-a-receipt-without-adding-evidence)
  compares one receipt without changing which inputs count.

Recheck older results when upgrading. Local exclusions can no longer hide Git-visible files under active
or explicitly named work packages (WPs). The checkout also detects changed submodule commits that Git
settings could hide. With a configured project and neither an active invariant nor an active Plan,
even successful historical work now leaves the project INCOMPLETE.

## Checking a change in this repository

[Native CI](../CONTRIBUTING.md#checks) checks the PR diff and the change from the target to the
event's merge candidate before skipping native work for prose. If the target moved a guide outside
the allowlist, editing its old name can trigger full CI. Uncertain comparisons take the full path.
Remove a guide from the allowlist if a skipped build or test starts reading it.

When verification runs, the [advisory](../CONTRIBUTING.md#parallel-pull-requests) summarizes the PR head.
It separates verified, waived and unresolved obligations and lists checks without usable results.
Use the [saved report](../CONTRIBUTING.md#which-cases-depended-on-history) to group missing cases by
check and trace a required case to its inputs. Keep the native job outcome, integration result and
completed work package review separate. Exercise two passing branches whose combination fails
and confirm the fix on the combined candidate.

## Next decisions

Prioritize evidence that can mislead a contributor even with green checks. Keep existing records
and their protections in force. Pause expansion of work management. Before retiring a feature,
show how to preserve its effective checks, open findings, decisions and closure history.
Release decisions stay with the owner.

1. **Measure the cost of keeping a promise.** Compare a prose edit, an ordinary fix and a cross-module
   change against the cheapest reliable native workflow. Count extra records, commands, producer starts,
   review work and information a new reader needs. Record the mistakes each approach catches.
   Try both a ready change and one that still needs review. Avoid an intermediate rerun when only the
   final candidate needs fresh evidence.
2. **Keep evidence portable.** Check whether another contributor can trace a report to the expected
   base, candidate, policy, date, job attempt, toolchain and original diagnostics. Try the wrong profile
   and a job that failed after writing a passing report. Simplify the handoff only if both still get caught.

Keep whole-tree receipt matching. A Markdown edit can change a compiled example or a contract read
through another file. Revisit reuse only with a reliable way to identify required inputs, a demonstrated
saving and controls that reject affected evidence. Revisit external input checks when a producer can
supply a small, reliable check for a reproducible mistake that native controls miss.

Keep the [size budget](../CONTRIBUTING.md#current-budget) under review. Estimate the next product change
and its maintenance cost before requesting more room. Preserve readable code, help and tests.
Automatic hooks, scheduling, a separate behavior model and signature infrastructure remain out of scope.

## Collaboration through Git and CI

Work locally and offline or use an ordinary Git branch, pull request and independent CI checkout.
Shared commitments travel in Git. A fresh checkout should be able to verify the candidate without
another contributor's private state or a coordination service.

Keep the original review base and PR head together. For integration, compare the actual target with
the combined candidate built from that target and head. Comparing an old head directly to a newer
target can make another contributor's changes look like reversions. When either side moves, confirm
the endpoints again. Git records the merge, native tests exercise the combination and the owner
controls integration. Two passing branches alone cannot establish the result.

Keep unrelated fixes possible while a feature is in progress. Use separate checkouts
and [explicit selection](../CONTRIBUTING.md#parallel-pull-requests). With `check --all-plans --wp ID`,
this checkout selects active Plans, the named WPs and their parent Plans. Other active WPs keep
their requirements in scope without being selected. Only named WPs grant paths and require
implementation review. A changed path covered by both a named WP and an omitted active WP gives
`unselected_overlap`. Keelume sees only the loaded records. It does not search other branches.

On the PR completing a WP, check the default selection and explicitly check the Plan and completed WP.
A default pass does not renew that review. If two branches used the same decision ID, preserve both
decisions and their references when resolving the conflict.

## Project commitments

People and agents choose how to implement and test a change. Changing what counts as success takes
separate authority. [Start with an invariant](../CONTRIBUTING.md#choosing-what-to-record).
For projects using Plans, work packages share the Plan's checks and declare scope and dependencies.

- **Coverage.** Each selected requirement needs one active or completed owner and positive and negative
  checks on every declared surface. A passing WP can coexist with an unassigned sibling requirement.
  Check the Plan before claiming coverage of the Plan.
- **Dependencies.** Keelume rejects missing dependencies and cycles. Each selected WP needs its direct
  dependencies marked done to pass. A done label alone says little about the evidence behind an earlier
  dependency. Contributors choose the order of independent work.
- **Behavior.** Name the observable result and the cases that exercise it. Two entries can name the same
  test. Use `impact` against the agreed baseline, keep decisions and waivers visible and refresh stale
  reviews. [Compare native policies and assertions](../CONTRIBUTING.md#did-the-protection-change)
  when a rule could disappear or a same-name test could lose its assertion.

## Tool independence

Projects remain free to add, replace and remove development tools.
Keep native checks and diagnostics for a simple test loop. Add a recorded promise when a future change
could silently drop an important case. For multi-job handoffs, consider
[report assignments](../CONTRIBUTING.md#verify-report-assignments) and the
[optional example](../examples/README.md) when the added checks justify the work.
Keep raw diagnostics private. A reviewer judges assertion quality. The project establishes authority.

Two adoption trials found that receipts could fill gaps in imported reports. `check --no-auto-receipts`
excludes automatic credit. An unmapped report from another build can still pass. A map checks the
candidate commit, check IDs, exact report bytes and number of occurrences against the producer's
assignments. Verify those assignments independently. Eligible receipts can cross commits with the same
product tree. None of these inputs alone proves who ran the job.

[Separate disposable files](../CONTRIBUTING.md#adding-a-tool) from changes that affect behavior or
verification. A clean tree can miss a required submodule's contents, an ignored input or a tool change.
An old success or failure can outlive those inputs. Check them in the producer and rerun when uncertain.

## What the handoff trial changed

With both a one-page decision log and Keelume, incoming agents distinguished a missing test from an authorized
cancellation. Keelume identified the missing obligation but reran 17 tests to collect two new results.
Routine edits can reuse eligible local evidence. The PR advisory requests fresh verification on its full
path. Inspect execution and input sources to see what actually ran. Compatible reports include case
detail. The advisory archive omits raw native reports.

Comparing against HEAD missed a committed reduction in scope. Using the intended base exposed the change.
With missing evidence, both a clean edit and an unauthorized edit returned INCOMPLETE. The findings
distinguished them. Text and Markdown now show the comparison and any violations together.
