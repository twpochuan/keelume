# Keelume roadmap

A maintainer should be able to change the implementation, switch agents or return months later and still
answer three questions. What did we promise? Who authorized a change? What evidence supports this version?

## Collaboration through Git and CI

Parallel work by people and coding agents is a core product requirement. A change must fit an ordinary
Git branch, a GitHub pull request and an independent CI checkout. A local project must also work offline.
Shared commitments travel in Git. No participant should need another agent's chat, private state or a
separate coordination service to verify a candidate.

Use this scenario to evaluate proposed changes to collaboration or evidence handling.

1. Two contributors start from the same policy, work in separate checkouts and open independent PRs.
   Each can verify its work without blocking the other or writing into the other's checkout.
2. Both PR heads pass. A required test for a shared invariant fails only when the changes meet.
   A fresh check of the combined candidate must expose that failure. Receipts for other trees
   cannot establish a pass.
3. After the fix, a fresh checkout can recover the commitments, verify the combined version and identify
   what still needs review. If two branches used the same decision ID, preserve both decisions and
   their references when resolving the conflict.
4. An unrelated fix should remain possible while a feature is underway. A completed WP's final scope
   and review must still be verifiable. Today this takes a
   [branch convention and an explicit check](../CONTRIBUTING.md#parallel-pull-requests).

Today Git reports file conflicts, CI runs the selected candidate and the owner controls integration.
Keelume checks the supplied versions and evidence. It cannot make a pair of green PRs safe to combine.

## Tool independence

Projects remain free to choose, introduce, replace and remove development tools. Keelume should work
with existing build systems, test frameworks, evidence producers and collaboration methods.

[Disposable outputs](../CONTRIBUTING.md#adding-a-tool) should be easy to separate from project changes.
Changes that affect product behavior, verification quality, shared policy or project commitments must
remain visible and reviewable.

Prefer Git and native tool capabilities. Add Keelume-specific configuration only when a demonstrated
integration need cannot be met reliably at lower cost.

If a project changed its IDE, test runner, coding agent or development process tomorrow, what extra
work would Keelume require? Which concrete mistake would that work prevent?

## Project commitments

People and agents choose how to build and test within the project's constraints. Changing what counts as
success takes separate authority. A stronger agent can still drop a requirement, weaken a test or rely on
the wrong result. The next person should be able to check the evidence and the decisions without the original chat.

Use an invariant for a lasting behavior. A Plan adds requirements that need owners. Work packages (WPs)
share the Plan's checks and declare scope and dependencies. Preserve these guarantees as the workflow evolves.

- **Coverage.** Each selected requirement needs one active or completed owner and positive and negative
  checks on every declared surface. A passing WP can coexist with an unassigned sibling requirement.
  Check the Plan before claiming coverage of the Plan.
- **Dependencies.** Keelume rejects missing dependencies and cycles. Each selected WP needs its direct
  dependencies marked done to pass. A done label alone says little about the evidence behind an earlier
  dependency. Contributors choose the order of independent work.
- **Behavior.** Name the observable result and the cases that exercise it. Keep scope changes, waivers and
  review findings visible against an agreed baseline. Reviewers judge whether the assertions still test the
  promise. Two entries can name the same test.

Prefer a rule that can independently catch a concrete mistake even from a highly capable agent.
Look for the least work that preserves that guarantee. Leave general coaching and test strategy to contributors.

Two adoption trials found that receipts can fill gaps in imported reports. In v3.0.0,
[`check --no-auto-receipts`](../CONTRIBUTING.md#independent-ci-verification) lets a contributor check
those reports on their own without rerunning tests. Default local reuse stays unchanged.

Both trials also found that a report for the wrong build could pass. A trusted producer can now
[record the expected assignments](../CONTRIBUTING.md#verify-report-assignments) once. At import,
Keelume checks the candidate commit, check IDs, exact report bytes and number of occurrences.
Keep native job outcomes and provenance with the map. Each independent matrix slot needs its own ID
or a separate comparison.

A fresh run, imports and receipts could produce identical schema 1 reports. In v3.0.0,
[check schema 2](../CONTRIBUTING.md#migrating-check-reports-to-schema-2) records the comparison,
selected work, execution outcomes and inputs cited by each obligation. It also explains why an explicit
receipt was rejected. Migrate readers of check reports before upgrading from v2.

In this checkout, [case coverage](../CONTRIBUTING.md#which-cases-depended-on-history) shows which
required cases matched which inputs. Compact coverage distinguishes evidence-backed passes, waived
obligations and unresolved work. Both views are opt-in. Neither establishes producer identity.

## Next decisions

These are proposals for owner review. The [current contract](REQUIREMENTS.md) describes this checkout.

1. **Test report handoffs.** Use a real change in a consuming project. Keep the native job and give
   another contributor its original outputs and the check report without the original conversation.
   Can they distinguish a new run, a mapped import and a receipt lookup? Can they identify which
   producer assignments still need independent verification?
2. **Measure avoidable work.** On the next documentation change, compare repeated verification with
   checking the final candidate once after native document checks. Count actual reruns, review work and
   mistakes caught. Keep whole-tree matching while evaluating the cost. Tests can read documentation.
3. **Measure handoff quality.** In a parallel trial, all eleven tests passed after a fix. Only the
   explicit check of the completed WP revealed a stale review. Keelume shows selected Plans and
   WPs in text and Markdown and warns about empty selections and unfinished prerequisites. Test whether
   a new contributor can identify the remaining work from both reports without another suite run.

Keep local use offline and CI optional. Defer automatic hooks, task scheduling, a separate behavior model,
path-based receipt reuse and signature infrastructure. Revisit them only with a demonstrated need.
Keep using existing tools for diffs, exploratory work and hotfixes until a concrete gap emerges.
Keep owner review over release decisions.

## What a pass means

A pass covers selected obligations. A valid waiver can satisfy an invariant without execution. An unlisted
failure can coexist with PASS and an `unlisted_failed_case` notice. Retain the full suite's own exit status.

When a requirement changes, inspect `impact` and replace stale reviews. An independent reviewer traces the
request to affected entry points and checks the assertions. When behavior changes, show why the checks
would catch the old behavior, even if existing tests suffice. Running them on the previous implementation
is one option. Keelume cannot infer that a passing test proves a sentence or authenticate a reviewer.

## What the handoff trial changed

With both a one-page decision log and Keelume, incoming agents distinguished a missing test from an authorized
cancellation. Keelume identified the missing obligation but reran 17 tests to collect two new results.
Routine edits now reuse local evidence. The PR advisory collects fresh evidence when full CI runs.

Comparing against HEAD missed a committed reduction in scope. Using the intended base exposed the change.
With missing evidence, both a clean edit and an unauthorized edit returned INCOMPLETE. The findings
distinguished them. Text and Markdown now show the comparison and any violations together.

For previous releases, see the [release history](https://github.com/twpochuan/keelume/releases).
