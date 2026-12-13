# Keelume v2 roadmap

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

## Next decisions

These are proposals for owner review. The [current contract](REQUIREMENTS.md) describes shipped behavior.

1. **Check a set of imported reports on its own.** Two adoption trials found that receipts can fill
   gaps in imports. Evaluate an option to exclude automatic receipt reuse when judging test coverage.
   A missing required case should then produce the usual gap and exit code without a second test run
   or a custom report parser. Preserve default local reuse, review evidence and JSON v1.
2. **Make the comparison reproducible.** Separately evaluate a compact machine report for the resolved
   product and governance baselines, selected work and whether execution was requested or blocked.
   Keep check IDs paired with report digests. Swapping two build profiles can leave JSON v1 unchanged.
   A trusted producer must still establish the candidate, host, profile and artifact origin.
3. **Explain avoidable work.** Start with a supplied receipt that no longer matches the tree, check or host.
   Explain why a WP restricts a path. Measure repeated executions, review changes and extra records against
   mistakes caught. Keep whole-tree matching even for documentation that a test might read.
4. **Test the limits of completion.** Suppose A depends on B, B is done and a prerequisite of B has
   reopened. Determine which downstream claims still hold and when another review is justified.
   Use existing requirements, checks and reviews before adding a record type or a scheduling rule.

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
