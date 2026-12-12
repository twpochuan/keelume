# Keelume v2 roadmap

People should be free to change direction without losing commitments they still care about. A new contributor
should be able to find the remaining work and the authority for a change without reading the previous conversation.

## Delivery

- Slice 1 established the local commitment gate, status and governance root.
- Slice 2 added native evidence, repeatable runs, receipts and authorization checks.
- Slice 3 connected requirements to work, scope, reviews, decisions and outstanding issues.
- Slice 4 shows what `check` compared and makes known violations visible alongside missing evidence in
  text and Markdown. JSON v1, verdicts, exit codes and receipt rules stay the same.

## What a pass means

A pass covers selected obligations. Keep required native CI for the full suite. A selected pass with other failures
carries an `unlisted_failed_case` notice. Even a clean suite can miss a requirement or an entry point.

When a requirement changes, inspect `impact` and replace stale reviews. An independent reviewer traces the original
request to each affected entry point and inspects the actual assertions. Challenge the new tests with the previous
implementation where the expected behavior changed. If existing tests suffice, explain why. Keelume does not
interpret source code or infer that an assertion proves a sentence.

## What the handoff trial changed

With both a one-page decision log and Keelume, incoming agents distinguished a missing test from an authorized
cancellation. Keelume identified the missing obligation but reran 17 tests to collect two new results.
Routine edits now use local evidence and leave fresh checks to the PR advisory.

Two mistakes were easy to make. Comparing against HEAD missed a committed reduction in scope.
Using the intended base exposed the change. With missing evidence, both a clean edit and an unauthorized edit
returned INCOMPLETE. The findings distinguished them. Slice 4 makes these differences easier to see without
another command, record or test run.

Defer `diff`, hooks, spikes and hotfixes until real use shows where existing tools fall short.
Revisit release checks and signatures when assessing release readiness with the owner.
