# Keelume v2 roadmap

People should be free to change direction without losing commitments they still care about. A new contributor
should be able to find the remaining work and the authority for a change without reading the previous conversation.

## Delivery

- Slice 1 established the local commitment gate, status and governance root.
- Slice 2 added native evidence, repeatable runs, receipts and authorization checks.
- Slice 3 connects each requirement to its work, scope, reviews, decisions and outstanding issues. Exercise a
  change through the compiled CLI, including a rejected closure and a successful repair. Stop for owner review.
- After Slice 3 merges, run the trial below before choosing the scope of Slice 4. The Slice 4 entries in
  [the requirements](REQUIREMENTS.md) and [the corpus](CORPUS.md) are candidates pending that decision.

## What a pass means

A pass covers selected obligations. Keep required native CI for the full suite. A selected pass with other failures
carries an `unlisted_failed_case` notice. Even a clean suite can miss a requirement or an entry point.

When a requirement changes, inspect `impact` and replace stale reviews. An independent reviewer traces the original
request to each affected entry point and inspects the actual assertions. Challenge the new tests with the previous
implementation where the expected behavior changed. If existing tests suffice, explain why. Keelume does not
interpret source code or infer that an assertion proves a sentence.

## Trial before Slice 4

Spend half a day to one day at most. Use one small project with two entry points and three consecutive real changes.
Compare Git, native tests and a one-page `DECISIONS.md` with Slice 3 and the same native tests. Hold the requested
outcome and quality bar constant.

Give a fresh agent two apparently similar states without chat history. Both can start with the same tests. One
still owes verification at the second entry point. In the other, an authorized decision cancelled that obligation.
Observe the first decision that must differ, follow the work to completion, then have another fresh agent recover
the outcome and remaining obligations from a clean checkout.

1. What did each approach let through or block incorrectly?
2. Did the incoming agents choose the right action and recover the outcome?
3. Was the extra work tolerable for the owner?
4. Would the owner choose Keelume for the next real project?

Record concrete examples and stop at the time limit. Use the results to retain, defer or drop proposed work,
including diff, release checks, signatures, hooks, spikes and hotfixes. Leave the scope decision with the owner.
