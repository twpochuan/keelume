# Keelume roadmap

**Keep the cost of an ordinary change low as the list of promises grows.**

A new contributor or coding agent should be able to answer four questions without reading
every earlier discussion. What behavior did we promise? Did this change reduce its protection?
Which required cases have evidence for this candidate? What failed or still needs verification?

## Direction of the development build

Keep one invariant per lasting behavior in Git. Ordinary maintenance needs no new records.
Compare commitments at two commits, then check the original reports from the project's own tools.
Keep the default output short when everything passes. Make each gap traceable in JSON.

The project already has ways to plan work, assign tasks, review a PR, record an issue and approve
a release. Those responsibilities stay there. Keelume has no task lifecycle, path permissions,
review seats, waiver system, decision sequence, test runner or historical receipt store.

This is a breaking change from v3. Read the [upgrade notes](../CONTRIBUTING.md#upgrading-an-existing-project).
The [last policy before the switch](https://github.com/twpochuan/keelume/tree/072d39bb48447ce8c84d326be95d9759ec590b8d/.keelume)
keeps the original commitments, decisions, withdrawals and reviews for historical inspection.
The deferred legacy closure question in
[ISS-001](https://github.com/twpochuan/keelume/blob/072d39bb48447ce8c84d326be95d9759ec590b8d/.keelume/issues/ISS-001.toml)
remains deferred. No old decision approves a new change.

## Where to measure value

- Compare a small native checklist with Keelume on a normal fix, a missing negative case and
  a change that weakens the promise. Measure setup work, records edited, native reruns and time
  to find the exact gap. Prefer the simpler workflow when it gives the same protection.
- Exercise a handoff across tools, commits and people. Include a successful report followed by
  a failed job, files from different attempts and a renamed test. Count the manual checks still
  needed to establish that the evidence belongs to the candidate.
- Try 1,000 independently specified behaviors, 10,000 tests and 20 contributors working in
  parallel. Measure time to identify one missing case and to trace many gaps to one missing report.
  Generated workloads measure CLI cost. Real changes are needed to estimate contributor effort.

## Limits on what we can infer

A test name can survive the loss of its assertion. An architecture report can pass after a rule
disappears. Review these changes in the native diff. Check the final job outcome independently.

A documentation edit can affect a build. A project's own build graph or cache may justify reusing
work. Keelume neither schedules a rerun nor decides that an old report applies. A change to a source
file alone does not tell Keelume which tests to select.

Improve formats, diagnostics and portability when a reproducible gap warrants the cost.
Keep the [command contract](REQUIREMENTS.md), [acceptance pairs](CORPUS.md) and the
[handoff example](../examples/README.md) aligned with the same single model.
