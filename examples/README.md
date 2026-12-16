# Optional handoff between CI jobs

For a local check, keep the test command's exit code and use its report directly.
With the [editor policy](../README.md#record-a-lasting-behavior) committed, run
`keelume check --base "$BASE" --head "$CANDIDATE" --evidence unit=unit.xml`.
Keelume compares committed policy only. Without a map, the report is unbound.

## Hand off one JUnit report

The editor must save offline and reject a conflicting overwrite. Hand the next agent the
results from the existing test run. Keep all native checks and owner review.

**Choose the commits.** Get two full SHAs from the review record. Use the accepted commit
that required **both** tests for `BASE`. Even an earlier configured ancestor can hide a
removal. Set `CANDIDATE` to the exact commit being tested. A PR head and its test merge can
differ. For [first adoption](../README.md#check-a-change), review the whole new list.

**Producer.** Set `REPORTS` to a fresh private directory outside the checkout. Export
`REPORTS` and `CANDIDATE`. In a clean checkout, verify `git rev-parse HEAD` matches
`CANDIDATE` before and after the run. Have the existing test command write `$REPORTS/unit.xml`
once. Keep its original exit code, command, relevant build settings, XML and diagnostics
private even on failure. Exclude secrets.

Confirm the command ran the tests. A listing can also produce XML. Name required cases by
exact `[classname, name]` pairs. `all = true` cannot detect an omitted case. Changing pytest's
`--rootdir` can change `classname`. Keep assertions enabled, including in imported modules.

After a successful test command, have the trusted producer hash the original bytes.
This Python example writes a [schema 1 map](../docs/REQUIREMENTS.md#evidence).

```python
import hashlib, json, os
from pathlib import Path

reports = Path(os.environ["REPORTS"])
digest = hashlib.sha256((reports / "unit.xml").read_bytes()).hexdigest()
entry = {"check_id": "unit", "raw_sha256": digest}
with (reports / "map.json").open("x", encoding="utf-8") as f:
    json.dump({"schema_version": 1, "commit_sha": os.environ["CANDIDATE"], "inputs": [entry]}, f)
```

Save the map and original XML read-only. Index the map by run, attempt, candidate and job ID
in a trusted store independent of the delivery.
The map binds the bytes and check to the commit. It cannot prove who ran the tests,
which environment they used or whether the job succeeded.

**Receiver.** Independently confirm the expected job, command and environment. Require both
the original test exit of zero and a successful final job after teardown and upload. A job
can hide a command failure, and a passing report can precede a failed step.

Get `BASE` and `CANDIDATE` from the review record and `MAP` from that job's protected index.
Never rebuild the map from the files you received. Set `XML` to the delivered report and
`OUT` to a fresh private directory. In a checkout with both commits, run this as its own
CI step in a separate shell. It saves the exit code and returns it to CI.

```sh
check_exit=0
keelume check --base "$BASE" --head "$CANDIDATE" --format json \
  --evidence "unit=$XML" --evidence-map "$MAP" > "$OUT/check.json" || check_exit=$?
printf '%s\n' "$check_exit" > "$OUT/check.exit"
exit "$check_exit"
```

On exit 3, inspect current stderr and discard the output. If the candidate dropped the check,
`keelume impact --base "$BASE" --head "$CANDIDATE"` can still show the removals.
Its exit 0 means only that the comparison ran.

On 0, 1 or 2 from `check`, compare the reported SHAs and project ID to the review record.
Only 0 indicates an overall PASS. Check failures even on 2 and inspect `unlisted_failures`
even on PASS.

For complementary shards, repeat `--evidence` and include every original in the producer
map. Verify their common run and attempt separately.

### Find the evidence for one intent

Run this optional jq query in a separate shell after a `check` exit of 0, 1 or 2. Set `OUT`
to the same directory. Set `id` to an `INV-.../intent` to see current cases, removals and
all matching inputs. Keep the original step result even if the query succeeds.

```sh
jq -sc --arg id 'INV-save/conflict' '
  if length == 1 and .[0].schema_version == 3 and (.[0].requirements | type) == "array"
  then .[0] else error("expected one schema 3 check report") end
  | . as $r
  | def chosen: select(.id == $id);
  {comparison, verdict, evidence_verdict, unlisted_failures,
   needs_review: .impact.needs_review,
   removed: [.impact.removed[] | chosen],
   current: [.requirements[] | chosen |
     .matches |= map(. + ($r.inputs[.input_index] | {source, raw_sha256}))]}
  | if .removed == [] and .current == []
    then . + {not_found: $id} else . end
' "$OUT/check.json"
```

- A missing match calls for checking the original reports, case identity and test selection.
  One missing shard can explain many gaps. Match digests to the producer's file list.
- Review `removed` against the Git diff with the owner, even when the remaining evidence
  passes. Inspect `impact.changed_statements` in the full report for changes to the promise.
- `not_found` means the ID matched neither list. Check the spelling and commits.
  A successful query says nothing about whether the requirement passed.

## Capture the original in each CrateLens job

Review the [native policy diff](../CONTRIBUTING.md#reviewing-protection), waivers, scope and
scenario coverage. CrateLens can pass after a rule disappears or narrows. Keelume's
`needs_review` covers changes to Keelume commitments only.

This [helper](handoff.py) targets the [CrateLens v0.1.3 driver](https://github.com/twpochuan/cratelens/blob/c4427d2ff30746b70d3243d6b3db4c80aa0ddec1/tests/stage1_self.py).
Its renderer loop and arguments differ from later drivers using `--report-dir`. Review the new
command and original files before adapting the example. Keep the exact command check.

Check [the committed files](../README.md#record-a-lasting-behavior) at both endpoints before
running the jobs. A project may ignore `.keelume/`. Commit only the intended public policy files.

Use a trusted copy of the helper. Start from a clean candidate checkout with controlled ignored
inputs and no inherited Git overrides. Unset `KEELUME_DIR`. Check submodule commits and inputs
separately. A clean status can miss ignored files and edits hidden by index flags. Use Python
`-B` throughout and keep assertions enabled in every interpreter used for native checks.

Give each job attempt fresh restricted directories outside the checkout for artifacts and diagnostics.
Keep raw reports, command lines, summaries, traces and indexes private by default.
The reviewed [command](handoff.py) runs the checkout's debug CrateLens for both dev and release.
For each profile, capture the product and a deliberate violation fixture. Preserve other native
controls and all existing assertions. The fixture must report a `manifest.forbid_patches` error
at line 1 of `Cargo.toml` with exit 1 and no checked SHA.

In the existing driver, capture the clean head before execution. Immediately save each renderer's
binary subprocess result, including failures, before interpreting it or starting another renderer.
Use `check=False, capture_output=True`, the protected run, attempt, numeric job ID, matrix name
and native target. Start a private `handoff_errors = []` once per job. For each product or control,
call this function inside the renderer loop.

```python
from examples.handoff import clean_head, record, save

before = clean_head(repo)
saved = {}

def capture(fmt, result):
    try:
        saved[fmt] = save(result, private, commit_sha=before, run_id=run_id, attempt=attempt,
                          job_id=job_id, name=name, host=host, profile=profile, cwd_role=role)
    except Exception as error:
        handoff_errors.append(error)
```

Keep the driver's separate `artifact/cratelens.json` output. Insert `release/` for that profile
and then `negative-controls/` for the fixture. Set `role` to `product` or `control`.
Append `record(saved["json"], repo, artifact)` to the protected index once per invocation,
collecting any error in the same list. This compares the delivered bytes with independent stdout.
Each capture retains both streams and invocation metadata even if parsing fails. Preserve native
failures. Stop the handoff on a launch failure or any `handoff_errors` after native verification.

## Issue a map after all jobs finish

Get the entire reviewed matrix, compiler release and commit, and final job records independently.
Normalize job IDs to positive integers. A workflow key can be shared by several matrix jobs.
Each record needs `run_id`, `attempt`, `commit_sha`, `job_id` and `conclusion`.
Use one run and attempt. Keep duplicate and unsuccessful records so they can be rejected.
Let `records` contain the protected index rows and `checks` the reviewed `[checks]` table,
with one `"cratelens-v2"` entry per job and profile, such as `linux_dev` and `linux_release`.

```python
from examples.handoff import issue, native_exits, require

jobs = {"linux": (11, "x86_64-unknown-linux-gnu"), "mac": (13, "aarch64-apple-darwin")}
key, mapping = issue(records, candidate=head, run_id=run_id, attempt=attempt, jobs=jobs,
                     compiler=[release, commit], checks=checks, exits=native_exits(native_jobs))
require(key not in protected_maps, "producer map already registered")
with (output / "map.json").open("xb") as stream:
    stream.write(mapping)
protected_maps[key] = output / "map.json"
```

Only passing products enter the schema 1 map. Each requires its matching control.
Here `protected_maps` represents an immutable index with one trusted writer and fresh output paths.
The key contains every `(run_id, attempt, head, job_id)` tuple in sorted order. Register once.
A mislabeled original or identical bytes from different jobs cannot be detected by a digest.

## Verify at the receiver

The optional `accept()` helper is stricter than the CLI. It expects one original per check,
so it rejects complementary shards. `native_exits()` reads final job conclusions only.
Verify the original command exits separately.

Pin the binary, project ID and two distinct full commit IDs independently. Distinguish the tested
merge from the PR head. Both commits must have a configuration. This example requires unchanged
commitments and no failed, skipped or errored tests. It rejects additions and self-comparisons,
even when the CLI returns PASS.

Obtain the protected index directly from the producer. Independently confirm each job's matrix
role and final conclusion, including teardown. A set of job IDs cannot detect swapped roles.
Use the reviewed verification tuples for `requirements`. Each contains the invariant and intent,
check ID, format and either a two-part case or `None` for `all = true`. Whole checks see only
the results actually supplied. Name any essential cases explicitly. Never derive expectations
from the delivered files, successful jobs alone or the current report.

```python
import subprocess
from examples.handoff import accept, check_jobs, native_exits, save

expected = [(run_id, attempt, head, job_id) for job_id, host in jobs.values()]
exits = native_exits(native_jobs)
trusted_map = protected_maps[check_jobs(expected, exits)]
args = [binary, "check", "--base", base, "--head", head, "--evidence-map", trusted_map, "--format", "json"]
for check, path in reports.items():
    args.extend(["--evidence", f"{check}={path}"])
result = subprocess.run(args, cwd=repo, capture_output=True)
save(result, private, cwd_role="receiver", run_id=run_id, attempt=attempt)
accept(result, protected_maps, expected_jobs=expected, exits=exits, base=base, head=head, project=project,
       requirements=[("INV-boundary/" + key, key, fmt, None) for key, fmt in checks.items()])
```

For the editor, adapt the [single-job test](../tests/test_handoff.py) with the protected
JUnit map, one job tuple and both reviewed case tuples. A successful sibling job or a
different retry cannot supply that result.
On exit 3 inspect current stderr and ignore saved reports. On 1 or 2 inspect the comparison and
evidence gaps. Only accept the current schema 3 output when all independent checks succeed.

## Run the example tests

From the repository root with Python 3.11+ and Git, run
`python3 -B -m unittest discover -s tests -p test_handoff.py` for the example tests.
Run `python3 -B tests/test_handoff.py "$CLI"` to exercise the compiled CLI on two Git commits.
The JUnit test includes two jobs that write identical passing XML but finish with different exits.
