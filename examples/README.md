# Optional handoff between CI jobs

For one local check, run your tests, keep their exit status and give Keelume the report directly.
With a committed `unit` check and the intended base and candidate already selected, run
`keelume check --base "$BASE" --head "$HEAD" --evidence unit=unit.xml`.
This compares committed files only. An import without a map is unbound.

Use [handoff.py](handoff.py) when someone else supplies the reports. A map ties bytes and check IDs
to a commit. It cannot identify the job, prove the environment or tell whether teardown succeeded.
Verify that the command ran the tests. A map can also match a test listing with no execution.
This example pairs the map with protected job records. Keep all native checks and owner review.

From the repository root with Python 3.11+ and Git, run
`python3 -B -m unittest discover -s tests -p test_handoff.py` for the example tests.
Run `python3 -B tests/test_handoff.py "$CLI"` to exercise the compiled CLI on two Git commits.
The JUnit test includes two jobs that write identical passing XML but finish with different exits.

## Capture the original in each CrateLens job

This example targets the [CrateLens v0.1.3 driver](https://github.com/twpochuan/cratelens/blob/c4427d2ff30746b70d3243d6b3db4c80aa0ddec1/tests/stage1_self.py).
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

Pin the binary, project ID and two distinct full commit IDs independently. Distinguish the tested
merge from the PR head. Both commits must have a configuration. This example expects unchanged
commitments, one original per check, and no failed, skipped or errored tests. It also rejects
additions and self-comparisons, even when the CLI returns PASS.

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

For a single JUnit job use its own protected map, one job tuple and a reviewed requirement such as
`[("INV-test/save", "unit", "junit", ["", "save"])]`. Keep the actual job identity together with
its integer final exit. A successful sibling job or a different retry cannot supply that result.
On exit 3 inspect current stderr and ignore saved reports. On 1 or 2 inspect the comparison and
evidence gaps. Only accept the current schema 3 output when all independent checks succeed.
