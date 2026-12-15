# Hand off one set of native results

This optional [example](handoff.py) traces several reports to reviewed commitments.
For a single test loop the native exit and diagnostics may suffice. From this repository's root,
use Git and Python 3.11+ to run `python3 -B -m unittest discover -s tests -p test_handoff.py`.
To check compatibility with a compiled binary, run
`python3 -B tests/test_handoff.py "$CLI"`. This runs one mapped JUnit check.
Upgrade the calls to `record`, `issue` and `accept` together with the protected map index.

## In each existing job

Start with a clean checkout and controlled ignored inputs.
Start each job and the receiver without Git environment overrides from another checkout.
This example expects `target/debug/cratelens` (`cratelens.exe` on Windows) under the product
checkout for both profiles.
Verify that each required submodule is initialized at its recorded commit and check its worktree
and inputs separately. A clean root status can miss nested changes, ignored inputs and edits hidden
by index flags. Even `include_ignored=True` inspects only what that checkout reports.

Set `PYTHONDONTWRITEBYTECODE=1`
before the first Python invocation in each job, including earlier tests, the producer and receiver.
Alternatively use `-B` on every Python invocation. It cannot remove earlier caches.
Make the reviewed helper importable by each driver. A script using `assert` to check a fixture
can exit 0 without checking it under `PYTHONOPTIMIZE=1` or `python -O`. Remove these settings
for every such interpreter, including children, or fail at the script entry point with
`if not __debug__: raise SystemExit("Enable assertions")`. Keelume cannot detect a skipped assertion.

Get the run, attempt and numeric job IDs from protected job records. Normalize GitHub environment
strings and API numbers to consistent types at collection. Each job ID must be a positive integer.
GitHub's `GITHUB_JOB` is a workflow key shared by matrix entries. Allocate fresh restricted
directories outside the checkout for the native reports (`artifact`) and diagnostics (`private`)
of each job attempt. Keep stdout, stderr, arguments and indexes private by default. Check existing
artifact directories for stderr copies.

Before running the renderers, direct the Markdown summary and tracebacks to private storage.
Native assertions can include raw stdout and stderr. Report failures publicly with a short message
and preserve the nonzero exit status. Upload only explicitly reviewed files.

For each CrateLens profile (`dev`, `release`), index only the product and the deliberate violation
fixture. Leave the clean and incomplete fixtures alone. Use absolute paths. Keep the native
`destination` under `artifact`, adding `release/` for that profile and then `negative-controls/`
for the control. Keep the product's Markdown `summary` private and preserve driver bootstrap.

Start a private `handoff_errors = []` once per job. Pass missing metadata as `None`.
Add an optional `capture=None` parameter to the native `reports` function. Inside its renderer
loop, immediately after each binary `subprocess.run(..., capture_output=True)`, before writing
files or inspecting the exit, insert the following. Keep `check=False` so failures are saved too.

```python
if capture is not None:
    capture(fmt, run)
```

At the two calls that save reports, capture JSON, Markdown and SARIF as they finish. If a later
renderer fails to start, earlier results remain available privately. Index the saved JSON once.

```python
from examples.handoff import clean_head, record, save
import json

product = workspace == repo
before = clean_head(repo)
saved = {}

def capture(fmt, result):
    try:
        saved[fmt] = save(result, private, commit_sha=before, run_id=run_id, job_id=job_id, attempt=attempt,
                          name=name, host=host, profile=profile, cwd_role="product" if product else "control")
    except Exception as error:
        handoff_errors.append(error)

results = reports(workspace, profile, destination, summary if product else None,
                  bootstrap_driver=product, capture=capture)
try:
    row = record(saved["json"], repo, artifact)
    with (private / "index.jsonl").open("a", encoding="utf-8") as stream:
        print(json.dumps(row), file=stream)
except Exception as error:
    handoff_errors.append(error)

data = verify(results, "PASS" if product else "VIOLATION", 0 if product else 1)
```

Continue all original product and fixture assertions, including `confirm_violations` on the control.
Preserve any native failure. After all profiles and controls pass, check the whole job once
before publishing the handoff. A missing job ID leaves diagnostics and blocks handoff.
A provisional index can exist even if a later capture failed.

```python
if handoff_errors:
    raise SystemExit("Handoff capture failed")
```

Each successfully captured renderer has a private directory with
`stdout`, `stderr` and `invocation.json`, even for truncated JSON. For a valid row, `diagnostics`
names that directory. Match `raw_sha256` to the report at `path` and look up the rule and location
in `findings`. The control requires exit 1, a null checked commit and a `manifest.forbid_patches`
error at `Cargo.toml` line 1. A product violation remains a failure.

If a renderer cannot start, keep the launch error private and stop the handoff. Even with empty
`handoff_errors` and no `index.jsonl`, look for earlier `invocation.json` files by job, profile,
role and command. You can reuse existing private, immutable captures if each renderer's original
streams, arguments, exit and diagnostics stay bound to that job and attempt through later failures.
Keep the independent JSON capture for `record` to compare with the delivered file. Reading the same
mutable file twice would miss a replacement.

## At the trusted producer

Obtain each protected index separately. Let `indexes` map each job name to its `index.jsonl`
path. Set `jobs` from the reviewed matrix and trusted job IDs, for example
`{"linux": (11, "x86_64-unknown-linux-gnu"), "mac": (13, "aarch64-apple-darwin")}`.
Pin both compiler release and commit. Independently obtain the final `native_jobs` records for
these jobs, preserving duplicates. Include the tested commit, run, attempt, numeric ID and
conclusion after all native checks. `issue` rejects missing, duplicate, mismatched or failed jobs.
Use one complete matrix from one attempt. Never fill gaps in a partial retry with older successes.

Read `checks` from the reviewed policy. Each key such as `linux_dev` uses `format = "cratelens-v2"`
and the command `cratelens` plus the arguments in [flags](handoff.py). Use this policy for imports.
One local run cannot demonstrate four native hosts.

```python
from examples.handoff import issue, native_exits, require
import json

records = [json.loads(line) for name in jobs for line in indexes[name].read_bytes().splitlines()]
job_key, mapping = issue(
    records, candidate=tested_commit, run_id=run_id, attempt=attempt, jobs=jobs,
    compiler=[pinned_release, pinned_commit], checks=checks, exits=native_exits(native_jobs))
require(job_key not in protected_maps, "producer map already registered")
with (output / "map.json").open("xb") as stream:
    stream.write(mapping)
protected_maps[job_key] = output / "map.json"
```

Issue the map only after one passing product and one expected control per job and profile.
Only products enter the map. The key is the sorted tuple of all `(run_id, attempt, tested_commit,
job_id)` identities. Here `protected_maps` represents a protected index with one writer. Bind each
key once to an immutable original in a fresh output directory. Use an immutable artifact ID where
available. Concurrent writers need atomic insertion. Separate independent deliveries for the same
jobs into distinct trusted namespaces. Identical bytes cannot prove which job produced them or
detect a trusted producer's incorrect labels. Keep all native CI, installation and release checks.

## At the receiver

Obtain `protected_maps` independently from that producer. Select the applicable run and attempt
and rebuild `jobs` from the reviewed matrix and trusted job IDs, never from successful results
alone. Check each job ID against its matrix role. The producer checks this pairing against the
index. The receiver cannot detect a swap of roles from the same set of IDs alone.
Never derive the expected key or map from the delivery or fall back to a three-field key.
A smoke job can succeed while another job's XML and map give PASS in the very same attempt.
Get final native job results independently, including checks after JSON generation.
Keep one entry per job in `native_jobs`, retaining any duplicates. Only a successful final job
counts as zero. Let `reports` map each product check ID to its delivered JSON path. Give this
invocation its own restricted `private` directory outside the product and policy checkouts.
Pin the binary and expected product base, tested head (distinguish PR head from test merge),
tree, external policy HEAD, policy digest, checks and obligations from independent review.
This example uses an unchanged external policy with one invariant surface per check.
Use today's trusted UTC date for acceptance. For historical replay only, pass the original
UTC date to both `--as-of` and `utc_date`.

```python
from examples.handoff import accept, check_jobs, clean_head, native_exits, require, save
import subprocess

expected_jobs = [(run_id, attempt, head, job_id) for job_id, host in jobs.values()]
exits = native_exits(native_jobs)
job_key = check_jobs(expected_jobs, exits)
trusted_map = protected_maps[job_key]
require(clean_head(external, include_ignored=True) == policy_head, "unexpected policy checkout")
args = [binary, "check", "--base", base, "--head", head, "--governance-dir", external,
        "--evidence-map", trusted_map, "--format", "json"]
for key, path in reports.items():
    args.extend(["--evidence", f"{key}={path}"])
result = subprocess.run(args, cwd=repo, capture_output=True)
save(result, private, cwd_role="receiver", run_id=run_id, attempt=attempt)
require(clean_head(external, include_ignored=True) == policy_head, "policy checkout changed")
accept(result, protected_maps, expected_jobs=expected_jobs, exits=exits,
       base=base, head=head, tree=tree, policy=policy_digest, external_base=policy_head, date=utc_date,
       obligations={"INV-boundary/" + key: key for key in checks})
```

This receiver is stricter than Keelume. It rejects notices, governance changes and any failed
or skipped test, even when every required case passes.

Accept only when every step succeeds. On exit 3 inspect current stderr and ignore any old report.
On 1 or 2 inspect findings and gaps. The map disables automatic receipt credit. For ordinary checks,
a commit head uses committed in-repo receipts, while external governance reads its files on disk.
See [report assignments](../CONTRIBUTING.md#verify-report-assignments) for those limits.

For a single [JUnit script](../CONTRIBUTING.md#named-cases-from-a-script), keep the original XML
and register its [single-file map](../CONTRIBUTING.md#verify-report-assignments) under the
one-job key `(expected,)`. Pin the tested head and numeric `expected_job_id` independently.
Use `unit` only as the Keelume check ID. Read the actual identity and exit together from the
protected final job record. Never label an old exit with the expected identity.
Use the integer exit code for the whole job, including teardown. Do not pass a success boolean
or convert one with `int()`. For protected job conclusions, use `native_exits`.

```python
from examples.handoff import check_jobs

expected = (run_id, attempt, head, expected_job_id)
exits = [(actual_job, exit_code)]
job_key = check_jobs([expected], exits)
trusted_map = protected_maps[job_key]
```

Run the current check with that map and XML. Pass `expected_jobs=[expected]`, `exits=exits`,
the same pinned head and the reviewed obligation to `accept`. Teardown can fail after the script
writes identical passing XML.
