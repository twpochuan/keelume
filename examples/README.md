# Hand off one set of native results

This optional [example](handoff.py) traces several reports to reviewed commitments.
For a single test loop the native exit and diagnostics may suffice. From this repository's root,
use Git and Python 3.11+ to run `python3 -B -m unittest discover -s tests -p test_handoff.py`.
To check compatibility with a compiled binary, run
`python3 -B tests/test_handoff.py "$CLI"`. This runs one mapped JUnit check.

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
Keep native Python assertions enabled. Make the reviewed helper importable by each driver.

Use trusted run, attempt and numeric job IDs. GitHub's `GITHUB_JOB` is a workflow key shared
by matrix entries. Get the actual IDs from protected job records. Allocate fresh restricted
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
At the two calls that save reports, take the checkout identity just before the first renderer.
Let the existing `reports` finish JSON, Markdown and SARIF before indexing the JSON result.

```python
from examples.handoff import clean_head, record
import json

product = workspace == repo
before = clean_head(repo)
results = reports(workspace, profile, destination, summary if product else None, bootstrap_driver=product)
try:
    row = record(results["json"], repo, artifact, private, before=before, run_id=run_id, job_id=job_id,
                 attempt=attempt, name=name, host=host, profile=profile,
                 cwd_role="product" if product else "control")
    with (private / "index.jsonl").open("a", encoding="utf-8") as stream:
        print(json.dumps(row), file=stream)
except Exception as error:
    handoff_errors.append(error)

data = verify(results, "PASS" if product else "VIOLATION", 0 if product else 1)
```

Continue all original product and fixture assertions, including `confirm_violations` on the control.
Fail the handoff if any native check fails or `handoff_errors` is nonempty. A missing job ID
leaves diagnostics and blocks handoff. Treat each index as provisional until the job finishes.

Each indexed invocation has a private directory with
`stdout`, `stderr` and `invocation.json`, even for truncated JSON. For a valid row, `diagnostics`
names that directory. Match `raw_sha256` to the report at `path` and look up the rule and location
in `findings`. The control requires exit 1, a null checked commit and a `manifest.forbid_patches`
error at `Cargo.toml` line 1. A product violation remains a failure.

## At the trusted producer

Obtain each protected index separately. Let `indexes` map each job name to its `index.jsonl`
path. Set `jobs` from the reviewed matrix and trusted job IDs, for example
`{"linux": (11, "x86_64-unknown-linux-gnu"), "mac": (13, "aarch64-apple-darwin")}`.
Pin both compiler release and commit. Independently obtain the final `native_jobs` records for
these jobs, preserving duplicates. Include the tested commit, run, attempt, numeric ID and
conclusion after all native checks. Stop on missing or mismatched results before calling `issue`.

Read `checks` from the reviewed policy. Each key such as `linux_dev` uses `format = "cratelens-v2"`
and the command `cratelens` plus the arguments in [flags](handoff.py). Use this policy for imports.
One local run cannot demonstrate four native hosts.

```python
from examples.handoff import issue, require
import json

expected = [(run_id, attempt, tested_commit, job_id) for job_id, host in jobs.values()]
actual = [(r["run_id"], r["attempt"], r["commit_sha"], r["job_id"], r["conclusion"]) for r in native_jobs]
require(expected and len(expected) == len(set(expected))
        and sorted(actual) == sorted((*job, "success") for job in expected), "check final native jobs")
records = [json.loads(line) for name in jobs for line in indexes[name].read_bytes().splitlines()]
mapping = issue(records, candidate=tested_commit, run_id=run_id, attempt=attempt, jobs=jobs,
                compiler=[pinned_release, pinned_commit], checks=checks)
with (output / "map.json").open("xb") as stream:
    stream.write(mapping)
```

Issue the map only after one passing product and one expected control per job and profile.
Only products enter the map. Keep the map with the trusted run and attempt. Identical report
bytes can recur across attempts. A map alone cannot authenticate a job. These jobs cover only the
selected reports. Keep the full CI, installation and release checks in force.

## At the receiver

Get the exact map from that producer for the selected run. Never reconstruct it from the delivery.
Get the final native job results independently, including checks after JSON generation.
Keep one entry per job in `native_jobs`, retaining any duplicates. Only a successful final job
counts as zero. Let `reports` map each product check ID to its delivered JSON path. Give this
invocation its own restricted `private` directory outside the product and policy checkouts.
Pin the binary and expected product base, tested head (distinguish PR head from test merge),
tree, external policy HEAD, policy digest, checks and obligations from independent review.
This example uses an unchanged external policy with one invariant surface per check.
Use today's trusted UTC date for acceptance and the original date only for historical replay.

```python
from examples.handoff import accept, clean_head, require, save
import subprocess

expected_jobs = [(run_id, attempt, head, job_id) for job_id, host in jobs.values()]
exits = [((r["run_id"], r["attempt"], r["commit_sha"], r["job_id"]),
          0 if r["conclusion"] == "success" else 1) for r in native_jobs]
require(clean_head(external, include_ignored=True) == policy_head, "unexpected policy checkout")
mapping = trusted_map.read_bytes()
args = [binary, "check", "--base", base, "--head", head, "--governance-dir", external,
        "--evidence-map", trusted_map, "--format", "json"]
for key, path in reports.items():
    args.extend(["--evidence", f"{key}={path}"])
result = subprocess.run(args, cwd=repo, capture_output=True)
save(result, private, cwd_role="receiver", run_id=run_id, attempt=attempt)
require(clean_head(external, include_ignored=True) == policy_head, "policy checkout changed")
accept(result, mapping, expected_jobs=expected_jobs, exits=exits, base=base, head=head, tree=tree,
       policy=policy_digest, external_base=policy_head, date=utc_date,
       obligations={"INV-boundary/" + key: key for key in checks})
```

This receiver is stricter than Keelume. It rejects notices, governance changes and any failed
or skipped test, even when every required case passes.

Accept only when every step succeeds. On exit 3 inspect current stderr and ignore any old report.
On 1 or 2 inspect findings and gaps. The map disables automatic receipt credit. For ordinary checks,
a commit head uses committed in-repo receipts, while external governance reads its files on disk.
See [report assignments](../CONTRIBUTING.md#verify-report-assignments) for those limits.

For a single [JUnit script](../CONTRIBUTING.md#named-cases-from-a-script), keep the protected
[single-file map](../CONTRIBUTING.md#verify-report-assignments) and original XML. Use the same
current check with the reviewed unit obligation. Set `expected = (run_id, attempt, head, "unit")`.
Use the independently pinned head passed to `accept`. Read the actual job identity and exit together
from the protected job record. Pass `expected_jobs=[expected]` and `exits=[(actual_job, exit_code)]`
to `accept`. Never label an old exit with the expected identity. Teardown can fail after the script
has written identical passing XML.
