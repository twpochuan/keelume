# Reference Evidence tools

This bundle contains the Rust/nextest and Python/pytest reference tools, their
small fixed fixtures and the one nextest parser used by Keelume's development
runner. The adapters report observed results; Core owns Evidence satisfaction,
currentness and operation recovery.

## Copy the matching bundle

Start in `tools/reference-evidence/` of the verified source checkout paired
with your executable. A portable resource tree keeps the same relative path
below its resource root. To use the bundle in a separate project, copy this
entire directory, including the Rust and Python sources, lockfiles, fixtures
and qualification records. Use all files from the same version.
`qualification.json` fixes source digests, tool pins and test mapping;
`format-fixtures.json` contains case recipes, not prefilled execution results.
An installed file match does not establish native format qualification.

Choose durable fixture/output locations before initializing Git or Keelume.
Keep requests, Reports and unresolved-operation originals at their original
locations. Private permissions and ignore rules do not make temporary storage
durable. The instructions below run no account installation or host trust change.

## Prepare the tools

Rust requires Rust 1.97.1, cargo-nextest 0.9.140 and libtest-json-plus 0.1.
The current native target is `aarch64-apple-darwin`; qualify other platforms
separately. Both Rust directories have their own workspace and lock, with no
private Keelume crate, Node or repository-runner dependency. Build once:

```sh
CARGO_TARGET_DIR=/absolute/build/reference cargo +1.97.1 build --locked \
  --manifest-path /absolute/reference-evidence/rust/Cargo.toml
```

Use the executable from Cargo's artifact output. Its entrances are
`capture-nextest --request <absolute-file>`,
`adapt-nextest --qualification <absolute-file>`, and `parse-nextest` (framed
request on stdin). `--version` identifies the wrapper, independently from the
same-run compiler and nextest observations.

Python requires CPython 3.12.x, pytest 9.1.1 and pytest-reportlog 1.0.0:

```sh
/absolute/python3.12 -m venv --copies /absolute/reference-venv
/absolute/reference-venv/bin/python -m pip --isolated install \
  --require-hashes --only-binary=:all: \
  -r /absolute/reference-evidence/python/requirements.lock
```

Use that interpreter for `python/capture.py --request <file>` and
`python/adapter.py --qualification <file>`. Python capture starts one pytest,
with explicit reportlog/conftest/config, disabled plugin autoload and plain
assertions. Python native and adapter execution require neither Cargo/Rust nor
Node. The repository development runner's Node dependency is separate.

## Qualify formats and retain the actual result

The supplied standard-library Python coordinator runs bounded native cases and
clearly labelled derived negative controls. Select a new absolute output path
whose parent already exists:

```sh
/absolute/python3.12 -B /absolute/reference-evidence/qualification.py \
  --language python --python /absolute/reference-venv/bin/python \
  --output /absolute/durable-results/new-python-run

/absolute/python3.12 -B /absolute/reference-evidence/qualification.py \
  --language rust --rust-binary /absolute/keelume-reference-evidence \
  --cargo /absolute/pinned-toolchain/bin/cargo \
  --rustc /absolute/pinned-toolchain/bin/rustc \
  --nextest /absolute/cargo-nextest --target aarch64-apple-darwin \
  --rust-environment /absolute/explicit-rust-environment.json \
  --output /absolute/durable-results/new-rust-run
```

`--language both` accepts both groups of arguments. The Rust environment file is
an explicit string-to-string JSON object containing the actual necessary
`HOME`, `PATH`, `CARGO_HOME` or other permitted values; no ambient environment is
silently copied. The coordinator does not build the reference binary.

Read `<output>/qualification-report.json`. It records source/tool observations,
commands, environment, termination, original bytes and expected-case checks;
stdout returns that path and the bounded result. Its local transport fixture is
not product authority or a public Evidence run. Unit-contract coverage is listed
as not run by this tool. Keep native originals separate from derived controls.

The two tests map to `V-A` (arithmetic) and `V-B` (text) in each separate reference
project. Rust's complete successful tests each imply two ordinary assertions;
Python's imply two and three. These counts require the fixed source/profile,
complete success and each assertion reached exactly once; Python also requires
observed optimization level zero. They are not runtime counters or lower bounds.
Unknown or failed tests cannot borrow a successful count: missing rows and
limitations let Core retain missing/unsatisfied results. A valid JSON response
or a zero exit alone is not qualification.

## Use Keelume and hand off the result

Follow **Controlled Evidence and original operation query** in the matching
installed `references/governance-workflow.md`. Choose the real method,
Verification relationships, inputs, executable/argv/environment and limits.
Include the capture request, qualification and relevant source/config/lock
closure. Pass the selection to `evidence manifest-materialize`, save its exact
`manifest_text`, fix and Submit, then pass the complete `verification-plan`
request template to `evidence run`. Do not reconstruct digests, lengths or roots.
Qualification's generated capture requests show the explicit native inputs;
they do not replace the product-produced manifest or run request.

On Unix, if materialization reports a directory component open failure, check
the parent directories of the selected material. A final file open failure
points to the selected file itself. Use the operating-system error to tell
whether the entry is missing or access was refused. Keep physical paths and
material contents out of shared error reports.

Both adapters consume the actual `evidence_adapter_input` header and exact raw
streams, then carry its supplied binding into `neutral_evidence_observation`.
They do not recollect, use a later sidecar or decide Evidence satisfaction.
After a lost response or interruption, use the original complete request with
`query operation`; unknown effects do not grant another launch. Preserve failures
and incomplete outcomes under the existing recovery contract.

Hand off matching executable/resources, complete returned requests, the Report
reader request, known results and remaining actions. Check installation, native
qualification, public Evidence consumption and reliable continuation separately.
The shared nextest parser supports ordinary full test identities beyond this
fixture; Node retains source/tool/profile, coverage and completion policy.
Official tool internals stay upstream. No time, token or fee saving is implied.
