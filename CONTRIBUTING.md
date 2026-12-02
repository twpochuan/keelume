# Developing Keelume

Use a clean Git checkout and keep the release tag alongside it. The locked workspace contains six product crates, the test harness and the xtask launcher. The CLI and its English installation resources are built together. Read the [workflow guide](skills/keelume/references/governance-workflow.md) for the contract that applies to a Project.

On an Apple Silicon Mac, install Git, the Xcode Command Line Tools, Node.js 22 or newer, Python 3 and rustup. Install the pinned Rust 1.97.1 compiler with rustfmt, Clippy and rustc-dev. Install cargo-nextest 0.9.140 and set KEELUME_NEXTEST to the absolute path of that executable. The Rust, Node and Python reference inputs and their formats are described in the [reference verifier guide](tools/reference-evidence/README.md).

Set CARGO_TARGET_DIR to an absolute directory outside the checkout before invoking Cargo directly. Fetch the locked dependencies with `cargo fetch --locked`. For an offline build, provision the locked registry packages for the workspace and the standalone Rust reference fixtures in the build account beforehand. While you have uncommitted edits, run `node tools/architecture/check.mjs check quick`. On a clean checkout at the default base, this command reports `no_changes` and runs no checks. To verify a committed change, run `node tools/architecture/check.mjs check affected --base <full-commit>` with the full commit ID from before the change. The runner chooses the supported witnesses, and shared changes can select a full run. Record which tests actually completed. The managed runner can select its project-private output root when CARGO_TARGET_DIR is unset.

To create a local Apple Silicon package, use a fresh clone checked out at an annotated version tag. Run `node tools/release/prepare-local.mjs build <tag> /absolute/new-directory` with the locked dependencies available. The output directory's parent must exist. The account home, Cargo home, compiler sysroot, checkout and temporary directory must already exist and resolve to five different directories. The new output directory is the sixth root and must be outside the checkout, including when an alternate filesystem path points into it. Nested directories are supported. Relative Cargo home and temporary-directory settings are resolved from the checkout. A repeated root or a missing input stops the build before it creates the output directory. The command builds the release executable and writes one archive and its SHA-256 checksum. The build JSON reports the SHA-256 of Cargo's binary fingerprint and its six verified remap destinations in `path_remapping`. The command writes that observation after checking both files, then removes its private Cargo output. Check the exit status for completion. If the command stops early, inspect the original destination and command output before retrying in a new directory. Use a trusted checksum delivered for the same tag. Run `node tools/release/prepare-local.mjs verify <tag> /absolute/archive.tar.gz <sha256>` from a clean checkout of that tag. Verification checks the delivered checksum, member metadata and extracted executable's source identity. Its receipt also identifies the portable guides and reference Evidence tools in that exact tagged checkout by path, byte count, mode and SHA-256. The extracted executable reports its version from any directory with `keelume --json --version`. Ordinary development builds report null for unstamped release fields.

## Run a private project from the archive

The release receiver needs an Apple Silicon Mac, Git, Node.js, Python 3, a clean checkout of the annotated public tag, and the matching archive and SHA-256 from the distribution owner. Use a private directory outside the checkout. Keep each release in its own directory. The Project, operator configuration and recovery records live beside the installed releases. Run these commands as their owner with exclusive use of the installation.

Set `TAG`, `ARCHIVE`, `ARCHIVE_SHA256` and `PRACTICE` in your shell. Use absolute paths for the archive and the new practice directory. Run `install`, `check-install` and `remove` from a clean checkout of the archive’s tag. If your development checkout has an ignored `.codegraph/` index, keep it there and use a separate checkout of the same tag without the index. From the root of the clean tagged checkout, run:

```sh
set -eu
umask 077
mkdir "$PRACTICE"
# On macOS this resolves /tmp/my-practice to /private/tmp/my-practice.
PRACTICE="$(cd "$PRACTICE" && pwd -P)"
DRIVER="$PWD/tools/release/prepare-local.mjs"
EDITION="$PRACTICE/$TAG"
node "$DRIVER" install "$TAG" "$ARCHIVE" "$ARCHIVE_SHA256" "$EDITION"
node "$DRIVER" check-install "$TAG" "$ARCHIVE" "$ARCHIVE_SHA256" "$EDITION"
"$EDITION/keelume" --json --version
"$EDITION/keelume" --json help init project
```

Each lifecycle command checks the clean tag at the current working directory, verifies the archive and compares the extracted executable's identity. Install prepares a new private staging directory under the chosen parent. It publishes the complete verified release under the requested name with an exclusive rename. It copies the executable and every listed tagged resource, records ownership in `package.json`, and reads them back. Open `resources/skills/keelume/SKILL.md` there for the operating guide. Its procedures, the two source texts in `resources/docs/exploration-policy/`, and the reference Evidence inputs in `resources/tools/reference-evidence/` retain their paths from the tag.

Create a private repository and a separate implementation worktree. Save the actual initialization request and reply with the Project.

```sh
CANONICAL="$PRACTICE/project"
IMPLEMENTATION="$PRACTICE/implementation"
git init -q -b main "$CANONICAL"
git -C "$CANONICAL" -c user.name=Example -c user.email=example@example.invalid commit -q --allow-empty -m "Start the example"
git -C "$CANONICAL" worktree add -q -b example-work "$IMPLEMENTATION" HEAD
python3 - "$PRACTICE/init.json" <<'PY'
import json, secrets, sys
with open(sys.argv[1], "x", encoding="utf-8") as out:
    json.dump({"protocol": "keelume/1", "schema_version": 2,
               "generation_id": None, "operation_epoch": None,
               "operation_id": "sha256:" + secrets.token_hex(32),
               "actor_reference": "example/operator",
               "project": {"schema_version": 1, "id": "example", "name": "Example"},
               "markdown_body": "# Example\n", "provenance": []}, out)
PY
"$EDITION/keelume" --json --project-root "$CANONICAL" --implementation-root "$IMPLEMENTATION" init project --request "$PRACTICE/init.json" > "$PRACTICE/init-result.json"
"$EDITION/keelume" --json --project-root "$CANONICAL" --implementation-root "$IMPLEMENTATION" status project
```

Keep the trusted checksums, archives and their matching clean tag checkouts. If initialization is interrupted, follow the [bootstrap recovery instructions](skills/keelume/references/governance-workflow.md#initialize-or-inspect-a-project) with the saved request and original roots.

### Upgrade the same Project

Obtain the new trusted checkout, archive and checksum. Set `NEW_SOURCE`, `NEW_TAG`, `NEW_ARCHIVE` and `NEW_SHA256` to those inputs. Start in the old clean checkout and keep the old installation available while testing the new reader. Use the current lifecycle driver with the matching checkout as the working directory for each version.

```sh
OLD_SOURCE="$PWD"
DRIVER="$NEW_SOURCE/tools/release/prepare-local.mjs"
node "$DRIVER" check-install "$TAG" "$ARCHIVE" "$ARCHIVE_SHA256" "$EDITION"
NEW_EDITION="$PRACTICE/$NEW_TAG"
(cd "$NEW_SOURCE" && node "$DRIVER" install "$NEW_TAG" "$NEW_ARCHIVE" "$NEW_SHA256" "$NEW_EDITION")
"$NEW_EDITION/keelume" --json --version
"$NEW_EDITION/keelume" --json --project-root "$CANONICAL" --implementation-root "$IMPLEMENTATION" status project
```

Compare the Project and generation with the original status. Read existing Plans, Evidence or outstanding operations through their original selectors as applicable. Once the needed readers work, select the new executable for further operations. An error leaves the old executable and the Project available. A release installed by another method retains that method's ownership and recovery procedure.

### Remove an owned release or recover an interrupted command

For the old release, run the following from its clean source checkout after checking that outstanding operations have the readers and inputs they require. Use the new release's own tag, archive, checksum, checkout and directory when removing the new release.

```sh
(cd "$OLD_SOURCE" && node "$DRIVER" remove "$TAG" "$ARCHIVE" "$ARCHIVE_SHA256" "$EDITION")
"$NEW_EDITION/keelume" --json --project-root "$CANONICAL" --implementation-root "$IMPLEMENTATION" status project
```

Removal checks the independently verified package, its installation receipt, the volume UUID, file identities and contents of surviving installed files, and the original directory. It removes owned files and empty owned directories. Unrelated files remain in place. A replaced file, link or conflicting receipt stops removal for inspection. Preserve the observed objects and resolve their ownership before proceeding.

After an interruption, inspect the original command, directory and trusted package. A completed installation passes `check-install`. If installation stopped during staging, repeat the same command with the same destination. It verifies an already published installation or builds a fresh stage. The earlier staging location appears in the original command output and remains available for inspection. If removal stopped while the receipt survives, repeat the same `remove` command. It checks what remains before continuing. After removal retires the receipt, leave any remaining unrelated files in place. Release commands leave the Project's private Git roots and other releases available for readback.

To read an existing Report from an enrolled ordinary checkout, use the same local state base that enrolled it. Open the private Project by running `project privacy` with that ordinary checkout for both root selectors and the documented Open request. Then pass the saved publication’s complete `next_requests.read` and its returned roots to `materials read`. The [ordinary checkout instructions](skills/keelume/references/governance-workflow.md#open-a-private-project-from-an-ordinary-source-checkout) give the Open request. The [Report reader](skills/keelume/references/governance-workflow.md#read-a-completed-report-or-material) describes the returned bytes and content pin.

For a fix, record the observed behavior, the smallest change that addresses it and a direct witness. Use the [change record](docs/contributing/change-record.md) to hand off the fixed source and verification. The recipient can reopen the exact commit, repeat the operation and record any remaining limitations. Write the root README, public documentation, source comments, and commit and annotated tag messages in English. Use English for public engineering decisions and link to sources that contributors can read. Keep Unicode examples that exercise paths, text boundaries or serialization. Preserve any authorized original-language approval with its private owner. An interpretation that affects authority needs confirmation from the person concerned or the authorized decision owner for its exact scope and version. If required retention of either the original or confirmation is declined, leave that decision pending and continue with separately authorized work.

The test harness uses synthetic review records to exercise fixed collection integrity and controlled subprocess behavior. Use the documented public CLI and JSON for the governance operations supported by the installed version. Record the actual package, platform, command and observed result with each support claim.

The public source starts at the maintainer's fixed release tag. Check the trusted tag and source or archive checksum before building. From a source-only copy, use the public build and verification commands above. Private Project records, source-selection recipes, local tool choices and maintainer-only privacy controls are kept in the producing environment. The recipient needs the selected public source and its build prerequisites.
