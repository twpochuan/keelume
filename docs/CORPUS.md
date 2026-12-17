# Keelume acceptance corpus

Run the compiled `keelume` against [the requirements](REQUIREMENTS.md) in fresh Git checkouts.
Each variation starts from the fixture unless noted. `-> n` gives the exit code. For additional sources,
declare the check and add its own verify table. Keep other required cases passing unless stated otherwise.
Use private markers in checkout and evidence paths, user and environment values, statement text and
undeclared case names. Neither stream may reveal them. Exit 3 gives a single diagnostic and empty stdout.

## Fixture

Commit the following files as tag `B` with `out/` ignored. Commit any policy variation before checking it.
`H` is the current commit. `check` means `keelume check --base B --format json` and `impact` means
`keelume impact --base B --format json`. Both default to `H`. Use the following files under `.keelume/`.

- `keelume.toml` has `schema_version = 2`, `id = "demo"` and `unit = "junit"` under `[checks]`.
- `invariants/INV-001.toml` has `statement = "Serve authorized requests and reject all others."` and
  `[verify.api]` with `check = "unit"` and `cases = [["demo","ok"], ["demo","deny"]]`.

`pass` adds `--evidence unit=out/pass.xml`. Its JUnit `testsuite` has passing `testcase` elements for both
pairs. `fail`, `skip` and `error` change `ok` by adding a `failure`, `skipped` or `error` child respectively.

## Interface and commits

- P01 (GEN-01, GEN-02) Run `--help` -> 0 listing only `impact` and `check`. Omit the command, use an unknown
  command, supply non-Unicode arguments, mix help with options or omit `--base` -> 3, the GEN-01 diagnostic.
  Repeat with `init`, `doctor`, `status`, `decide`, `review`, `--run`, `--coverage`, `--report-dir`,
  `--format markdown`, a duplicate selector or `--evidence receipt=out/old.json`.
- P01a (GEN-01, GEN-04) Outside Git with an empty PATH and `KEELUME_DIR` set, compare `-h` and `--help`
  globally and after each command -> 0, identical pages per pair and exact usage. `help check` -> 3.
  Root help names `.keelume/keelume.toml` and `.keelume/invariants/INV-*.toml` and describes the version output.
  Both command pages give the defaults next to the matching options.
  Run both examples with `accepted` and `candidate` pointing to different commits and HEAD at a third.
  Dropping `deny` since `accepted` requires review even if an older configured commit also lacked it.
  Omitting `--head HEAD --format text` leaves both outputs unchanged.
  In the checkout, setting `KEELUME_DIR` on either product command -> 3.
- P02 (GEN-01, GEN-03) On every native target, run `--version` and `-V` without Git -> 0, identical version
  and correct target lines. Add a second argument -> 3.
- P10 (CHECK-01, GEN-04) Select `B` for both endpoints. Leave invalid edits and untracked files in the checkout,
  install local Git replacements for the commit and an invariant blob, and remove the index. From `out/`,
  `check --head B --evidence unit=pass.xml` -> 0 with the original commit and no new index.
  Allow `file` transport in the caller. In a full clone, `impact` -> 0 and `check` with `pass` -> 0.
  Repeat in partial clones missing policy blobs or trees -> 3, even when those objects are available
  from a local source over Git's file transport.
  Neither command contacts the source or changes the object store, index, existing `FETCH_HEAD` or checkout.
- P24 (CHECK-01, CHECK-04, CHECK-07) Compare `B` and `HEAD` at the same commit with `impact` -> 0. Text
  identifies a self-comparison and prints the full commit ID twice. Add an empty commit and repeat -> 0,
  both full IDs and no self-comparison. A missing ref, a path selector or `WORKTREE` even with a branch of
  that name -> 3. An unreadable base must never turn into a first adoption.

## Policy and changes

- P03 (CHECK-02, CHECK-07) From a commit without policy to `B`, `check` with `pass` -> 0, first adoption,
  one added invariant and two new requirements. Compare two unconfigured commits without inputs -> 2,
  null project ID and no review. Keeping only the project file at both endpoints also gives 2.
  From `B` remove the invariant or all policy -> 2 without inputs, two removed requirements and `needs_review`.
  If the candidate has no `unit`, supplying `pass` -> 3. A different project ID -> 3.
- P08 (STORE-01, STORE-02) Read valid committed policy including a file padded to 4 MiB -> 0 on `impact`.
  One byte more, an unexpected file under `.keelume/`, orphan invariant, v1 config or mixed schemas -> 3.
  Add an unused check with a valid ID and format -> 0. Name it `receipt` or `bad name` instead -> 3.
  Test an invariant stored as a symlink or gitlink and a symlink at `.keelume` itself -> 3.
- P08a (STORE-01, GEN-03) Replace the project ID string with an integer on line 2 -> 3, the affected side,
  `keelume.toml` and line 2 for both LF and CRLF. Remove the entire ID field -> 3 without a guessed line.
  A malformed candidate and a malformed base each fail even if the other side is valid.
- P08b (STORE-06) Add another intent using the same case -> 0 with `pass`. An empty statement, no intent,
  undeclared check, positional verification, repeated pair in one intent, wrong tuple length, control character
  or empty name -> 3. Accept an empty JUnit classname. Reject an empty Go package, named CrateLens case,
  `all = false`, empty `cases`, both selectors or neither.
- P19 (IMPACT-01, CHECK-05) Change comments, quotes and case order -> 0 with `pass`, no delta. Add a required
  case -> 2 until supplied, no review. Remove `deny` and supply the remaining pass -> 2, `evidence_verdict`
  PASS, `needs_review` true and `removed` naming `INV-001/api`, `unit`, `junit` and the original pair.
  `impact` -> 0 with the same comparison and change lists. Comparing `H` with itself with that input -> 0.
- P19a (IMPACT-01, GEN-03) Change just the statement -> 2 with `pass`. Show the ID and no statement text.
  Replace a case without changing the count, move it to a different intent, rename its check, change its
  format or replace named cases with `all = true` -> 0 on `impact`, review and both sides of the change.
  Keeping the same case under a second invariant cannot hide its removal from the first.

## Reports and evidence

- P04 (GEN-05, CHECK-09, CHECK-12) `check` with `pass` -> 0. JSON schema 3 gives one unbound input with
  two passes and two requirements with `input_index` 0. Text gives the same verdict and 2/2 passed.
  With `skip` -> 2, text gives 1/2 passed. Without evidence -> 2, empty inputs, `no_evidence` on both rows,
  0/2 passed and one missing report summary for two requirements.
- P04a (CHECK-06, CHECK-12) Keep policy unchanged with missing named cases as the only gap. Supply two
  checks each missing 10 requirements. Show all 20. Raise one to 11 missing requirements that may share
  case names. Show its count and first three, and all 10 for the other check.
  Supply an empty suite for the first check. Its summary now counts 12 missing requirements.
  In a separate comparison with 11 missing on each check, show both groups and one JSON hint. Preserve
  a missing report, a conflicting failure, an unlisted error, a removal and an addition. Reverse inputs
  for identical output. Keep every requirement in JSON.
- P13 (EVID-01, CHECK-09) Supply `pass` twice and an equal copy with `=` in its filename -> 0, one
  `unbound_import` with the file's SHA-256. Repeat with `-unit` as the declared check ID in both commits.
  Pad valid XML to 16 MiB -> 0. A larger report, malformed large XML, missing file, directory or undeclared
  check -> 3, even alongside a valid report.
- P13b (EVID-01, EVID-02) Leave a passing v1 receipt untracked under `.keelume/evidence/` after a successful
  import. Rerun without input -> 2, no credited input. Supply just `ok` -> 2, `missing_required_id` for `deny`.
- P13c (EVID-04, CHECK-06) Supply two checks with different files. Map the candidate and both assignments in
  reverse order -> 0, `mapped_import` on both, raw map digest, mapped count in text. A same-tree commit with
  another ID, swapped reports, a missing assignment, extra field, repeated key, uppercase digest, positional
  row, empty inputs or a map without reports -> 3. Preserve the bytes of the map and reports.
  A map with `schema_version` 2 and `files` instead of `inputs` -> 3, identify the version as unsupported.
  A valid map padded to 4 MiB succeeds. One byte more -> 3.
- P13d (EVID-04, CHECK-09) Map `ok` twice and `deny` once in separate unit files. Supply the three assignments
  in any order -> 0, two effective inputs. Omit or add a copy or repeat `deny` instead -> 3.
  Map a failure and a conflicting pass correctly -> 2, the same conflict as without the map.
- P14 (EVID-02, CHECK-10) `pass` -> 0. `fail` -> 1 `failed_case`. `skip` or `error` -> 2 `not_executed`.
  Require `["module","cost::rebate"]`. The exact pair passes. Prefix the class, move `cost` into the class,
  change name case or use `module::cost::rebate` without a class -> 2 `missing_required_id`.
- P14a (EVID-02, CHECK-12) Add `all = true` for `unit` under a separate intent. `pass` -> 0.
  An unrelated passing case alone satisfies only the whole check. An empty `testsuite` alone -> 2,
  `no_cases` for the whole and `missing_required_id` for named cases. Add `pass` as another file -> 2,
  named cases pass but `no_cases` remains. Keep a zero-count input with no match for the empty file.
  Empty XML bytes -> 3.
- P14b (CHECK-10, CHECK-12) Require both named and whole results. Repeat `ok` within one file -> 2,
  `ambiguous_case`. Add a clear pass, failure or skip. Keep the ambiguity and any confirmed gaps.
  Add both a pass and a failure in distinct clear inputs -> 2 CONFLICT in either order. Keep all occurrences
  and the same sources. Skip and error alone agree on non-execution. Include an additional skipped case in
  both conflicting reports. The two whole-check summaries can both read `skip` while `gaps` shows conflict.
- P14c (CHECK-05, CHECK-06, GEN-03) Add two private failing cases to `pass` -> 0 and one notice for `unit`
  in both formats. Supply the same file for a second named check -> one notice per check. Require every
  `unit` result as well -> 1, named cases still pass, whole check fails and only the peer notice remains.
  With just `unit` and named checks, an extra error alone -> 0 with `Unlisted failure or error in unit.`
  Several extra errors or failures across files still give one notice. An extra skip alone gives none.
- P15 (EVID-03, CHECK-10) Add an uncached Go pass for `["ex/demo","TestOk"]` and a gating CrateLens v2
  `PASS` -> 0 with `pass`. A non-gating `PASS` or different schema -> 2. Schema 2 `VIOLATION` -> 1 even
  with `gating` false. Supply it with a gating pass -> 2 CONFLICT.
- P15a (EVID-03) Both supported JUnit roots parse. Wrong root, DOCTYPE, malformed XML,
  invalid UTF-8 (even in unused Go or CrateLens fields), Go test without package, event without action or
  CrateLens report without gating -> 3. A matching non-ASCII case in UTF-8 XML -> 0. Change the declaration
  to ISO-8859-1 so the same bytes name a different case -> 3, even beside a valid shard.
- P15b (EVID-03) An ordinary Go log containing `(cached)` leaves an uncached pass intact. A cached package
  summary or stopping after a test pass before the package result -> 2 `not_executed`. A different package
  cannot supply a named result. A package failing after its only test passed -> 0 with a notice for the
  named requirement alone. Add a whole check -> 2 `not_executed`, no notice. Empty Go output has no cases.
  Append a fresh `start` and successful package run without the required case after an unfinished pass -> 2.
  Another package interleaved across the restart still uses its own result.
- P15c (EVID-03) Append an unknown nonblank action with package and test to a complete Go pass -> 0.
  Replace the action with whitespace -> 3.
- P15d (EVID-03, CHECK-10) A parent marker or `x:status="disabled"` alone leaves `ok` passing. On the case,
  `status="disabled"` or `status="disab&#108;ed"` -> 2 `not_executed` even without a skipped child.
  `status="notrun"` -> 2 `not_executed` regardless of `result`, even if absent.
  `x:status="notrun"` or `result="suppressed"` alone or together -> 0.
  `status="run" result="skipped"` -> 2 `not_executed`. Reverse the order or encode a letter -> same result.
  Omit either attribute of that pair or prefix one with `x:` -> 0.
  Error wins over a skip and failure wins over both. A separate pass conflicts with each skip marker.
- P15e (EVID-03, GEN-03) Put conflicting extension attributes before or after the unqualified case attributes.
  A plain matching pair passes. A match only in `x:name` or `x:classname` -> 2 `missing_required_id`.
  Missing or empty plain name -> 3. Swapping only prefixed names cannot redirect a failure to another case.
- P25 (GEN-02, CHECK-05) Fail `ok` and omit `deny` -> 2, both gaps visible. Remove the requirement for `deny`
  from the candidate -> 2 for review, `evidence_verdict` VIOLATION and `failed_case` still visible.
  The text shows `Requirements with failures: 1` before removed requirements.
- P25a (CHECK-06, CHECK-10) Require `ok` by name and as part of a whole check. Supply `fail` alone or
  together with `pass` -> 1 or 2 respectively. Both show `Requirements with failures: 2`. With a pass and
  failure for `ok` in the same file -> 2 for ambiguity alone, no failure count. P14c with named cases
  alone also omits this count.
- P30 (CHECK-09, CHECK-12) Give two checks identical bytes -> two inputs. Each match cites the correct check.
  Omitting a required case in one check still gives 2 even if it passes in the other.
- P32 (CHECK-12) Give `ok` and `deny` in separate files -> 0. Each row cites only its own input.
  Add `pass` -> both rows gain a second match. Repeating the same case in another intent preserves its
  attribution without increasing the input count.

## Heldout gate

Use the three pinned projects and native commands in `tests/heldout.py`. Record the source commits, commands,
versions, exits and file hashes before exactly three calls. Use original reports as `unbound_import`.
H-1 supplies the base for all comparisons. H-2 and H-3 are separate commits based on H-1.

- H-1 compares the pinned checkout with itself -> 0. Match all 15 named and two whole requirements across
  nextest, CrateLens, pytest and Go, with 122 passed and 39 skipped results.
- H-2 changes only the Go ordinal suffix. Rerun Go and reuse the other H-1 files -> 1. Only `TestOrdinals`
  fails, with 121 passed, one failed and 39 skipped results.
- H-3 adds only the skipped speedups case. Deselect the native adding case in pytest and rerun Go from cache.
  Reuse H-1 Rust reports -> 2. Across 16 named and two whole requirements, expect one absent pytest case
  and six unexecuted cases (five Go, one pytest), with 89 passed and 71 skipped results.
- Verify identities and roles as well as counts. Edited reports, synthetic projects and extra calls disqualify
  the gate. Shared files establish no fresh producer run for a different commit.
