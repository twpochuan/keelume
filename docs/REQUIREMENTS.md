# Keelume requirements

## Commands

```text
keelume impact --base REF [--head REF] [--format text|json]
keelume check --base REF [--head REF] [--format text|json] [--evidence CHECK=PATH]... [--evidence-map FILE]
```

Both commands compare the policy in two local Git commits. `check` also evaluates the candidate's requirements
against the supplied reports. A requirement is one named case or one whole check for a particular verification
intent. A passing check covers only the declared requirements and the evidence provided for this invocation.

## Command line and output

- GEN-01 A sole `--help` or `-h` lists both commands, the project file and the invariant file pattern.
  Either flag alone after a command shows its syntax and options, including the default candidate and format.
  A sole `--version` or `-V` prints `keelume VERSION` and `Target: TRIPLE` on separate lines.
  These pages work without Git, a project or a working network, even with `KEELUME_DIR` set. They exit 0.
  Both command examples use separate refs for the accepted baseline and candidate. A base predating
  a requirement cannot show its removal.
  Options take separate nonempty values in any order. Only `--evidence` can repeat. Arguments must be Unicode.
  Missing or unknown commands, positional arguments, malformed option pairs and extra flags exit 3 before
  Git runs. The sole diagnostic is `keelume: invalid arguments; see 'keelume --help'`.
- GEN-02 Write a successful comparison or a check report to stdout with empty stderr. `impact` exits 0 on a
  completed comparison. For `check` the strongest verdict wins. From strongest to weakest these
  are `CONFLICT` (2), `INCOMPLETE` (2), `VIOLATION` (1) and `PASS` (0). Keep failures alongside other gaps.
  A command, Git, policy, input or map error exits 3 with empty stdout and one `keelume: <reason>` line on stderr.
- GEN-03 Native targets are `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`, `x86_64-unknown-linux-gnu`
  and `aarch64-unknown-linux-gnu`. Linux binaries run on glibc 2.35. Keelume operates offline without telemetry.
  Declared identifiers and case pairs are public. Omit statement text, undeclared case names, raw report data,
  paths to inputs, Git selectors, host paths, user names, environment values and raw decoder diagnostics.
- GEN-04 Read policy only from tracked entries under the repository's top-level `.keelume/` in the selected
  commits. Comparisons with `KEELUME_DIR` set exit 3. Neither command runs tests, saves reports,
  creates receipts or changes the checkout, index or object store.
- GEN-05 The default format is `text`. Selecting `json` changes neither judgment nor exit code. Each JSON report
  is one object with `schema_version` 3, `comparison` and `impact`. A check adds `verdict`, `evidence_verdict`,
  `evidence_map_sha256`, `inputs`, `requirements` and `unlisted_failures`. Include empty lists and null fields.

## Commits and policy

- CHECK-01 Require `--base`. The candidate defaults to `HEAD`. Resolve each selector to a local commit at the
  invocation location, including from a subdirectory. Ignore replacement objects and uncommitted policy edits.
  Do not fetch missing objects. An unreadable endpoint or required object exits 3. Reject `WORKTREE` even as
  a branch name, selectors containing `:` and selectors starting with `-`.
- CHECK-02 A commit with no policy entries is unconfigured. A configured head with an unconfigured base is a
  first adoption. Compare against an empty set and check the new requirements normally. A configured base
  against an unconfigured head reports all removals. Two unconfigured commits or a head without requirements
  give `INCOMPLETE` on `check`. Different configured project IDs exit 3.
- STORE-01 A configured commit requires `.keelume/keelume.toml` with integer `schema_version = 2`, project `id`
  and a `[checks]` table mapping check IDs to `"junit"`, `"go-test"` or `"cratelens-v2"`. The check ID `receipt`
  is reserved. Project, check, invariant and intent IDs have 1 to 64 ASCII letters, digits, `-` or `_`.
  Every policy file is UTF-8 TOML, at most 4 MiB. Reject invalid syntax, unknown, missing, duplicate or mistyped
  fields, old schemas and positional records. Policy errors identify the affected side. For invalid TOML,
  identify the configuration or invariant and include a one-based line number for a known single-line fault
  on a nonblank line. Count LF and CRLF alike.
- STORE-02 Only regular files are accepted. A link or submodule at the root or below it exits 3. Apart from
  `keelume.toml` the only accepted files are `invariants/INV-*.toml`. The filename without `.toml` supplies the
  invariant ID, including `INV-` and a nonempty suffix. Reject orphan records and files from other schemas.
- STORE-06 Each invariant has a nonblank `statement` string and at least one `[verify.INTENT]` table.
  Each table names one declared `check` and requires exactly one of `all = true` or `cases`, a nonempty array
  of distinct two-string arrays. In `[group, name]` the name must be nonempty. Neither field may contain
  control characters. Only JUnit permits an empty group. CrateLens requires `all = true`.
  Different intents or invariants may require the same case. Every reference remains a separate requirement.

## Comparison

- CHECK-07 `comparison` contains full `base_sha` and `head_sha`, booleans `base_configured` and `head_configured`
  and `project_id`, null when neither side has a project. Equal resolved commits describe current policy only,
  even if the selectors differ.
- IMPACT-01 Both commands report the same `impact` for the same commits. List `added_invariants`,
  `removed_invariants` and `changed_statements` by ID. List requirements present on only one side as `added`
  or `removed`. Each row has `id` (`INV-.../intent`), `check_id`, `format` and `case` (the exact pair or null
  for a whole check). Changing any part shows the old and new rows, including a move between intents or a change
  of format under the same check ID. Compare decoded strings and sets, ignoring comments and declaration order.
  Set `needs_review` if any requirement was removed or any retained statement changed. Pure additions do not
  require review. A successful comparison grants no approval.
- CHECK-04 Text shows both full commit IDs and the committed scope. Warn that self-comparison hides past removals.
  When only the candidate has a policy, identify the missing policy at the selected base and request a full review.
  Identify a missing candidate policy when applicable. Show invariant and statement changes by ID, removed and added
  requirements with their exact identities, and whether the change requires review.

## Evidence

- EVID-01 Read only this call's `--evidence CHECK=PATH` files. Split at the first `=`. CHECK may begin with
  `-` and must be declared by the candidate. Resolve relative paths from the invocation directory. Reject
  unreadable or malformed reports, non-files and native reports over 16 MiB. The entire report must be UTF-8.
  An XML encoding declaration, if present, must specify UTF-8, ignoring ASCII case.
  An earlier invocation, an untracked receipt or an unsupplied file contributes no evidence.
- EVID-03 Read each native report using its declared format. Keep repeated results.
  JUnit requires XML rooted at `testsuite` or `testsuites`, without a DOCTYPE. Use only each `testcase`
  element's own unqualified `classname`, `name`, `status` and `result` attributes. Use decoded values.
  Match XML elements by local name, ignoring namespace prefixes.
  The identity is `[classname, name]` with absent classname treated as empty. Require a nonempty name.
  A `failure` child fails, else an `error` child errors. Otherwise skip for a `skipped` child, `status="disabled"`,
  `status="notrun"`, or `status="run"` with `result="skipped"`. Other cases pass.
  Go reads `go test -json` events, one object per nonblank line. Require a nonblank `Action` and a nonempty
  `Package` except for build events without a test. Use `[Package, Test]`, including the full subtest name.
  Each test `pass`, `fail` or `skip` ends one occurrence. An unfinished test or a pass without a final package action
  errors. A package `start` leaves any unfinished results from that package in error and starts a new run.
  Passes in cached or skipped packages count as skipped. A package failure without a failed test adds an error.
  A CrateLens JSON object counts as one result. With `schema_version` 2, `gating` true and `verdict`
  `"PASS"` it passes. With schema 2 and `"VIOLATION"` it fails regardless of gating. Other well-formed
  combinations error. Require the three fields to be an unsigned integer, boolean and string respectively.
- EVID-04 An optional `--evidence-map FILE` requires at least one native input. The map is a JSON object of
  at most 4 MiB with integer `schema_version` 1, `commit_sha` equal to the full resolved candidate ID and
  a nonempty `inputs` array. Each object in the array has `check_id` and `raw_sha256`, the lowercase hex
  SHA-256 of the original file bytes. Require exactly these fields without duplicates. Match the check and
  digest pairs against all supplied inputs, including multiplicities, in any order before deduplication.
  A mismatch exits 3. The map alone cannot establish producer identity, freshness or final job status.
  Use `./` before a map filename beginning with `-`.
- CHECK-09 Report the raw map digest in `evidence_map_sha256`, or null without a map. List distinct `inputs`
  ordered by `check_id` then `raw_sha256`. Equal bytes within one check count once. The same bytes under two
  checks count separately. Each input gives both fields, `source` (`mapped_import` or `unbound_import`)
  and `counts` of `passed`, `failed`, `skipped` and `errors`. Reusing a result for another requirement does
  not increase the counts.
- EVID-02 Match both original case fields exactly within their check, preserving case, whitespace, Unicode
  and literal `::`. Never join fields or match a suffix. Named cases can come from complementary files.
  A whole check requires a nonempty result set in every distinct input and every reported case to pass.
  It cannot establish that an omitted test ran. A missing check input gives `no_evidence`. A required pair
  absent from all its check's inputs gives `missing_required_id`. Empty inputs to a whole check give `no_cases`.
- CHECK-10 Repeated occurrences of one identity within one input give `ambiguous_case`. Keep the occurrences
  but exclude that group from the comparison of unambiguous results. A clear failure gives `failed_case`.
  A clear skip or error gives `not_executed`. Different classes (pass, fail, not executed) for one identity
  across clear inputs give `contradictory_evidence`. Preserve the other gaps as well. Apply the same rules
  to individual identities inside whole checks.
- CHECK-12 `requirements` includes every candidate requirement with the same identity fields as in `impact`,
  plus `verdict`, `matches` and `gaps`. Each match has a zero-based `input_index` in `inputs` and `outcome`
  (`pass`, `fail`, `skip` or `error`). A named case cites each occurrence. An absent case has no matches.
  A whole check gives one summary match per nonempty input, choosing error before skip before fail before pass.
  An empty input remains in `inputs` with all four counts zero and contributes no match. Whole-check matches
  summarize inputs. Use `verdict` and `gaps` for conflict and ambiguity, even if all summaries agree.
  Keep each gap code once per requirement and take the strongest verdict. Contradiction gives `CONFLICT`.
  A missing, ambiguous, empty or unexecuted result gives `INCOMPLETE`. A failure gives `VIOLATION`.
  A row with no gaps gives `PASS`.
- CHECK-05 `evidence_verdict` is the strongest requirement verdict, or `INCOMPLETE` if there are no
  requirements. The overall `verdict` also includes `INCOMPLETE` when `impact.needs_review` is true.
  A change requiring review can therefore have passing evidence and still exit 2.
  List each affected check once in `unlisted_failures` for a failure or error outside its required cases.
  A skip alone adds no notice. A whole check covers every reported case. Notices do not change the verdict.
- CHECK-06 Text starts with the overall and candidate evidence verdicts and the fraction of requirements passed.
  When at least one requirement has `failed_case`, print `Requirements with failures: N` before change details.
  Count each such requirement once, including those with other gaps. Omit this line for zero.
  Also before change details, print `Unlisted failure or error in CHECK.` for each check in `unlisted_failures`.
  With inputs, report their count, whether mapped or unbound, and the need to verify native job outcomes
  separately. Group missing reports by check. For each check with more than 10 requirements whose only
  gap is `missing_required_id`, show their count and the first three in requirement order. Point once to
  `--format json` for the full list. Show all other gaps individually. Do not abbreviate policy changes.
