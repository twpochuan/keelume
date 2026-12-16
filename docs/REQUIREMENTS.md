# Keelume requirements, observed by running the compiled `keelume`
## Commands and records
Commands except `doctor` take `--governance-dir DIR`. `F` is `text|json|markdown`.
DATE uses `YYYY-MM-DD` (`--as-of` defaults to today, UTC). Root records hold
`schema_version = 1`; `?` marks optional fields, `(a|b)` values; check lists map surfaces to `<check>[:<case>]`.
```text
keelume (-h|--help|-V|--version)
keelume <COMMAND> (-h|--help)
keelume init [--in-repo | --governance-dir DIR]
keelume status [--compact] [--coverage] [--role maker|verifier|owner] [--as-of DATE] [--format F]
keelume impact <BASE> <HEAD> [--format F]
keelume check [--base REF] [--head REF|WORKTREE] [--wp ID]... [--plan ID | --all-plans] [--run] [--coverage]
  [--evidence SPEC]... [--evidence-map FILE] [--explain-receipt PATH] [--no-auto-receipts] [--allow-unconfigured]
  [--as-of DATE] [--report-dir DIR] [--format F]
keelume decide <amend|withdraw|exception|approve|rebind|release> --target ID --by ACTOR --reason TEXT
  [--scope TEXT] [--valid-from DATE] [--expires DATE] [--rebind FROM=TO]...
keelume review (--plan ID | --wp ID) --seat SEAT --by ACTOR --requirement-coverage pass|fail
  --verification-sufficiency pass|fail [--spec-only | --candidate REF] [--finding JSON]... [--notes TEXT]
keelume doctor
keelume.toml  id min_keelume_version [review_seats](default = [seats], <risk tag> = [seats])
  [checks.<name>](command format(junit|go-test|cratelens-v2) output? required_ids? timeout_seconds?(1-3600, 300))
invariants/INV-*.toml  id revision title status(active|withdrawn) authority beneficiaries statement
  [surface_checks] [[exceptions]]?(id scope decision reason valid_from expires_on)
plans/PLAN-*.toml  id revision title status(active|done|withdrawn) authors
  [[requirements]](id revision summary surfaces positive_checks negative_checks)
work/WP-*.toml  id revision plan title status(active|done|withdrawn) authors depends_on owns in_scope out_of_scope
  allowed_paths risk_tags
decisions/DEC-NNNN.toml  id action(amend|withdraw|exception|approve|rebind|release) target target_revision?
  target_digest by reason scope? valid_from? expires_on? rebinds?([{from, to}])
reviews/<target>/<seat>.toml  target target_revision target_digest seat reviewer scope(spec|implementation) notes?
  reviewed_tree_sha? reviewed_scope_digest? requirement_coverage verification_sufficiency(pass|fail)
  obligation_digests(<REQ> = {requirement, verification}) [[findings]]?(id severity(blocking|major|minor)
  obligation check? status(open|resolved|invalidated) resolution_ref?)
issues/ISS-*.toml  id revision title status(open|resolved|deferred|withdrawn) origin_ref user_origin current_binding
  reason? revisit_conditions?
.keelume-local.toml  ignore  (untracked, at the work tree top)
evidence/EV-<12 hex>.json  id check_id check_digest tree_sha execution_env(os arch) raw_sha256 commit_sha counts
  results([{id, outcome(pass|fail|skip|error)}])
```
## Command line, privacy and governance roots
- GEN-01 A sole `-h` or `--help` prints usage naming exactly the shipped commands and how to get command help.
  A command name followed only by either help flag prints its usage, including all and only its accepted command
  options, values and repeatable forms. Both spellings give identical output per page. Help needs no Git, reads
  no project records, starts no child process and writes no files. It prints on stdout with empty stderr, exit 0.
  `init` help gives a usable in-repo check, invariant and ignore example that keeps local settings untracked.
  `check` help describes comparison defaults, WP scope, execution, evidence reuse and exit meanings, including
  violations that can accompany exit 2. It warns that linked worktrees share Git excludes, checks can read ignored
  inputs, visible output can change the tree and exit 3 can leave old reports. It recommends fresh external reports.
  It explains where policy and automatic receipts come from when `--head` names a commit.
  It shows how to compare one receipt without adding evidence and explains CHECK-13's limits.
  `status` help explains that zero pending items can mean no obligations or only waived ones.
  A sole `-V` or `--version` prints `keelume <workspace version>` on stdout, exit 0. No argument, an unknown command
  or flag, a missing, extra, repeated, malformed or non-Unicode argument prints just
  `keelume: invalid arguments; see 'keelume --help'` on stderr, exit 3.
- GEN-02 Exits rank `CONFIG_ERROR` 3 > `INCOMPLETE` or `CONFLICT` 2 > `VIOLATION` 1 > `PASS` 0: a judgment exits
  with its worst outcome, judging each obligation alone and reporting every finding; `OBSERVED` (0) arises only per
  CHECK-02. Exit 3 prints one stderr line, `keelume: <reason>`, echoing no argument or decoder input. Validate before
  running commands or publishing files. An I/O error cannot undo a command, an attempt marker or a published file.
- GEN-03 Targets: `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`, `x86_64-unknown-linux-gnu`,
  `aarch64-unknown-linux-gnu` (glibc <= 2.35); offline, no telemetry. Output and written files show forward-slash
  workspace- or root-relative paths and IDs, never an absolute path, root location, user name or environment value.
  Policy authors supply public logical IDs. In reports and receipts each `::` part of a producer case ID absent from
  that check's declared locators is shown as `#` and its lowercase SHA-256. This keeps suffix matching and ambiguity.
- DOCTOR-01 `doctor` prints exactly `Version: <version>`, `Target: <GEN-03 triple>` and
  `Git: <dotted numeric version>`, no verdict, exit 0; else it exits 3 with `keelume: this platform has no native
  Keelume release` or, failing only Git, `keelume: Git is unavailable`.
- GEN-04 Except for help, version and `doctor`, commands need a Git work tree. The root is `--governance-dir`, else
  `KEELUME_DIR`, else top-level `.keelume/`; an external root's base side is its own `HEAD`, head side its files.
  External governance rejects inherited `GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR` or `GIT_OBJECT_DIRECTORY` (exit 3).
  An unborn branch or a readable commit without a policy supplies no base. An unreadable external HEAD exits 3.
  Exit 3: no root (but `init`, CHECK-02), a missing named root (but `init`), one in the work tree or out of Git.
- GEN-05 `--format` (default `text`) alters no verdict or exit. The sole `check` JSON report has, in order,
  `schema_version` (2), `trust_tier` (`external-governance-dir` for an external root, else `advisory-in-repo`),
  `comparison`, `governance_changes` (`{id, change}` with `added`, `modified` or `deleted` since the base side),
  `policy_digest`, `tree_sha`, `as_of`, `selection`, `execution`, `evidence_map_sha256`, `inputs`, `rejected_receipts`,
  `counts`, `verdict`, `obligations`, `findings` (`{verdict, code, subject}`) and `notices` (`{code, subject}`).
  Only `--explain-receipt` appends `receipt_comparison` (CHECK-13).
  Include nulls and empty lists. Saved JSON matches the same check with JSON stdout on every target. Only the check
  report changes version. Governance records, receipts, producer maps and full status retain schema 1.
## Records, initialization and status
- STORE-01 Readers exit 3, naming the file, on a file over 4 MiB, malformed TOML or JSON, `schema_version` not
  1 (`unsupported_schema_version`, before later faults), an unknown, missing, duplicate or mistyped field, an `id`
  unlike its path (`keelume.toml`: the project ID), a name outside 1 to 64 of `A-Za-z0-9_-`, a duplicate ID, a dangling
  reference (bar decision targets), an INV or requirement without a surface, an empty `command`, program name,
  `default` seat list or check list, or a `min_keelume_version` above the binary's (SemVer order).
  Each check, exception and rebind is a TOML table (inline or otherwise). Positional arrays exit 3.
  Only for `keelume.toml`, report syntax and field decoding errors as
  `keelume.toml: invalid TOML record near line N` when the error points to one nonblank line. Count from 1
  with LF or CRLF. A syntax error can point just past the last character on that line. Use only
  `keelume.toml: invalid TOML record` for missing root fields, uncertain or multiline locations and shape failures,
  including positional checks and missing or non-string check formats.
  Check syntax, version, field shapes, types and semantics in order.
- STORE-02 Governance paths (`output`, `allowed_paths`, `ignore`) are forward-slash, workspace-relative and,
  through symbolic links too, in the work tree and free of empty, `.`, `..`, `.git` and `.keelume` components (ASCII
  case-insensitive after NFC), else exit 3; a changed product path with such a component is VIOLATION `protected_path`.
  No component of an `output` or WP `allowed_paths` entry may be a symbolic link in the head or on disk when running.
- STORE-03 Record digests are lowercase hex SHA-256 of decoded content, blind to comments, key order, layout
  and line endings; `policy_digest` covers `keelume.toml` and INV, PLAN, WP and DEC records. A decision binds an INV's
  digest without `[[exceptions]]`.
- STORE-04 Record writers except `init` lock `<root>/.keelume.lock` (exit 3 after 10 s without it) and
  preserve concurrent records. `DEC-NNNN` takes the next free number from `0001`. A receipt ID is `EV-` and the
  first 12 hex digits of the digest of its `check_id` to `raw_sha256`. Neither is rewritten.
  Reports and receipts are staged together and replaced atomically per file.
  If a staging name is occupied when a writer attempts to create it, the writer exits 3.
  Staging and cleanup leave pre-existing staging entries intact.
  A second concurrent `--run` in one work tree exits 3. Separate work trees can run against the same external root.
- STORE-05 An INV's `revision` never falls from the root's base to head side and rises with any change but to
  check lists or `[[exceptions]]`, else VIOLATION `revision_not_raised`.
- INIT-01 `init` creates the root (`--in-repo`: `.keelume/`) with only `keelume.toml`: `id = "project"`, the
  binary's version as `min_keelume_version`, `[review_seats] default = ["review"]`; exit 0, and reruns change no byte.
- STATUS-01 `status` lists record digests, exception states and pending items (not PASS in `check`), exit 0.
  An INV with exceptions also shows the `bound_digest` without them, for writing a decision.
  `--compact` prints `policy_digest`, `pending_count`, `blockers` (first 10 by ID), `truncated`, `next_permitted`
  (`check`, plus `review` for `--role verifier` or `decide` for `--role owner`) and `next`
  (`check`, or `decide` on pending `unauthorized_*`, else `review` on only `missing_seat` or `stale_review`).
  Only with `--compact`, `--coverage` appends `coverage`. Count obligations as `total`, `verified` (PASS with evidence,
  including reuse), `waived` (PASS by exception) and `unresolved` (not PASS). Findings count in pending, never coverage.
## Product snapshots, commitments and waivers
- CHECK-01 `--base` defaults to `HEAD`, `--head` to `WORKTREE`: index, unstaged edits and untracked files
  hidden by neither Git nor `ignore` paths (which never hide tracked or staged files). `tree_sha` is the Git tree of the
  head's files but `.keelume/` and `.keelume-local.toml`. Read the in-repo root at both refs. Keep Git's selected index
  byte-identical. At each write, protect its entry, direct link target and initial and current resolved locations.
  Exit 3 if an output, marker, receipt, report or lock would replace it or occupy its missing path (file or directory).
  Leave each missing parent of the selected index available as a directory. Compare missing names under the same
  existing ancestor by component using NFD, lowercase, uppercase and NFC on every host. For an existing index, protect
  the exact locations above. A static pinned check needs no index file. Before locking the work tree a run requires
  a file at both the selected entry and Git's resolved path. A bad ref exits 3.
  With assume-unchanged, skip-worktree or unmerged entries report INCOMPLETE `hidden_index_entry`.
  When judging or running in the work tree, tracked or staged `.keelume-local.toml` exits 3. Submodules with modified
  or untracked files are INCOMPLETE `dirty_submodule`; a gitlink records only a commit.
- CHECK-02 Unconfigured (no root named, no `.keelume/` on either side), `check` exits 3, or 0 with verdict
  `OBSERVED` and `policy_digest` `null` under `--allow-unconfigured` unless using `--all-plans` or `--explain-receipt`.
  With a root, `--allow-unconfigured` is inert. A root on the base side alone exits 3.
  With a configured root, if the head has neither an active INV nor an active Plan, add INCOMPLETE
  `no_active_commitments` on the project ID, regardless of selection. Still judge every selected obligation
  (WORK-01). Each active INV surface is an obligation
  `<INV>/<surface>`, PASS without a `missing` gap, else as its worst (EVID-02; `no_evidence`: a check without input).
- CHECK-03 An exception's `decision` must exist (else exit 3) and be a live `exception` on its INV with equal
  `scope`, dates, current `target_revision` and STORE-03 `target_digest` (else VIOLATION `unauthorized_exception`).
  The scope labels the INV-wide waiver. Decisions are live unless a `withdraw` targets them. At
  `as_of` it is `upcoming` or `expired` (notices) or `active` (`valid_from` to `expires_on` inclusive). An active,
  authorized one waives every surface of its INV (PASS, empty `input_indices`); two active on one INV and `scope`
  are CONFLICT `overlapping_exceptions` (decision chains as `witnesses`, shared dates as `overlap`).
## Check execution and output
- RUN-01 `--run` needs head `WORKTREE` or a clean checked-out `HEAD` (else exit 3). Only these violations
  prevent execution: `protected_path`, `out_of_scope`, `unauthorized_change`, `unauthorized_exception`,
  `revision_not_raised`, `decision_changed`, `withdrawal_mismatch`, `evidence_changed` and `issue_changed`.
  Evidence gaps and failures allow retry. `open_finding`, `open_issue` and `unmet_dependency` prevent PASS but allow
  checks to run and write receipts.
  Run each check of unwaived obligations once in byte order, as an argument vector without a shell, at the work tree
  top. Read its `output`, else stdout. Before execution
  remove an existing output only if Git ignores it and neither HEAD nor the index tracks it. Otherwise exit 3.
  Protect ASCII case aliases on every host and other spellings that resolve to the same file on disk, even after
  a case-only rename. Never use the top-level local settings file as output.
  Check all scheduled outputs and attempt markers against the index (CHECK-01) before the first command and
  recheck each pair before its command. A conflict exits 3 before writing that marker or removing that output.
  Only a regular file with no symbolic link in its path after execution can supply file evidence.
- RUN-02 A timeout kills the direct child, its run ending within 5 s. Limit evidence to 4 MiB, whether a file
  or stdout. Discard stderr and, with `output`, stdout regardless of log volume. A run is
  INCOMPLETE, crediting nothing, on `not_run` (no start or decodable output), `timeout`, `signal`, `output_truncated`,
  `unreaped` (pipes open 5 s past exit) or `command_failed` (nonzero exit, no failure). After each child, a change to
  the product tree (unignored output too), hidden entries, local ignores or dirty submodules gives `tree_changed`;
  a changed policy read from disk gives `policy_changed`. Either stops execution and voids all runs of this invocation.
  Other runs on a clean `HEAD` (its tree, no hidden entries or dirty submodules) write a `keelume-receipt` v1 with
  the host's `execution_env`, including failed cases. Receipts use compact JSON. Skip those over 4 MiB with a
  `receipt_too_large` notice. An existing ID with different bindings or normalized results stays untouched and
  unselected (`receipt_mismatch` notice). Neither notice alters the run verdict. A different commit alone is fine.
  `--report-dir DIR` writes `DIR/keelume-report.json` and `.md`. Before execution and again before writing, exit 3 for
  a directory in either file's place, a non-directory parent, unresolved `..` or a destination in the governance root.
  Compare names as in STORE-02 even when the root is absent. Writing reports leaves the product tree unchanged
  when the files are outside the work tree or both untracked and ignored by Git.
- RUN-04 With `--report-dir`, exit 3 if either report would replace any supplied `--evidence` (including a duplicate or
  receipt), the `--evidence-map` or a native `output` declared at head, even for a blocked, unscheduled or unrequested
  check. Resolve arguments from the caller's directory and outputs from the product top. Protect the source entry
  and its resolved file. A report replaces its final link itself. Separate names for one file may be replaced.
  Resolve existing parents of absent names and compare the remaining names exactly. An absent output is allowed,
  as is an unrelated dangling output link on a pinned read. Exit 3 if a required location cannot be determined.
  Check before execution, then compare the destinations against both initial and current locations before publishing.
  Protect the index (CHECK-01) from reports even without a policy or `--run`. Check reports before execution and
  all destinations including receipts before publication. On refusal publish no reports or receipts. A late refusal
  cannot undo a child or its attempt marker.
## Evidence, receipts and case matching
- EVID-01 `--evidence CHECK=PATH` adds native output even for names starting with `-`. Use `receipt=PATH`
  for a receipt. Head-side receipts count automatically under RUN-03 unless `check --no-auto-receipts` is set.
  With that flag, only explicit inputs and current runs supply obligation evidence. Still validate and guard
  stored receipts, honor them for REVIEW-03 and record new attempts and receipts as usual.
  Disabling automatic credit leaves `governance_changes` intact. When `--head` names a commit, read in-repo policy
  and stored receipts at that commit. An external root supplies both from disk even with `--head HEAD` (GEN-04).
  Exit 3: a check undeclared or named `receipt`, an unreadable or malformed input. Receipts credit on equal `tree_sha`,
  `check_id`, `check_digest` (`[checks.<name>]`), `execution_env`; a check's inputs equal in `raw_sha256` and results
  count once. See CHECK-09 for source priority.
  An explicit evidence file over 4 MiB exits 3 with `keelume: an evidence input exceeds 4 MiB`, without a path.
  A native report alone has no binding to the product tree.
  Stored and supplied receipts require `EV-` plus 12 lowercase hex digits, 64 for each SHA-256, 40 or 64 for each Git
  object ID and counts matching results. These checks establish consistency only. Receipts are unsigned.
- RUN-03 A check scheduled under CHECK-08 takes no automatic history. Explicit inputs still expose conflicts
  and cannot supply cases missing from that run, even if it never starts, yields no usable input or is voided.
  A blocked run schedules no checks.
  The following automatic selection applies only without `--no-auto-receipts`. On WORKTREE, `check` and
  `status` automatically credit only the latest local attempt's receipt per root, tree, check ID and digest, OS and
  architecture. Starting an attempt clears that selection until it leaves a receipt. An interrupted or timed-out run
  cannot revive an earlier pass.
  Renaming a checkout with its Git directory keeps its in-repo selection. External roots are keyed by resolved path.
  A commit head or a checkout with no such attempt uses all matching receipts of its own head side. An explicit
  receipt is always judged under EVID-01.
- EVID-02 Each `<check>:<case>` entry and `required_ids` case of a named check must be reported once, passed;
  a bare `<check>` needs cases, all passed. Failed: VIOLATION `failed_case`. INCOMPLETE: absent (`missing_required_id`);
  skipped, errored, cached or unfinished (`not_executed`); twice in one input (`ambiguous_locator`); no cases
  (`no_cases`). Inputs disagreeing: CONFLICT `contradictory_evidence` (see CHECK-10).
  Report ambiguity separately. Keep the conflict, failure or non-execution of the unambiguous inputs.
  PASS with failed cases in credited inputs adds one `unlisted_failed_case` notice per affected check.
  Show its check ID in all formats. Exit remains 0. A selected pass does not certify the entire test suite.
- EVID-03 `junit` (cargo-nextest, pytest, vitest) needs a `testsuites` or `testsuite` root. Read only each
  testcase's own unqualified `name`, `classname` and `status` attributes, regardless of order. Use the decoded
  values without trimming or changing case. Require a nonempty `name`. Cases are `<classname>::<name>` or
  the name alone if `classname` is absent or empty. A `<failure>` fails, else `<error>` errors, else `<skipped>`
  (xfail too) or a `status` of exactly `disabled` skips the case. Otherwise it passes.
  `go-test` (`go test -json`) names tests `<Package>::<Test>` by final action. Every event needs a nonblank `Action`,
  every test a nonempty package and every pass a final package action.
  Unfinished tests, tests in a package with a Go `(cached)` result summary and packages failing without a failed test
  (case `<Package>`) are `not_executed`. An entry `E` names each case whose ID is `E` or ends in `::E`.
  `cratelens-v2` output is one case (`:<case>` entries exit 3),
  passed on `schema_version = 2`, `gating = true`, `verdict = "PASS"`, failed on `"VIOLATION"`, else `not_executed`.
- EVID-04 `check --evidence-map FILE` requires `--head REF` resolving to a commit and at least one native
  `--evidence CHECK=PATH`. It implies `--no-auto-receipts` (also allowed explicitly). Reject `WORKTREE`, `--run`
  and `receipt=PATH`. FILE holds at most 4 MiB of JSON with one or more `inputs` rows, as in
  `{"schema_version":1,"commit_sha":"<full head ID>","inputs":[{"check_id":"unit","raw_sha256":"<digest>"}]}`.
  Require exactly the fields shown, each once with the type shown. Reject positional arrays in place of objects.
  Match integer version 1 and the full resolved head ID. Pair each native argument's check ID with the lowercase
  hex SHA-256 of the exact report bytes. Before deduplication, match all pairs and their counts to the map in any order.
  Invalid usage, map errors or mismatches exit 3 without echo, reports or receipts. Otherwise judge as usual.
  Trust depends on an independent map producer. Keelume does not authenticate the producer.
## Authorization, scope and decisions
- GUARD-01 A modified `keelume.toml` needs a live `amend` of the project ID with its new digest, a modified
  INV (beyond `[[exceptions]]`) one with its new `revision` and digest, a deleted or `withdrawn` INV a live `withdraw`
  bound to the base INV's revision and STORE-03 digest, else VIOLATION `unauthorized_change`. Altered DECs and EVs
  are VIOLATION `decision_changed` and `evidence_changed`.
  With a governance base, if a `withdraw` ID is absent from the base decisions and its target is a head decision,
  `target_digest` must match that decision's STORE-03 digest. Otherwise report VIOLATION `withdrawal_mismatch` on
  the withdrawal ID. The withdrawal still takes effect by target ID under CHECK-03.
- WORK-01 By default select all active Plans and WPs. Otherwise take the union by ID of `--plan` (the Plan and its
  active WPs) and `--wp` (the WP). WORK-04 defines the selection with `--all-plans`. Check the requirements of
  selected Plans and those owned by selected WPs. Keep INVs. Active Plans avert `no_active_commitments`.
  Each selected requirement surface is an obligation `<REQ>/<surface>` over its positive and negative entries.
  INCOMPLETE: no active or done owner (`unowned_requirement`), no positive or negative entry, or a surface
  without one (`unpaired_requirement`).
  With an active Plan but zero selected obligations, add notice `empty_selection` on the project ID.
  An obligation without evidence or covered by a waiver still counts.
- WORK-02 Exit 3: a requirement owned twice, no entries at all, a surface outside `surfaces`, an entry in
  both `in_scope` and `out_of_scope`, a `depends_on` cycle. A selected WP with a direct dependency whose status
  is not done gives VIOLATION `unmet_dependency`. From selected WPs and done owners of selected requirements,
  follow dependencies marked done. For each unselected done WP B reached this way with a direct dependency C
  whose status is not done, add one `unfinished_prerequisite` notice on `B -> C`. Keep the original selection.
- WORK-03 With WPs selected, changed product paths (both rename sides) must lie by whole components in their
  combined `allowed_paths`, else VIOLATION `out_of_scope`. A path in two selected WPs gives notice `collision`.
  A change to a tracked submodule commit counts even when Git is configured to ignore the submodule.
  In every WORKTREE snapshot, including clean and stability checks, local `ignore` cannot hide Git-visible files
  under the `allowed_paths` of any active WP or any WP named by `--wp`. Git's own ignores still apply.
  Match the spelling Git indexes, including for untracked files under a directory renamed only in case. Staging
  the same content there changes neither `tree_sha` nor review freshness. CHECK-01 still protects the real index.
- WORK-04 `check --all-plans` requires a configured root and at least one `--wp`. Reject `--plan`, an unknown
  or withdrawn WP or a named WP with a withdrawn parent (exit 3). Select all active Plans, each named WP's
  parent (including done) and only the named WPs, once each. Also keep the requirements owned by every active
  WP even under a done or withdrawn parent. Ownership alone adds no WP, parent or sibling requirements.
  Judge seats, open issues and dependencies for the resulting selection (REVIEW-02, ISSUE-01, WORK-02).
  Keep global guards, blocking findings and WORK-03 visibility. Only named WPs grant paths and count for collisions.
  Add notice `all_plans` on the project ID and one `omitted_active_wp` on each omitted active WP.
  For each such WP covering any changed path also covered by a named WP, add one INCOMPLETE `unselected_overlap`
  on that WP. This allows execution. Changes outside the named WPs still give `out_of_scope` and block execution.
- GUARD-02 STORE-05 and GUARD-01 cover PLAN and WP files. New Plans and WPs need a live unscoped
  `approve` for the current revision and digest. STORE-05 also covers issues. Issue changes follow ISSUE-01.
- IMPACT-01 `impact` reads the root at `BASE` and `HEAD` of its repository (bad ref: exit 3), printing per INV
  and requirement both sides' `requirement_digest` and `verification_digest` and a `class`: `unchanged`,
  `verification_only_changed`, `requirement_changed` (also if new), `removed` (absent or withdrawn) or `unknown` (a side
  not decoding: exit 2; else 0). The first digest covers `id`, `revision`, `statement` or `summary`, `beneficiaries`,
  surfaces and `[[exceptions]]`, the second check lists and the `[checks.<name>]` named, nothing else.
  JSON holds `entries` by ID with `base` and `head` digest pairs (null if absent), `class`, and lists `unknown_sides`.
- DECIDE-01 `decide` writes `decisions/DEC-NNNN.toml` from its flags and the target's current `revision` and
  digest, printing the ID, exit 0. Exit 3, writing nothing: an unknown target; `exception` or `release` without
  `--scope`; `exception` without `--valid-from` and a later `--expires`; `rebind` without `--rebind` or ISS target.
  Both readers and writers require STORE-01 names for `by` and `target`, nonblank `reason` and any supplied `scope`,
  and valid calendar dates. Only `rebind` accepts `rebinds` and requires at least one pair of names. Violations exit 3.
  A stored decision may name a target that no longer exists. `decide release` records a decision only.
## Reviews and issues
- REVIEW-01 `review` replaces only `reviews/<target>/<seat>.toml`, recording the target's `revision` and
  digest and both digests of each requirement it owns or holds; it prints that path, exit 0. `--spec-only` (the `--plan`
  default) records `spec`, `--candidate REF` (the `--wp` default, `HEAD`) `implementation` and REF's product `tree_sha`.
  WP implementation reviews store `reviewed_scope_digest` over the recursive Git entries under `allowed_paths`.
  A symbolic link in any component of those paths in the candidate commit exits 3 before replacing the seat.
- REVIEW-02 A Plan needs the `default` seats, a WP those of its `risk_tags` (none: `default`); unknown seats
  exit 3. A seat is met by a review passing both conclusions with all digests current, for a WP an `implementation`
  whose files under `allowed_paths` at `reviewed_tree_sha` equal the candidate's; else INCOMPLETE `missing_seat` or
  `stale_review`, but a current `fail` is VIOLATION `review_failed`. A target author, or an actor holding another of its
  seats, cannot review: `review` exits 1 writing nothing, `check` reports VIOLATION `self_review` or `reviewer_reused`.
- REVIEW-03 `--finding` takes one JSON object per finding. Malformed data, an `obligation` outside the target,
  an undeclared `check` or unsupported closure exits 3 without writing. Match by target and finding ID across seats.
  Keep the obligation `<REQ>/<surface>` and its optional entry `check` fixed. A blocking finding must name the entry
  if the positive and negative lists together use more than one check ID (exit 3 on read or write if omitted).
  For `resolved`, `resolution_ref` names one stored EV credited under EVID-01 for the candidate tree and host.
  That EV alone must pass EVID-02 for the specified entry or, if omitted, the whole obligation.
  `invalidated` needs a live `approve` binding the target revision and digest, scoped to the finding ID.
  A blocking closure at head stands across trees and hosts if the same finding was blocking at base and its
  `status`, `resolution_ref`, `obligation` and `check` are unchanged. Validate new or changed closures against
  the head. Current obligations still require their own evidence and fresh reviews. An open or unsupported
  blocking finding gives VIOLATION `open_finding`. A blocker open at base persists until backed even if its
  finding, review, obligation or WP disappears or the WP becomes done. A known finding may be invalidated
  after its obligation disappears.
- ISSUE-01 An `open` issue whose `current_binding` is a judged INV, Plan, requirement or WP is VIOLATION
  `open_issue`; a `deferred` one needs `reason` and `revisit_conditions` (else exit 3) and `status` lists it. From the
  base side, a changed `origin_ref` or `user_origin`, a deleted issue, `current_binding` moved without a live `rebind`
  on it naming that `from` and `to`, or `withdrawn` without a live `withdraw` is VIOLATION `issue_changed`.
  Bind rebinds to the new version and withdrawals to the base version. Full status lists deferred IDs in `deferred`.
## Comparison and evidence summaries
- CHECK-04 Text and Markdown `check` reports open with `comparison: BASE -> CANDIDATE` for the product.
  Show resolved full commit IDs, labeling the default or explicit HEAD base as `HEAD (<id>)`. A work tree candidate
  reads `WORKTREE`. Never echo other ref names. For an external root, add `governance: external HEAD -> WORKTREE`
  or `governance: no external base -> WORKTREE` when no base policy exists. Do not disclose the directory.
- CHECK-05 Next show `verdict`, then `violations` and its count. List each VIOLATION finding by code and
  subject, then one `failed_case` per obligation with at least one failing gap, naming the obligation. Keep these
  visible even under INCOMPLETE or CONFLICT. Quote subjects and IDs as JSON strings. `incomplete_obligations`
  counts obligations judged INCOMPLETE. The two counts can overlap. Show
  `evidence_inputs: current_run=N imported_report=N same_commit_receipt=N other_commit_receipt=N`.
  Count each effective input once, including failures, using zeros without inputs. Count both import sources
  under `imported_report`. Count receipts by CHECK-09 relation, appending `unknown_commit_receipt=N` only when
  nonzero. Use bullets for this opening in Markdown.
- CHECK-06 In text and Markdown, immediately after `evidence_inputs` show `evidence_map_sha256: <digest>` only
  with `--evidence-map`. Use bare lowercase hex SHA-256 of the exact map bytes. When the root has Plans or WPs,
  show `selection: default [IDs]` (`explicit` for any `--plan` or `--wp`). Show selected Plan and WP
  IDs once each in byte order as a compact JSON array, in a code span in Markdown. An empty set reads `[]`.
  Only with `--all-plans`, end the opening after selection with `omitted_active_wp: [IDs]` then
  `unselected_overlap: [IDs]`, listing the respective WORK-04 subjects in the same array format and order.
  After one blank line show schema version, trust tier, base and head explicit flags, base policy presence,
  external base SHA for an external root and receipt reference SHA for WORKTREE (including nulls). Then show
  governance changes, policy digest, counts, tree and date, followed by sections for execution, inputs,
  rejected receipts, obligations, findings and notices, even if empty. Prefix input details with `[i]` from zero.
  Only `--explain-receipt` adds a final `receipt_comparison` section with the CHECK-13 object.
  In Markdown render quoted subjects, obligation IDs and detail records including indices as inline code,
  using delimiters longer than any enclosed backtick run. Saved Markdown matches Markdown stdout.
- CHECK-07 `comparison` gives full product `base_sha`, `head_sha` (null for WORKTREE) and `receipt_reference_sha`
  (head commit, or the checked-out HEAD for WORKTREE, null when unavailable). `base_explicit` and `head_explicit`
  report flag presence, including explicit defaults. `external_base_sha` is the full external HEAD, even when
  it lacks a policy, else null for an unborn or in-repo baseline. `base_policy_present` means the base had a root.
  `selection` is null only on OBSERVED. Otherwise give `mode` and `targets` as in CHECK-06, including implicit WPs
  and an empty array even when no work exists. A WP alone omits its Plan. With `--all-plans` include the WORK-04
  Plans and named WPs as `explicit` targets. Read `obligations` for the full set of checked requirements.
- CHECK-08 `execution.run` is the first applicable state in order. Without `--run` use `not_requested`, on OBSERVED
  `unconfigured`, on RUN-01 refusal `blocked`, without unwaived checks `no_checks`, otherwise `attempted`.
  `auto_receipts_enabled` reflects the effective option, false with a map, regardless of actual reuse.
  `checks` is empty unless attempted. List each scheduled `{check_id, outcome}` in execution order. Use `retained`
  for usable output including failures, else the RUN-02 error code. A start failure counts as an attempt.
  On `tree_changed` or `policy_changed` name the triggering check in the finding, mark every usable run `voided`,
  keep earlier and current errors and mark the remaining schedule `not_attempted`. Preserve supplied evidence.
- CHECK-09 `evidence_map_sha256` is the validated map's raw digest or null. List effective `inputs` sorted by
  `check_id`, `raw_sha256` of native bytes (or the digest in a receipt), then normalized results in sequence.
  Within equal groups prefer this run, native import, same-commit receipt, then other receipts. Prefer explicit
  over automatic only within a receipt tier. Report `source` as `current_run`, `mapped_import` with a validated map
  or `unbound_import` without, `explicit_receipt` or `automatic_receipt`. Set `receipt_relation` to null for runs
  and native imports. For receipts give `same_commit` or `other_commit` relative to `receipt_reference_sha`,
  `unknown` if that reference is null. Each row ends with `counts` (`passed`, `failed`, `skipped`, zeros for
  no cases). Overall counts sum all rows, even uncited ones, and are null without rows.
- CHECK-10 Each obligation gives `id` (`<INV or REQ>/<surface>`), `verdict`, `input_indices`, optional
  `witness_input_indices`, `missing` (`{code, id}` gaps), `witnesses` (exception chains only) and `overlap`.
  Use distinct increasing zero-based integer indices into this report's inputs. Cite all rows of the named checks
  even on incomplete obligations, none on waived obligations. Only for contradictory evidence include witness
  indices, the union of cited rows participating in conflicts. Exclude ambiguous groups for the affected case.
  List conflicting cases in `overlap`, shared dates for exception conflicts. Keep empty lists except witness indices.
- CHECK-11 List only explicitly supplied, well-formed receipts rejected for EVID-01 credit in `rejected_receipts`,
  in argument order. Give `evidence_ordinal` (one-based among all `--evidence` arguments) and all applicable
  `reasons` in order, `unknown_check` or `check_digest_mismatch`, then `tree_mismatch`, then `environment_mismatch`.
  Omit rejected values, eligible duplicates, automatic history, closure-only evidence and unevaluated receipts
  on OBSERVED. Rejections alone add no finding and change no verdict.
  Only a separate CHECK-13 comparison shows the requested receipt's declared fields.
- CHECK-12 Only with `check --coverage`, insert `cases` after each obligation's `input_indices` in every format.
  List each declared locator and each named check's `required_ids` once per obligation, ordered by check then case.
  Each row gives `id` (`<check>:<case>`), its EVID-02 `verdict` including RUN-03 gaps and `matches`. List matching
  `{input_index, outcome}` in increasing CHECK-09 index order, using receipt outcomes or null for ambiguity in one
  input. With no matches give an empty list. Imports cannot fill a gap in a check scheduled under CHECK-08.
  Waivers and exception conflicts give empty `cases`. A bare check contributes only its required IDs. Keep CHECK-10
  citations, verdicts, counts and exits unchanged. An empty required ID on `unit` gives `unit:`, distinct from
  the bare check `unit`.
- CHECK-13 `check --explain-receipt PATH` compares one EVID-01 receipt with the candidate. Exit 3 for no policy
  even with `--allow-unconfigured`, for `--run`, `--report-dir` or an unreadable or malformed receipt or one over 4 MiB.
  Leave the original report, exit, index, attempts and receipts unchanged. The comparison adds no input, rejection,
  map assignment or REVIEW-03 proof. The same receipt keeps any independent role as evidence.
  Append its declared `id`, `check_id` (null if undeclared), `commit_sha`, `tree_sha`, `raw_sha256`,
  `identity_mismatches` (all CHECK-11 reasons in order) and `changes` in that order. A different commit alone
  adds no reason. An empty list does not establish credit, recency, authenticity or success.
  When the selected product base (default HEAD) stripped as in CHECK-01 matches the receipt's tree, give
  `changes` as `{path_count, md_suffix_count}`. Count changed product paths to the candidate, including deletions,
  both rename sides, mode changes, links and WORK-03 visible files. Exclude both reserved names and their contents.
  Count exact `.md` suffixes case-sensitively, regardless of effect. Add no path names.
  Give null when the base tree differs or cannot be confirmed, a changed product path is invalid UTF-8, or
  WORKTREE reports hidden entries or dirty submodules. Keep ordinary ref and configuration errors.
