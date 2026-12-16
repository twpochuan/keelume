# Keelume acceptance corpus
These pairs test [REQUIREMENTS.md](REQUIREMENTS.md) using the compiled `keelume` in fresh Git checkouts.
Run the control `C` and each negative `N` separately. `-> n` is the exit code. Report any code that follows it.
Repeat with a canary checkout path, root path, user name and environment value. No output or written file may
show them. The Waived and Planned fixture variants are opt-in.
## Fixture
`demo` ignores `out/`; `B` holds `emit.py`, `src/a.rs` and `.keelume/`; `H`, checked out, edits `src/a.rs` on it.
Variants change `B`; `status` shows digests; `--as-of` is 2027-01-15. `check` is `keelume check --base B --format json`.
- `keelume.toml`: as `init` writes it, with `id = "demo"`, `min_keelume_version = "2.0.0-dev.0"` and the extra seat
  `authority = ["review", "security"]`. `[checks.unit]` runs `["python3", "emit.py"]`, `format = "junit"`,
  `output = "out/unit.xml"`.
- `INV-001`: `active`, `revision = 1`, `api = ["unit:demo::ok"]`, `worker = ["unit:demo::deny"]`; Waived: `EXC-001`,
  scope `window`, 2027-01-02 to 2027-01-31, backed by the matching `exception` decision `DEC-0001`.
- `out/pass.xml` passes JUnit cases `demo::ok`, `demo::deny`; `fail` and `skip` variants change `demo::ok`; `emit.py`
  copies one (default `pass`) to `out/unit.xml`; "with `pass`" adds `--evidence unit=out/pass.xml`.
- Planned: `PLAN-001` and `WP-001` by `alice`; `REQ-01` on `api` (positive `unit:demo::ok`, negative `unit:demo::deny`),
  owned by WP-001 with `allowed_paths = ["src"]`; `bob` passes both `review` seats last in `B` and at each `H`.
## Command line and host checks
- P01 (GEN-01, GEN-02) C: `--help`, `-h` -> 0, usage naming `doctor`, no unshipped command; `-V`, `--version` -> 0,
  `keelume <version>`. N: no argument, `nosuch`, an unshipped command, `--version --help`, `doctor x`, a non-Unicode or
  canary argument -> 3, stdout empty, stderr only GEN-01's line.
- P01a (GEN-01, GEN-03, GEN-04) C: outside Git with empty PATH, each command plus `-h` or `--help` -> 0,
  identical usage for that command, exact options and repeatable forms, empty stderr. In a checkout with invalid
  records and a private root override, get the same pages, no private values, no commands started and no writes.
  N: `help`, `help check`, `--help check`, `nosuch -h`, `review -h -h`, `check --help --run`, `init --in-repo -h`
  and `decide amend --help` -> 3 with GEN-01's line, empty stdout and no side effects.
- P01b (GEN-01, INIT-01, CHECK-01, EVID-02, RUN-03) C: in a fresh project with HEAD, apply the `init` help
  example. Git ignores `reports/tests.xml` and `.keelume-local.toml` at the root but leaves `reports/summary.py`,
  `src/reports/tests.xml`, `src/.keelume-local.toml` and `src/reports/search.py` visible.
  With just the named case passing in a JUnit report, import without automatic receipts -> 0.
  N: replace it with a different passing case -> 2 `missing_required_id` for the example's required case.
  Restore the original input -> 0. With HEAD distinct from the target branch, compare the defaults in `check` help
  to the actual report. Check reuse against explicit inputs alone, and a blocked run with a known violation (P25).
  Compare the successful pinned run's EV with automatic credit off -> 2, no identity mismatch. Add `--run` or
  `--report-dir` -> 3, no execution or report files.
- P01c (GEN-01, WORK-03, RUN-01, RUN-02) C: Planned, `emit.py` fails a case if a sibling setting disables it.
  Ignore only `/.example-tool/cache/` for this tool. Run -> 0, add cache, lookup -> 0, same tree, automatic receipt.
  Two runs with separate external report directories -> 0 each. Waived: confirm zero pending with no execution.
  N: add `.example-tool/config.toml` disabling the case. Run -> 2, `out_of_scope`, blocked. Hide it with local
  `ignore`. Lookup -> 0 with the earlier receipt, then `--head HEAD --run --no-auto-receipts` -> 1 on the same tree.
  Separately, save reports in a visible directory outside WP scope -> 0, next run -> 2, blocked on both reports.
  Check the help warnings.
- P02 (GEN-03, DOCTOR-01) C: on each target, offline outside Git, `doctor` -> 0 with exactly its three lines. N: no
  `git` on `PATH` -> 3, stderr `keelume: Git is unavailable`.
## Setup, records, waivers and status
- P03 (INIT-01, GEN-04, CHECK-02) In `demo` lacking `.keelume/`, `check` -> 3, with `--allow-unconfigured` 0 `OBSERVED`.
  C: `init --in-repo` -> 0 writing only `.keelume/keelume.toml`, rerun bytes kept; `check` -> 2 `no_active_commitments`,
  flag or not. N: outside Git, `--governance-dir src/gov`, a missing `KEELUME_DIR`, or `.keelume/` only in `B` -> 3.
- P04 (GEN-05, CHECK-02) C: Waived -> 0 with GEN-05 key order, `advisory-in-repo`, `counts` `null`, PASS citing `[]`,
  JSON alike on all targets, verdicts in all formats; default `as_of` today (UTC). N: no Waived -> 2 `no_evidence`.
- P05 (CHECK-03, GEN-02) C: Waived at 2027-01-02 and 2027-01-31 -> 0. N: 2027-01-01 -> 2 `upcoming`; 2027-02-01 -> 2
  `expired`. A withdrawn `DEC-0001` or a different `expires_on` -> 2 with `unauthorized_exception` (1 with `pass`).
  No `DEC-0001` -> 3. A second backed, active `window` exception -> 2 `overlapping_exceptions`.
- P06 (STORE-05, STORE-03, GEN-05) C: Waived; `H` raising INV-001 to `revision = 2` with a new `statement` and a live
  `amend` `DEC-0002` plus a new matching waiver decision -> 0; CRLF, comments and key order change no digest.
  N: `revision = 1`, matching decisions -> 1 `revision_not_raised`. Keeping the old waiver at revision 2 with `pass`
  -> 1 `unauthorized_exception`. Changing only a check list also invalidates the old waiver's digest.
- P07 (GEN-03, GEN-04) C: Waived, its root committed in another Git work tree at the canary path, named by flag or
  `KEELUME_DIR` -> 0, `external-governance-dir`. N: an invalid INV-001 there, or that root outside Git -> 3.
- P08 (STORE-01, STORE-02) C: Waived with `.keelume-local.toml` `ignore = ["tmp"]` -> 0. N: `schema_version = 2`
  (`unsupported_schema_version`), an unknown field, `id = "INV-002"` in INV-001, surface `a.b`, `worker = []`, an empty
  `[surface_checks]`, `command = []`, `default = []`, `min_keelume_version = "99.0.0"`, `output = "../o.xml"` or
  `"out/.GIT/o.xml"` -> 3 naming the file; `H` adding `src/.Keelume/x` or `src/.<U+212A>eelume/x` -> 1 `protected_path`.
- P08a (STORE-01, GEN-02, GEN-03, IMPACT-01) C: `check --run --report-dir out/reports` -> 0, lookup credits the EV.
  N: append a comment with multibyte UTF-8, then a private `cwd`, mistyped timeout, duplicate `format`, `bad = ]`
  or unclosed array to `keelume.toml` with LF or CRLF. Rerun -> 3, only
  `keelume: keelume.toml: invalid TOML record near line 14`
  on stderr, no command, reports and EV unchanged. Repair -> 0, identical lookup. Omit the line for a missing
  project ID, a missing command in a multiline inline table, an unclosed string ending on a blank line
  or a numeric `format`.
  With version 2, bad syntax still gives a line, unknown fields give `unsupported_schema_version`.
  A bad format name in B alone -> 3 with B's line on check, 2 with unknown base on `impact B HEAD`.
- P09 (STATUS-01) C: Waived, `status` -> 0 listing INV-001 and its `active` exception; `--compact` prints only its six
  keys, `next_permitted = ["check"]`, `next = "check"`. N: 11 pending surfaces give 10 `blockers`, `truncated = true`;
  no root -> 3. `DEC-0001` withdrawn gives `next = "decide"`; Planned with P11's receipt and
  `risk_tags = ["authority"]` gives `"review"`, without it `"check"`.
- P10 (CHECK-01) C: Waived with `src/a.rs` edited unstaged -> 0, `tree_sha` not `H`'s, `.git/index` unchanged; untracked
  `tmp/x` under `ignore = ["tmp"]` keeps `tree_sha`. N: staged `tmp/x` changes it; assume-unchanged, skip-worktree or
  unmerged entries -> 2 `hidden_index_entry`; `--base nosuch` -> 3; a `.Keelume/` root -> 3 on any host.
- P10b (CHECK-01, RUN-01, RUN-02, RUN-03, RUN-04) C: run beside an ignored alternate index. Replace
  separate report links to the index -> 0, staged content intact. N: a scheduled output or report would replace the
  index entry or target -> 3 before any attempt, even with a missing producer, pinned import or unconfigured check.
  Redirect the index to or under a later output or report, to a pending receipt, or under the receipt lock -> 3.
  Keep Git usable and both indexes intact. Only checks already attempted can lose credit for earlier results.
  A lock or report would occupy a missing index, its case alias or a missing parent, or create a directory at the
  index -> 3. Reject a missing entry before locking even if Git's absolute path names a file. Allow a sibling name.
  Protect a marker link used as the index, but allow the opposite direction. Opening an existing lock preserves it.
  C: without reports, an inaccessible native output gives `not_run`. An output below an existing index also fails.
  In both cases the next check runs and a later lookup cannot reuse the failed check's earlier pass.
- P10c (CHECK-01, RUN-04) A check moves the caller's ignored subdirectory. C: an unrelated link at the new
  location cannot block a safe report -> 0. N: the report would replace the relative index link -> 3, no new
  reports or receipts. A pinned lookup from outside the work tree also protects the caller's index link.
## Execution, evidence and authorization
- P11 (RUN-01, RUN-02, STORE-04, CHECK-08) C: `check --run --report-dir out/r` -> 0, `attempted`, `emit.py` once,
  `retained`, one receipt per STORE-04 unchanged on rerun and `out/r/keelume-report.json`, `.md` matching stdout in
  each format. Waived -> `no_checks`, nothing runs. N:
  `--run --head B` -> 3; `H` adding `src/.Keelume/x` -> 2 keeping `protected_path`, nothing run; `out` a link to `.git`
  -> 3, nothing deleted; the root's lock held 15 s elsewhere -> 3 after 10 s, no receipt.
  A file at either report's staging path, or a directory at the first and a file at the second -> 3 after
  `emit.py` runs once. Keep both old reports and all pre-existing staging entries. Leave no new staging file
  or receipt. Clear the collision and retry -> 0, both reports and one receipt.
- P12 (RUN-02) C: `timeout_seconds = 5` -> 0 under `--run` even with 5 MiB of logs alongside a valid file. N, each
  -> 2, no EV: sleeping 60 s (`timeout`, in 10 s), exiting 1 (`command_failed`), writing `src/n.rs` (`tree_changed`),
  5 MiB of file or stdout evidence (`output_truncated`), leaving a child on stdout (`unreaped`), or
  `command = ["nosuch"]` (`not_run`). `timeout_seconds = 3601` -> 3.
- P13 (EVID-01) C: with `pass` -> 0 citing row 0, raw digest, no path, `pass` twice counted once; P11's receipt read at
  `H2`, another commit of `H`'s tree -> 0 `other_commit`. N: `--evidence nope=out/pass.xml`, a missing file or
  `receipt=out/pass.xml` -> 3; that receipt alone but with another `check_digest` or `os` -> 2 `no_evidence`.
  C: supply a valid report or receipt padded to exactly 4 MiB -> 0. N: one more byte -> 3 naming the limit.
  C: rename `unit` to `-unit`, then `--evidence -unit=out/pass.xml` -> 0.
- P14 (EVID-02) C: with `pass` -> 0, `counts.passed = 2`. N: `fail` -> 1 `failed_case`, `worker` still PASS; `skip` -> 2
  `not_executed`; required `demo::gone` -> 2 `missing_required_id`; `demo::ok` twice -> 2 `ambiguous_locator`; a bare
  `unit` on no cases -> 2 `no_cases`; `pass` plus `fail` -> 2 `contradictory_evidence`.
  Add the duplicate case input to that conflict -> 2 with both findings, the same two witnesses and overlap.
- P15 (EVID-03) C: `go test -json -count=1` output passing `TestOk` in `ex/demo` for `go-test` check `go`, cited as
  `go:ex/demo::TestOk`, `go:TestOk`, plus `cratelens-v2` check `arch` cited bare with `gating = true`,
  `verdict = "PASS"` -> 0. N: `(cached)` or `gating = false` -> 2 `not_executed`; `"VIOLATION"` -> 1; `arch:x` -> 3.
- P16 (GUARD-01, STORE-03) Waived with `pass` and an active INV-002 citing `unit:demo::ok`. C: P06's `H`, its amend's
  digest taken without EXC-001, or deleting INV-002 with a live `withdraw` -> 0. N: no or stale `amend` -> 1
  `unauthorized_change`, as for INV-002 deleted unbacked or `keelume.toml` edited without an `amend` of `demo`; editing
  `DEC-0001` or a receipt committed at `B` -> 1 `decision_changed`, `evidence_changed`.
- P11a (RUN-01, STORE-04) C: rerun on an ignored stale output -> 0. N: empty program, tracked, staged or unignored
  existing output, local settings as output, a report in the root or a directory replacing either report file -> 3,
  no command or data loss. A new output link to a passing file -> 2 `not_run`.
  A concurrent second run in the same checkout -> 3; runs in separate checkouts sharing one root both persist.
- P12a (RUN-02, CHECK-01) C: a clean submodule allows a receipt. N: edits or untracked files there -> 2
  `dirty_submodule`, no receipt. Tracked local settings -> 3. A first check changing product or index visibility
  -> 2 `tree_changed`, no later check runs even if it would restore the original tree.
- P13a (RUN-03, EVID-01) C: same tree and check, run pass, fail, pass -> 0, 1, 0; plain check after each agrees,
  two immutable receipts, two cases counted each time. N: rerun without `demo::deny` -> 2 `missing_required_id`
  even with an explicit pass. Timeout then plain check -> 2, no old pass. Explicit failure plus pass -> 2 CONFLICT.
- P13b (EVID-01, RUN-03, CHECK-05, REVIEW-03) Import only `demo::ok` with P11's stored pass. C: default -> 0.
  N: add `--no-auto-receipts` -> 2 `missing_required_id` for `unit:demo::deny`, one import, no receipt credited.
  C: explicitly supply that EV too -> 0 with `unbound_import` and `explicit_receipt`. Waived without inputs -> 0,
  null counts. Keep P22's EV valid for closure, with current evidence still due. A later default check reuses the EV.
  N: a blocked `--run` with the flag cannot use history. Repeating the flag or passing it to `status` -> 3.
- P13c (EVID-04, EVID-01, CHECK-06) Planned, `check --head H --evidence-map out/map --report-dir out/r`.
  C: assign distinct passing reports to `unit` and a second JUnit check `extra`. Map H and both pairs in reverse order
  -> 0 with or without `--no-auto-receipts`. Text and Markdown show the bare map hash after `evidence_inputs`, before
  `selection`. JSON shows the digest, `mapped_import` rows and auto credit off. Without a map, swapping files changes
  the unbound check-to-hash pairs. Match `pass` twice for `unit` and once for `extra` -> 0, two rows.
  N: swap distinct files, add or omit an occurrence, edit one byte, use B's ID, omit `--head` or use `--head WORKTREE`,
  `--run` or `receipt=PATH` -> 3, no echo, reports or EV. Same for bad JSON, version, hash or type, empty `inputs`,
  duplicate, missing or unknown fields, arrays replacing either object or a map over 4 MiB (valid at the limit).
  With P13b's EV committed at H, map only the partial import -> 2 INCOMPLETE `missing_required_id`.
- P13d (GEN-01, GEN-04, EVID-01, RUN-03) Repeat `--head HEAD` with identical in-repo and external policies.
  C: run -> 0 for each. Leave the EV uncommitted. Lookup -> 2 in-repo, 0 external with `automatic_receipt`.
  N: add `--no-auto-receipts` -> 2 for both, the external EV still in `governance_changes`. Supply the EV explicitly
  too -> 0 for both. Raise INV-001's revision on disk without an amend. Only the external lookup sees the edit
  and reports `unauthorized_change`. Commit just the in-repo EV -> 0 on in-repo lookup. Check the help text.
- P14a (GEN-03, EVID-02) C: a named suffix still matches a producer case whose prefix holds a canary, even on reuse.
  N: a failed bare case leaks no canary to streams, reports or receipt; two cases with that suffix are ambiguous.
- P15a (STORE-01, EVID-03) N: wrong XML root, Go test without package, event without Action, bad receipt ID, hash or
  counts -> 3. Bad EV or positional check, exception or rebind -> 3, file and fault only, no run. C: inline tables work.
  N: replace `junit` with a private unknown format -> 3, only `keelume: keelume.toml: invalid TOML record near line 11`.
- P11b (RUN-01, STORE-02) N: ignored output tracked under a case alias in HEAD, index or both -> 3, edits intact.
  Include ASCII on all hosts and U+00C9 vs U+00E9 where equivalent, also after renaming the file on disk.
  An existing link anywhere in the output path -> 3. A command linking its parent to old evidence -> 2, no EV.
  Reports under `new/../.keelume/evidence` or in an unconfigured checkout's absent `.keelume` -> 3, nothing written.
- P12b (RUN-02, RUN-03) N: timeout, rename checkout with Git directory, plain check -> 2. Failed command with explicit
  pass -> 2, obligations incomplete. Rerun a failure after editing its EV to pass -> 1 `receipt_mismatch`, then plain
  check -> 2. C: 40,000 short bare cases -> 0 again on reuse. EV over 4 MiB -> 0 `receipt_too_large`, then check -> 2.
- P15b (EVID-03, STORE-01) C: ordinary Go log containing `(cached)` and complete uncached pass -> 0. N: stop after
  test pass before the package ends -> 2. Receipt arrays replacing environment, counts or individual results -> 3.
- P16a (GUARD-01) C: withdraw INV-002 with its base revision and digest -> 0. N: stale digest or reuse that decision
  after reactivation at a later revision -> 1 `unauthorized_change`.
- P16b (GUARD-01, CHECK-03, RUN-01) Approve `demo` and withdraw that decision. C: whether the approval is new or
  already in `B`, `--run` -> 0, one execution and one EV. N: give the new withdrawal a wrong digest. With `pass` or
  an eligible EV -> 1 `withdrawal_mismatch` on the withdrawal, without evidence -> 2 retaining the finding. Alone
  it blocks execution. A wrong digest on a withdrawal of P16's amend still leaves `unauthorized_change`.
- P11c (RUN-01) Planned, clean checkout. C: `--run` with an `open_finding`, `open_issue` or `unmet_dependency` -> 1,
  child runs once, one EV, same violation on reread. N: an out-of-scope edit or an unapproved new WP prevents
  execution, no EV. With no other evidence -> 2 retaining the violation.
- P11d (RUN-04, RUN-02, RUN-03) C: replace both reports beside the imported XML, including distinct hard link and
  symlink names -> 0, XML intact. N: either destination overlaps a duplicate import, its link or target, a map,
  an explicit EV without a policy, an absent output or an unselected output with uncommitted edits -> 3,
  originals intact, no launch even with `--run`, no new reports or EV. Repeat a blocked check without reports -> 2.
  Rotate directories during execution so a report would replace the original or current input -> 3 after one launch,
  no reports or EV, both inputs intact. Distinguish a real alias from two names on case-sensitive storage.
- P14b (EVID-02) N: ambiguous plus one clear failure or skip -> 2 with both gaps. C: a clear pass adds no gap.
  With a clear pass and failure, keep only those two conflict witnesses alongside the ambiguity.
- P14c (EVID-02, RUN-02) C: an extra unselected failure -> PASS 0, `unlisted_failed_case` on run and reuse in every
  format. N: require the whole check -> 1 `failed_case`, no such notice.
- P15c (EVID-03, RUN-03) N: whitespace-only Go Action -> 3 on import, 2 `not_run` on successful child exit, no EV
  and no older pass on reuse. C: unknown nonblank actions remain valid.
- P15d (EVID-02, EVID-03, RUN-03) N: `demo::ok` with `status="disabled"` but no `<skipped>` -> 2 `not_executed`
  on import, run and receipt reuse. Same for `disab&#108;ed`, a bare check or a required ID. Error wins over
  disabled, failure over both. A duplicate in one input is ambiguous. A separate pass conflicts, an error does not.
  C: `x:status="disabled"` alone (x bound), `Disabled` or a parent marker -> 0. With both attributes use only the
  unqualified one in either order. Require only `demo::deny` -> 0 with one skipped.
- P15e (EVID-01, EVID-02, EVID-03, RUN-02) C: add `x:name="other"` and `x:classname="alt"` (x bound) to
  `demo::ok` in `pass`, before or after the ordinary attributes -> 0. N: only a prefixed attribute supplies
  `ok` or `demo` while the ordinary value differs -> 2 `missing_required_id`. Same with only `x:classname`.
  Missing or empty `name` with `x:name="ok"` -> 3 on import, 2 `not_run` on successful child exit, no EV.
  Require `demo::ok` in `required_ids`, bare `unit` on api and `unit:deny` on worker. In `fail`, put the other
  case's name first as `x:name` on each case -> 1 `failed_case` for `unit:demo::ok` alone on import, run and EV reuse.
  Disable `ok` instead -> 2 `not_executed`. Two passing `demo::ok` cases with distinct `x:name` values in one report
  -> 2 `ambiguous_locator`.
## Plans, work packages and scope
- P17 (WORK-01, WORK-02, STORE-01) Planned with `pass`. C: `check --wp WP-001` -> 0, `REQ-01/api` PASS. N: no negative
  entry -> 2 `unpaired_requirement`; WP-001 withdrawn, `--plan PLAN-001` -> 2 `unowned_requirement`; a second owner,
  `REQ-01` with no surface or entry, or a `depends_on` cycle -> 3; WP-001 depending on active `WP-002` -> 1
  `unmet_dependency`.
- P17a (WORK-01, WORK-02) C: A -> done B -> active C, select A -> 0, notice `unfinished_prerequisite` on `B -> C`.
  Select B too -> 1 `unmet_dependency`. Complete C -> 0 without either. A reviewed empty active Plan without
  INVs -> 0 `empty_selection`. N: a waived obligation or missing evidence for a selected case gives no such notice.
- P18 (WORK-03, GUARD-02) Planned with `pass`, `--wp WP-001`. C: `H` editing `src/a.rs` -> 0; a second reviewed WP
  allowing `src`, also selected -> 0, notice `collision`. N: `H` adding `src-old/a.rs` -> 1 `out_of_scope`; `H` adding
  `WP-002` without a live `approve` -> 1; an untracked `src/gen.rs` under `ignore = ["src"]` alters `tree_sha`.
- P18a (WORK-03, CHECK-01, REVIEW-02) Track `src/lib/existing`, allow `src/lib`. On a case-insensitive volume rename
  `lib` to `Lib`. C: adding a needed module there gives the same new tree with or without local ignore of `src`,
  staged or not -> 2 `stale_review`, real index bytes intact. N: restore the broken tree -> 1, no passing EV to reuse.
  On a case-sensitive volume an ignored sibling `src/Lib` remains outside the WP, as does `src/lib-old` everywhere.
- P18b (WORK-03, RUN-01, RUN-02, RUN-03) Planned with a second active WP allowing `docs`. A check needs
  `docs/lib/input`. C: without it, run -> 1 and save the failed receipt. Add the file under local `ignore = ["docs"]`.
  N: `--wp WP-001 --run` -> 2 `out_of_scope`, blocked, or 1 with `pass`. Add `--head HEAD` -> 3. No child, new EV or
  attempt change. Remove the file -> 1 on automatic lookup and fresh run. If the child adds a file there -> 2
  `tree_changed`, no EV. A done WP alone overrides local ignore only when named with `--wp`.
- P18c (WORK-03, RUN-01, REVIEW-02) Planned, `vendor lib` pins a clean submodule with `ignore = all` in
  `.gitmodules` or local Git config. C: unchanged -> 0. Allow that path, change its pinned commit ->
  2 `stale_review`, refresh the review -> 0. N: outside WP scope, the update with `pass` -> 1 `out_of_scope`,
  unstaged, staged or committed, including a clone without the submodule checkout. Without proof -> 2 with
  the same finding. A blocked run starts no child and leaves the real index and receipts unchanged.
- P34 (WORK-04, CHECK-07, CHECK-12, RUN-01) Planned with another active Plan and WP requiring a distinct case.
  C: `check --all-plans --wp WP-001 --coverage` with complete inputs -> 0, both Plans, both REQs and all active
  INVs checked. Repeating WP-001 changes nothing. N: omit the other Plan's case -> 2 `missing_required_id`,
  empty matches as in default selection. WP-001 alone or PLAN-001 alone -> 0. A missing second Plan review
  gives `missing_seat`. With `--run` schedule both Plans' checks even when only WP-001 grants paths.
  With a done owner or no owner on the other active Plan, still check its REQ. Missing its distinct case -> 2
  `missing_required_id` with empty matches. Supply the case -> 0 with a done owner. Without an owner -> 2
  `unowned_requirement` even when the obligation passes. WP-001 alone still omits the other REQ.
- P34a (WORK-04, REVIEW-02) P34 with the second Plan done or withdrawn, its WP active, a sibling WP done.
  C: omit both of these WPs -> 0, keeping the active WP's REQ alone from that Plan. N: a shared edit -> 2
  `unselected_overlap`. Name both active WPs under `--all-plans` -> 3 with a withdrawn parent. With a done parent
  -> 2 until its Plan and WP reviews are current, then 0, checking both siblings. Plain `--wp` remains valid.
- P34b (WORK-04, WORK-03, RUN-01) WP-001, WP-002 and WP-003 share two files. Select only WP-001 with `--all-plans`.
  C: change just its own file -> 0. N: commit edits to both shared files. Comparing with B -> 2, one
  `unselected_overlap` per omitted WP, `--run` collects evidence. Comparing to HEAD misses the edits.
  Add reviewed WP-002 -> 2, two `collision` notices, one overlap. A WP-003-only edit under local ignore adds
  `out_of_scope`, blocking execution even on exit 2. Alone with evidence it blocks on exit 1. Remove it and
  select all three -> 2 `missing_seat` until WP-003 is reviewed, then 0.
- P34c (WORK-04, WORK-02, GUARD-02, REVIEW-03, ISSUE-01) C: omit an active WP with an open issue and unfinished
  dependency -> 0. A selected WP's done prerequisite with an active dependency still gives `unfinished_prerequisite`.
  N: name the omitted WP too -> 1 `open_issue`, `unmet_dependency`. Even omitted, its blocking finding and issues
  on its checked REQ, Plan and active INV prevent PASS. Its unauthorized edit still blocks execution.
- P34d (WORK-04, GEN-01, CHECK-02) C: P03 without a root, `--allow-unconfigured --wp WP-absent` -> 0 OBSERVED.
  N: add `--all-plans` -> 3. With a root, using `--all-plans` twice, with `--plan`, without `--wp` or with an unknown
  or withdrawn WP -> 3. No child, report, receipt, attempt change or index edit.
- P34e (WORK-04, CHECK-06) C: name all relevant WPs with `--all-plans` -> 0, both lists after selection empty.
  N: move a file between paths covered by the named WP and two distinct omitted WPs respectively -> 2.
  Show both omitted IDs in both lists in text and saved Markdown. Count a changed gitlink as in P18c.
- P34f (CHECK-02, WORK-01, WORK-04, STATUS-01) Planned without INVs, WP done. Check with `--wp WP-001`, also with
  `--plan PLAN-001` or `--all-plans`. C: active Plan, passing run and receipt rereads -> 0. N: done Plan -> 2
  `no_active_commitments` even though the REQ passes. With the WP active under that done Plan, after the run
  `status --compact --coverage` -> 0, one verified obligation and one pending project blocker.
## Impact, decisions, reviews and issues
- P19 (IMPACT-01) Planned. C: `impact B H`, `H` editing only INV-001's check lists -> 0, `verification_only_changed`,
  both digests per side; a new title, or another requirement plus PLAN-001's `revision`, leaves `REQ-01` `unchanged`. N:
  a new `statement` -> `requirement_changed`; INV-001 withdrawn -> `removed`; bad TOML at `H` -> 2 `unknown`.
- P20 (DECIDE-01, STORE-04) C: `decide exception --target INV-001 --by alice --reason r --scope window --valid-from
  2027-01-02 --expires 2027-01-31` -> 0 printing `DEC-0001`; two concurrent `decide approve` both persist. N:
  `--expires 2027-01-01`, `--target INV-009`, or the lock held 15 s elsewhere -> 3 (after 10 s), writing nothing.
  C: a valid stored approval authorizes a new Plan. A past decision may still name a deleted target. N: handwritten
  approval with blank `by`, `by = "a b"`, blank reason or scope, or rebinds -> 3, no child or EV under `--run`.
- P21 (REVIEW-01, REVIEW-02) Planned with `pass`, `--wp WP-001`. C: `bob`'s `review --plan PLAN-001` and `--wp WP-001`
  print `reviews/PLAN-001/review.toml` (`spec`) and `reviews/WP-001/review.toml` (`implementation`), -> 0; an empty `H`
  keeps them current. N: `--by alice` -> 1, nothing written; `risk_tags = ["authority"]` -> 2 `missing_seat`, `bob` also
  on `security` -> 1; a `fail` -> 1 `review_failed`; `H` editing `src/a.rs` unreviewed -> 2 `stale_review`.
- P21b (REVIEW-01, STORE-02) C: review an older commit with a regular WP path -> 0. N: with a link in a parent
  at `bad` only, `check --head bad` and WP `review --candidate bad` -> 3, previous valid review byte-identical.
- P22 (REVIEW-03) Planned with `pass` and P11's receipt. C: a `blocking` finding open at `B`, `resolved` at `H` with
  that receipt's ID as `resolution_ref` -> 0. N: still open -> 1 `open_finding`; its review deleted -> 2 keeping
  `open_finding`; `--finding` `resolved` without `resolution_ref` -> 3.
  C: name the failing entry and cite a current EV passing it. N: another check, wrong case, failure, stale tree,
  check digest or host -> 3 on write, `open_finding` on read. No locator requires the EV to pass the whole obligation.
  Changing the locator or deleting the obligation cannot close the original finding.
- P22a (REVIEW-03) C: commit a resolution or invalidation, then change only another WP or run on another host
  with current passing evidence -> 0. N: missing or failed current evidence still gives 2 or 1. An open base
  blocker survives a missing WP or a move to done. A new or changed closure with stale proof gives `open_finding`.
- P22b (REVIEW-03) C: two cases of `unit` can share one EV without a locator. N: positive `integration`, negative
  `unit`, blocking finding with no `check` -> 3 on write and read. C: specify the entry and cite its EV -> 0.
- P23 (ISSUE-01) Planned with `pass`, `--wp WP-001`. C: `ISS-001` `deferred` with `reason` and `revisit_conditions`,
  shown by `status`; `H` rebinding it with a live `rebind` -> 0. N: `open` on `REQ-01` -> 1 `open_issue`; `H` editing
  `origin_ref` or rebinding unbacked -> 1 `issue_changed`; no `reason` -> 3.
## Comparison and evidence summaries
- P24 (CHECK-04, CHECK-07, GEN-03) C: default text shows `HEAD (<H commit ID>) -> WORKTREE`. Pin B and H by canary tags
  in Markdown and save both reports. The opening gives both resolved IDs. Saved Markdown matches stdout and JSON
  matches the same check with ordinary refs. N: no tag or directory leaks. External governance shows its own
  HEAD to work tree comparison even for a pinned product, or no external base on an unborn branch or empty commit.
  Change external INV-001 without an amend. With `pass` -> 1 `unauthorized_change`. With product `GIT_DIR` set
  or the external HEAD commit object missing -> 3 with `pass` or `--run`. No child, receipt or report.
  Restore the commit object and clear the override -> 1 with `pass` again. On an empty external commit JSON
  retains its SHA, null on the unborn branch. Both give `base_policy_present` false, as does first adoption.
- P25 (CHECK-05, GEN-02, GEN-05) C: without input -> 2 INCOMPLETE, zero violations, two incomplete obligations.
  N: commit a revision increase of INV-001 without an amend. Comparing to B still gives 2 INCOMPLETE but opens
  with one `unauthorized_change` on INV-001 in text and Markdown. With `pass` -> 1 VIOLATION. Add a live matching
  amend -> 0 PASS, zero violations. Before amendment, `pass` and `fail` together -> 2 CONFLICT with the violation.
  With `fail` and an absent required case on `api`, that obligation appears in both counts and its `failed_case`
  remains visible even though the missing case makes it INCOMPLETE. Two failures on one obligation count once.
  In Markdown, `scripts/__init__.py` and `scripts/init.py` stay distinct in both the summary and findings.
  Link syntax and embedded backticks in paths remain literal in the saved report and on stdout.
- P26 (CHECK-05, CHECK-09, EVID-01) C: supply `pass` twice for one import. Add `--run` for one current input instead.
  Read the same receipt at H and then at H2 with an identical tree. It moves from same- to other-commit inputs.
  N: import `fail` beside the success at H -> 2 CONFLICT, both sources counted. A failing run gives one current input.
  Waived, blocked, timed out or voided runs add none. Saved Markdown matches stdout. Duplicates prefer a same-commit
  automatic receipt over an explicit other-commit one, and explicit over automatic at equal tier in either order.
- P27 (CHECK-06, CHECK-07) C: active Plan with a done WP, default shows only the Plan. Select both and repeat the WP
  -> both IDs once in text, JSON and saved Markdown. N: WP alone omits the Plan. Configured with no active work,
  JSON gives default and `[]`. Text and Markdown show that line for done work, omit it for an INV-only root.
- P28 (CHECK-07, CHECK-09, CHECK-05) C: explicitly name HEAD and WORKTREE. Only explicit flags differ from defaults.
  Keep B fixed, change checked-out HEAD without changing the tree. The WORKTREE head stays null, its receipt
  reference changes. With a commit candidate the reference equals that commit. N: with explicit B but no HEAD,
  a matching EV contributes only to `unknown_commit_receipt=1`, relation `unknown`. Without B -> 3.
- P29 (CHECK-08, RUN-01, RUN-02) C: P03 OBSERVED, null selection, `not_requested`, or `unconfigured` with `--run`.
  P11 protected path -> `blocked`, no checks. P12 attempt errors retain their codes. A usable failure is `retained`.
  N: time out, change the tree during a usable run, then leave a third check pending. Expect `timeout`, `voided`,
  `not_attempted`, `tree_changed` on the second, no new EV, supplied pass still counted, three incomplete obligations.
  Repeat with a policy change after a usable run. All usable runs are void, even before the triggering check.
- P30 (CHECK-09, CHECK-10, EVID-02) C: identical XML for alpha and beta, in either order. Cite `[0]`, `[1]`, `[0,1]`
  for alpha, beta and both. Waived cites `[]`. Empty measured input gives zero counts, even if uncited.
  N: only `unit:a` declared. Three receipts claim one digest. A passes a and fails b, B fails a and passes b,
  C passes and fails a. In either argument order all three count in A, C, B order. Cite `[0,1,2]`, only `[0,2]`
  witness the conflict. Keep ambiguity and empty `witnesses`. Exception conflicts retain chains and no input witnesses.
- P31 (CHECK-11) C: native pass then eligible explicit duplicates -> 0, no rejection. N: instead supply an EV for
  an unknown check, wrong tree and host. Keep PASS and record ordinal 2 with `unknown_check`, `tree_mismatch`,
  `environment_mismatch` only. For a known changed check replace the first reason with `check_digest_mismatch`.
  Never echo rejected values. No rejection for automatic or unevaluated receipts. A malformed EV still exits 3.
- P32 (CHECK-12, EVID-02, RUN-03) C: import just `ok` alongside a complete receipt. With `--coverage`, keep
  three passes for two required cases. Only `ok` cites both inputs. Disabling automatic receipts leaves `deny`
  INCOMPLETE with no matches. Repeated map shards cite only their matching effective rows. Bare checks list
  only required IDs. N: a full import matches `deny` but a run missing it leaves its verdict INCOMPLETE.
  In P30 show pass, null and fail for A, C and B with CONFLICT. Without the flag omit cases in every format.
- P33 (STATUS-01) C: `status --compact --coverage` on an empty reviewed Plan, Waived and a complete run gives
  zero pending with (total, verified, waived, unresolved) of (0,0,0,0), (2,0,2,0) and (2,2,0,0) respectively.
  N: revoke the waiver without evidence. Three pending items include two unresolved obligations and one finding.
  Without `--compact`, `status --coverage` exits 3.
- P35 (CHECK-13, CHECK-11, REVIEW-03) C: compare P11's pass with the same product under another commit.
  Keep an empty mismatch list and the ordinary exit and report bytes apart from the final addition in each format.
  Repeat with explicit, automatic and mapped inputs and case coverage. Keep rejected ordinals and conflicts.
  N: after no usable result or a failing run, inspecting the old pass still gives 2 or 1 respectively. Preserve
  receipts, attempt markers, index and P22's need for stored proof. For P31's mismatches show the same reasons,
  a null unknown check ID and no private values. Repeated option, missing path, bad EV, one byte over 4 MiB
  or P03 without policy even with `--allow-unconfigured` -> 3. Allow exactly 4 MiB.
- P35a (CHECK-13, CHECK-01, WORK-03) C: with H's EV and H as base, expect 0/0 paths, even after staging a change
  then restoring the file on disk. Add two `.md` files -> `tree_mismatch`, 2/2 for WORKTREE or a committed head.
  Include both ends of a move, deletions, visible peer files, gitlinks, symlinks and mode changes. Count `.MD`
  only in the total. Keep the product base when external governance lacks HEAD. A historical
  `.keelume-local.toml/extra.md` beside a genuine change adds nothing.
  N: switch the base to the new commit -> null. Also null for hidden index entries, dirty submodules and two
  distinct invalid UTF-8 names with the same display. Count a valid U+FFFD normally.
## Heldout gate
Three pinned, unmodified public projects share one checkout: Rust (`cargo nextest run`, JUnit profile, plus live
`cratelens check --format json`), Python (`pytest --junitxml`) and Go (`go test -json -count=1 ./...`). A hand-written
root declares a check per producer and an INV per ecosystem citing real test and rule IDs. Raw outputs reach
`check --evidence CHECK=PATH` unmodified. Record first the upstream commits, producer commands and versions, and each
output's SHA-256, which reports echo as `raw_sha256`. Exactly three calls:
- H-1: as pinned -> 0, every obligation PASS citing `unbound_import` rows, including live CrateLens.
- H-2: a real defect injected into the Go project -> 1 `failed_case` naming that test; the rest stay PASS.
- H-3: an upstream-skipped pytest test required, another `--deselect`ed, a Go rerun without `-count=1` giving `(cached)`
  -> 2 with `not_executed`, `missing_required_id` and `not_executed`; Rust and CrateLens stay PASS.
- Disqualified: edited, converted or hand-written outputs, wrappers, synthetic projects, a fourth call.
