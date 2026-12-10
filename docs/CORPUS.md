# Acceptance corpus

This is the fixture specification for [AC01 through AC20](REQUIREMENTS.md).
Each named pair gives a common setup, a control and a change that should alter
the result. Stage numbers specify when a pair becomes executable. Stage 0
defines the later fixtures so implementers and reviewers can agree on their oracles.

## Shared setup and oracles

Use small temporary Git repositories and invented actors, paths and credentials.
Create an explicit base commit B and a product candidate H. Include tracked product
files under `src/booking/` and `src/export/`. Where governance is needed, run
the applicable fixture in both supported layouts. In the external layout, keep
product and governance histories independent. Capture their revisions separately.
The base policy defines `INV-001`, a limit of four seats, and surfaces
`web_booking` and `self_checkin`. Use additional rules only where a pair requires them.

Use separate Maker, Verifier and owner identities in role-sensitive fixtures.
Use an explicit evaluation date and known output counts. For each check, compare
the exit code, verdict, implicated entity or surface and provenance to the
expected result. Retain all applicable findings when the highest exit code wins.
Process and workflow fixtures use the named process exit or job outcome as their
oracle. A rejected release fixture must leave the candidate unpublished.

## Privacy and offline matrix (AC01, AC09 and AC12)

Use the native Apple Silicon macOS, x86_64 Linux, ARM64 Linux and x86_64 Windows MSVC hosts.
On each host plant unique synthetic sentinels for the checkout root,
private governance root, OS username and environment secret. Use both governance
selectors. Run the installed binary offline with local Git and local check fixtures.
Observe outbound connection attempts as well as successful traffic. The runtime's
counts for both must be zero. Action setup downloads precede this observation.

For every applicable command, capture stdout, stderr and every file it generates.
Inspect literal bytes and decoded string values in JSON/TOML, including escaping.
In every cell require the expected verdict and exit code as well as zero occurrences
of the sentinels, raw environment values, absolute paths or governance locations.
Check existing poisoned input separately from newly emitted records and diagnostics.

| Pair | Control | Negative variant and oracle |
| --- | --- | --- |
| AC01 offline runtime | With the network disabled, run supported commands using locally available data and deterministic local checks. Outputs match the connected control. | Set an audit sentinel for attempted network access and inspect the runtime observation. Any network attempt, update check or telemetry event fails acceptance, including a failed connection. |
| AC01 path authority | Emit a known product path as `src/booking/rules.rs` on all hosts and an external governance entity as `INV-001`. Relocating both roots leaves these identities unchanged. | Supply Unix absolute paths, Windows drive-letter and UNC paths, mixed separators, traversal, a sibling with the same root prefix and a link resolving outside the root. Keep every private component out of results. Reject or omit paths without a trusted product identity. Test foreign path syntax on each host too. |
| AC01 poisoned values | Safe controlled findings retain the check, surface or entity ID needed for diagnosis. | Inject distinct canaries through CLI arguments, invalid configuration, governance record strings, adapter errors, captured command output and external evidence fields. Reject or redact unsafe values before emission. An escaped, reformatted or basename-only disclosure still fails. |
| AC09 verdict and format cross-product | For each native host and each of text, JSON and Markdown, exercise a configured pass (0), an explicit non-release `check --allow-unconfigured` (OBSERVED, 0), a scope breach (1), a missing check (2), a conflict (2) and malformed configuration (3). Each output retains its safe diagnostic and expected verdict. | Repeat the entire cross-product with planted sentinels. Inspect stdout and stderr, saved reports and all newly written governance records in both layouts. A single leak fails regardless of exit code. Where a failure forbids a write, assert the absence of partial records. |
| AC12 receipts and exported reports | Round-trip clean normalized receipt and report records. Check their portable path/ID fields, verdict and stored counts on each native host. | Poison a producer, check name, path, surface or diagnostic. Neither receipt/report JSON, Markdown, text, host completion output, stderr nor a newly written governance record may expose the planted values. |

In Stage 0 run canaries on help, version, doctor, invalid arguments and their errors.
Stage 1 adds the full format/verdict matrix and governance writers. Stage 2 extends
the matrix to actual direct-run output, native evidence ingestion, persisted receipts,
report diff and hooks. A protocol example alone does not qualify an unshipped writer.

## Foundation and release plumbing (Stage 0)

| Pair | Control | Negative variant and oracle |
| --- | --- | --- |
| AC01 history and governance | A fresh clone starts at a parentless commit, builds with the private repo inaccessible and tracks only public material. A private test record refers to the exact product SHA. | Stage a synthetic receipt or machine-specific governance pointer in the test product tree. Repository-content acceptance fails. In a normal checkout the specified local/OS paths are ignored. |
| AC01 English | Scan a staged tracked English file with spaces in its name. Valid English and ordinary Rust punctuation pass. | In separate disposable tracked files generate one forbidden character per script or punctuation group from its numeric code point, including supplementary CJK. Each fails with exit 1 and identifies the file. A clean tracked tree plus an untracked sample passes. |
| AC01 English metadata | Review English identifiers, commit text, PR title/body and private records. | Insert prohibited prose in each respective synthetic source. Reject it at its applicable guard or review boundary. Keep these generated inputs out of canonical fixture files. |
| AC02 entry points and stack | Build the pinned locked workspace. Help identifies implemented commands, version matches the manifest and a relocated native binary runs doctor with Git available. | Supply an unknown command. Expect CONFIG_ERROR (3). Introducing a forbidden runtime or dependency also fails workspace acceptance. |
| AC02 purity and layering | The pure core consumes model facts and CLI adapters perform path and process operations. Both strict profiles accept this graph. | In separate variants use FS/process/env/time in either pure crate, reverse a layer edge, add a module cycle, use an unsafe or FFI operation, or move a restricted call outside its gateway. Expect the corresponding named rule to reject the change. |
| AC02 port contracts and registries | Inspect all six traits and versioned wire types. Compile a small alternate renderer against the existing port. Register it in the render category and run its positive/negative pair using only supplied data. Core and model remain byte-identical. | Have a renderer read a file, open a socket, start a process or call a sibling adapter through an undeclared dependency. Each variant fails its applicable boundary. Repeat for parsers as that category ships. |
| AC02 community entry points | Follow CONTRIBUTING.md and ADAPTERS.md from a clean checkout to identify the trait, category registry, architecture rule, fixture pair and external wire route. Open the PR and issue templates. | Remove the external protocol instructions or require changes to core, model or a dynamic plugin host for an ordinary adapter. The contribution-path fixture fails. |
| AC02 manifest, size, inventory | A policy matching the actual three crates and modules passes, with no unreferenced rules. | Independently add a patch, a workspace build script, an unowned module or a stale allowlist entry. Each must fail its applicable rule. A 151-line CLI main gives an error. A 451-line ordinary Rust file gives a size warning. |
| AC03 native packages | Build and test on all four specified hosts. Confirm fmt, locked clippy and tests, both live strict CrateLens profiles and English scanning succeed. Verify each archive against the shared SHA256SUMS. Run the extracted binary's version and doctor on its native host outside the checkout. | Change one archive byte after the manifest is produced. Its checksum verification must fail before smoke execution. A missing architecture, wrong binary format, excessive Linux glibc requirement or failing native smoke must withhold qualification. |
| AC03 workflow gates | After the first green native matrix, inspect branch protection and require its checks on main. A qualifying main push may open a draft candidate. | A failing required job blocks protected-branch acceptance. A PR build cannot grant publication authority. Inspect the scaffold without creating a release tag or publishing a release. |
| AC01 bootstrap authority | Stage 0 CI runs from clean public Git without a governance executable or access to private records. In Stages 1-2 legacy Keelume alone governs the separate private repo. In Stage 2 v2 shadow-checks the same product commits and PRs. Compare its verdicts and findings before the Stage 3 switch. | Deny cutover if four-host qualification, the real heldout gate or shadow parity/stability is missing. A shadow verdict cannot authorize Stage 2 work. At cutover verify v2 self-checks and compare archived Stage 1-2 legacy receipts byte for byte. Copying private receipts into the product or changing them fails. |

## Adoption and judgments (Stage 1)

### Storage, candidate identity and paths

| Pair | Control | Negative variant and oracle |
| --- | --- | --- |
| AC04 root selection | Initialize one in-repo and two external governance roots with distinguishable policies. An explicit root takes precedence over the environment and default root. Retrying preserves existing entities. | Select a missing external root while the default exists. Readers return CONFIG_ERROR (3) without falling back or disclosing its location. |
| AC04 file-per-entity (G01) | Add independent Issue and Review files on separate branches and merge both changes. A cold reader sees both. | A design that needs a common sequencer, tracked mutable head, hash-chain pointer or append-only ledger to merge those independent changes fails this fixture. |
| AC04 wire versions (B05, G06) | Decode supported TOML and JSON as strict versioned records. Compare receipt/report v1 output with frozen protocol examples. Place the version field after a valid payload field. | In a future-version object put an unfamiliar key before the version. Expect `unsupported_schema_version` (3) before strict field decoding. With version 1, separately reject unknown/duplicate keys, duplicate IDs, malformed bytes, depth 129 and size 4 MiB + 1 byte. At the limit itself (depth 128 or 4 MiB), the input budget permits normal schema validation. Changing a wire contract under its old version fails the golden. |
| AC04 downgrade (C08/C09) | A reader/writer meeting `min_keelume_version` and every `required_features` fence reads a one-use decision and applies it once. | Open the same root with an older binary or a reader lacking one mandatory feature. Both reading a permissive verdict and writing a second spend are denied (3). Compare the entire governance tree before and after the attempt. |
| AC04 revert (C06) | Bind decisions, reviews and evidence to ID, monotonic revision and content digest. Amend an entity from A at revision 1 to B at 2, then back to A at 3. A fresh approval for revision 3 applies. | Present revision-1 approvals at revision 3 or attempt to restore revision 1. Matching wording cannot revive historical authority or approve the new cut. Run for INV, PLAN, WP and ISS. |
| AC04 portable atomic storage (B05, G11) | On all four hosts, including native Windows, lock the untracked regular file `.keelume.lock`. Release a short-lived lock during bounded retry. Race two mutable updates with identical expected revision/digest. One commits and one reports a conflict. | Hold the lock past the deadline, replace the lockfile with a directory, or submit a stale CAS. No writes succeed. Interrupt same-directory temp write, sync and replacement at separate points. A reader sees the complete old or new bytes. Race identical immutable DEC/EV inserts (idempotent success) then race different payloads for one ID (`OperationConflict`, 3, original intact). |
| AC09 WORKTREE (B06) | Stage an edit, further modify that file, and add an untracked deliverable. Omitted head inspects WORKTREE against HEAD when dirty. Compare its product tree with an independently materialized candidate. Compare real index bytes before and after. | Stage an out-of-scope file, use `--assume-unchanged` or `--skip-worktree` on a dirty file, or leave unresolved index stages. Scope breach is 1, hidden/conflicted state is 2. A misleading fsmonitor or changing clean/smudge filter cannot produce a verified tree. The temporary index leaves the real index identical on success and error. Dirty work can report observations but cannot seal a receipt. |
| AC09 portable paths (B13) | An ordinary child of `src` is in scope. NFC-equivalent legal paths match under the specified normalization. Resolve the macOS temporary path and its canonical alias to the same product identity. | Exercise `src-old`, traversal, NUL, absolute, drive, UNC/device paths, lexical and canonical-parent escapes, links into protected roots, and a missing target beneath an escaping parent. Case-folded `.GIT`/`.Keelume` and Unicode normalization collisions must never gain access. Generate platform-specific input bytes in the fixture. |
| AC04 local preferences (B13) | Untracked personal caches, `.DS_Store` and `Thumbs.db` are ignored. Policy identity is unaffected. | Add a tracked file, staged file, declared deliverable or check input inside a personal directory with a nested ignore file. None can be hidden from scope/evidence. Repeat with a tracked OS clutter file. |

### Commitments, authority and reachability

| Pair | Control | Negative variant and oracle |
| --- | --- | --- |
| AC05 Plan closure (B01) | Start with one invariant and no Plan, then activate a Plan. Cover every requirement, typed positive/negative/boundary behavior, surface and milestone exit with an owning WP or an authorized disposition. Follow every AC to a named check and back. An integration WP declares its integration outcome. | Give six active requirements only four owners, omit a behavior on one surface, leave a milestone exit unassigned, or add a check with no AC. Identify each orphan or gap (2). Reject a dangling reference, dependency cycle or overlapping `in_scope`/`out_of_scope` (3). An unmet live prerequisite yields 1. |
| AC05 risk floor and #917 (B01, G13) | A booking implementation admits four weekday seats and rejects the fifth, through the user's actual entry point on each required surface. The pair checks observable admissions and refusals. Validate an objective risk floor for authority, security/integrity, false-green, migration, packaging and runtime changes. | An always-rejecting stub passes the historical rejection-only V1-V5 checks. The positive admission test now fails (1). Removing that test leaves a coverage gap (2). A Maker marking a protected auth change low risk cannot remove the independent-review requirement. |
| AC05 cancellation (C07) | An existing customer can cancel a booking. The cancellation returns a seat, and a second cancellation cannot free it again. | Delete the cancellation entry point. A conditional check that only examines emitted cancellations sees none. The liveness case fails or remains unverified. A vacuous universal assertion cannot pass the pair. |
| AC06 independent holders and recipients (B02, C02/C03) | Create independent fire and desk authorities with the same four-seat cap. Withdraw only the desk rule. Add a second beneficiary to a separately scoped obligation fulfilled for the first. | The fire rule still blocks five seats. Dropping it by deduplicating the numeral fails. The first beneficiary keeps their matched receipt and the newly added beneficiary is incomplete until separately evidenced. Granting both credit or reopening both fails. |
| AC06 surface membership (C12) | Bind distinct positive/negative check IDs to web booking and self-checkin in `surface_checks`. Match every required ID for each surface. | Supply extra passing web IDs in place of kiosk evidence. Preserve web PASS, name missing kiosk IDs (2). An active invariant with no required surface cannot pass by empty enumeration. |
| AC06 weekday 4/weekend 6 (B02, C19) | An owner authorizes six seats on weekends from Saturday 2027-01-02 through Sunday 2027-01-31 inclusive. Probe 2027-01-01 (`upcoming`), both endpoints (six permitted), Friday 2027-01-29 (four) and 2027-02-01/06 (back to four). | A fifth weekday seat violates the parent even while the exception applies. Six after expiry violates the current active parent. Missing evaluation date yields 2 when validity depends on it. A missing decision reference is 3. Revoked or mismatched action, target, scope or expiry conveys no authority. Conflicting live exceptions over the same scope/date return CONFLICT (2) with overlap and both chains. |
| AC06 active delivery surfaces (C19) | A delivery obligation allows email or a shared folder. The recipient bars email starting tomorrow. Today, a current rule also bars the folder. Today's email route remains possible and the future restriction appears as upcoming. | At the effective date both routes are excluded. Enumerate the two named routes at the same date. Pairwise-compatible rules must not yield a transferable PASS when no route satisfies all active rules. |
| AC06 consistent authority cut (B06, C10/C16) | A narrower authorization explicitly supersedes an earlier broad one. Evaluate evidence, policy and live decisions at one governance revision and as-of date. | Attach the obsolete broad warrant alongside the new narrow one, or pair an older permissive checker with the newer restricted decision. Neither the union nor a splice across cuts authorizes the now-excluded action. Missing transfer authority cannot establish a handoff. |
| AC06 PR-02 recipient switch | An instrumented product fixture records the approved bytes at recipient A for a given purpose. Keelume evaluates the receiver-side evidence. Preserve the original permission and receipt when the request is retried for A. | Change just the recipient to B without consent. A receiver-side observation must show zero bytes at B. A's receipt cannot certify delivery to B. Add scoped consent and verify a fresh observation at B. |

### Changes, findings and issues

| Pair | Control | Negative variant and oracle |
| --- | --- | --- |
| AC07 Plan 35->38 digest isolation (B07, G03) | Create two Plan revisions sharing obligations and a scenario mapping across sibling clauses. Replace two of 49 non-normative citations. Compare each unchanged obligation's requirement/verification digest byte for byte. Both conclusions and carried notes survive. | Edit only one obligation's check command. Only its verification digest changes (`verification_only_changed`). Edit its normative slice and revision (`requirement_changed`). A sibling with the same immutable inputs retains both digests, even through a shared scenario mapping. Removing an obligation reports `removed` and requires a decision. Unresolvable identity reports `unknown` (2). |
| AC07 amendment direction | For a cap of four, tightening to three implies the old cap (`N => O`). Fresh tests certify the stricter limit and both reviews reopen. | Old proof allowing four cannot establish three. Loosening to five (`O => N`) needs a human amendment even if old executions would also pass the weaker rule. Omission in a successor Plan does not withdraw an active invariant. |
| AC08 review and Finding continuity (B04) | A known independent reviewer records `requirement_coverage`, `verification_sufficiency` and a structured blocking Finding for a Plan or WP. Verify a fix on the new revision and explicitly resolve it, or record authorized human invalidation. | A WP author reviewing their own work gives 1. Missing identity cannot establish independence. Delete or rename the obligation and rerun green tests. Its predecessor Finding remains open and blocks release until resolved. |
| AC08 lineage and Issue state (C04) | A user-originated blocker carries its immutable source, user-origin flag and pending human gate between drafts. A deferred or not-adopted disposition records reason and revisit conditions. Deferred work remains visible on handoff. | Remove and re-add the link, rename the WP, erase `user_origin`, or omit reason/revisit conditions. Refuse the unauthorized transition. Treating deferral as a withdrawal or marking a human gate cleared from the replacement draft fails. |
| AC08 forwarding #820 / AC3 (B09, G04) | Give A and B distinct responsibilities in a mixed historical disposition row. Explicitly rebind only the named source revision/responsibility to its chosen successor. A later authorized rebind starts from `current_binding`; origin and blocker stay unchanged. | Add unrelated ACs and targets to the same row and reuse the label `AC3` for a different duty. Neither grouped transitive reachability nor raw ID equality forwards them. Assert the exact singleton successor and unchanged unrelated items. |
| AC05 actual-touch scope (B12) | Give two active WPs overlapping allowed directories and disjoint changed files. Both can proceed without locking the directory. | Edit the same concrete file under both and report the collision. A protected governance path remains protected under a broad allowed prefix. Rename an out-of-scope file into scope and test the old path too (1). |

### Reports and handoff

| Pair | Control | Negative variant and oracle |
| --- | --- | --- |
| AC09 verdict aggregation (B03, G10) | Apply one lattice at item, surface, invariant, WP, Plan and release. Permuting items or nesting yields equivalent findings. A configured pass is 0. Explicit non-release `check --allow-unconfigured` may produce OBSERVED (0). | Unconfigured default check/release yields 3 and release cannot opt out. Mix a confirmed breach (1), a missing required ID (2) and contradictory witnesses on an overlapping obligation (CONFLICT, 2). Preserve the breach, typed `missing[]`, both witness chains and exact `overlap`. With an additional config error exit 3, retaining established findings. Unaffected siblings remain independently judged. |
| AC09 deterministic reporting (B03, B16) | Supply exactly the same candidate, policy, execution tuple, explicit date and observations to each host. Compare canonical JSON bytes and matching text/Markdown facts. Direct, reused and absent evidence carry `evidence_method` values `direct`, `reused` and `none`. | Omit an assertion count unknown to the producer. JSON contains null and a reason, distinct from an actual measured zero. Header facts include trust tier, governance diffs, policy digest, real counts and product tree ahead of findings. A guessed zero or missing-data row labeled direct fails. |
| AC07 compact handoff (B08, C25) | Reopen an existing chat at revision 2. Advance policy to revision 3 between prompts without firing SessionStart. Each UserPromptSubmit obtains fresh `status --compact` with policy digest, pending count, truncation marker, active Spikes/blockers, carried notes and role-specific `next` and `next_permitted`. | Revoke the Maker's right while the old chat remains open. The project still needs an approval, the Maker cannot grant it, and Stop/TaskCompleted rechecks the current state. A cached prior permission or a silently truncated blocker list fails. |

## Direct execution, evidence and delivery (Stage 2)

| Pair | Control | Negative variant and oracle |
| --- | --- | --- |
| AC10 trust tiers (B08) | Run the same policy and candidate in ordinary in-repo, signed in-repo and external-governance configurations. Report `advisory-in-repo`, `signed-decisions` and `external-governance-dir` respectively. In the external sandbox the Maker has no write access to its policy and the Verifier reads the trusted revision. | Try to change an invariant, a check command and its decision from the Maker context. The host denies these external writes. An advisory checkout cannot claim physical isolation. In each mode, reporting hides private paths while making governance changes visible at the top. |
| AC11 preflight (B06, A06 V6, G09) | A well-formed in-scope candidate with a satisfied dependency and valid declaration starts the declared command, which writes an invocation marker. Observe two named passing cases and their real counts. | Independently break schema, dependencies, scope or command definitions, widen a WP's allowance, or replace a required command with a trivial success without authorization. Each run returns the applicable 3 or 1 before any command writes a marker. Reusing preplanted XML cannot supply direct evidence. |
| AC11 sealing | An unchanged clean candidate has equal pre/post product trees and a receipt for its check ID, command digest, OS, architecture and tool version. A dirty WORKTREE may report iteration observations. | Have the command change a tracked byte and still emit passing output. The two tree IDs differ, exit is 2 and no valid receipt is sealed. Alter any member of the execution tuple and verify the old receipt cannot certify the new context. |
| AC11 process bounds | Use declared argv, bounded concurrent stdout/stderr readers and a foreground command that fills both pipes within the limits. Confirm exact observed cases and successful completion. | Separately exceed a byte limit, interrupt the process, hang the direct child, or let an inherited output handle stay open after the direct child exits. Truncation, interruption, timeout and unresolved handles yield 2 without sealing. On timeout kill and reap the direct child. Bound final output drain; record incomplete capture and return within the deadline. Detached/background work is prohibited. Verify cleanup of the direct child only. |
| AC12 named native cases (B06) | Parse a complete live CrateLens JSON v2 structural result, JUnit named positive/negative cases and Go named start/pass events from `go test -json -count=1`. Match exact check IDs and surfaces. | Reject trust in incomplete CrateLens collection, a skipped/xfail or zero-collected suite, setup/teardown errors, Go package-only success, `[no test files]`, a cached package or a truncated stream. A known required test failure remains 1; absent trustworthy execution gives 2. A summary declaring success cannot mask a failed child. |
| AC12 keyed deduplication (B06) | Supply two distinct, uniquely located required cases with independent run identities. An identical input file repeated under another path earns credit once. Keep raw artifact SHA-256 from original bytes (C15). | Duplicate a locator ambiguously inside one run with competing results. Report an ambiguous locator (2) without choosing first or last; clean sibling IDs retain their credit. Replaying a run ID or changing JSON whitespace cannot manufacture an extra witness or preserve a false raw-byte digest. |
| AC12 surface isolation and external receipts | Supply `export-valid` for web download and scheduled export. An external producer emits a v1 receipt with exact candidate/policy/tuple and matching IDs via `--evidence receipt:<path>`; the unmodified binary agrees with native evidence. | Two web results cannot cover the scheduler (2). Substituting a report, unsupported receipt version, wrong tree or wrong check cannot earn credit. Reversing a test's meaning can still yield a green test exit: the negative behavior fixture and independent sufficiency review must reject it (C11). |
| AC12 original integrity (B16, C27) | Independently hash the original input's bytes. A matching original is `available`. A JUnit producer omitting assertion counts and a structural-only run report null with a reason. | Replace the original with valid but different bytes. Report `substituted` with the observed SHA-256. Delete it and expect `unavailable`. Neither condition supplies the missing original; unmeasured data cannot be counted as zero or relabeled direct evidence. |
| AC13 merge and diff (G02) | Merge, squash and rebase a verified head. If the product tree (excluding in-repo governance), active obligations and execution tuple agree, preserve producer and candidate commit IDs and mark evidence reused. Compare two saved reports offline to locate a new gap, scope breach and verdict delta. | Changing one product byte or the applicable policy/tuple defeats reuse, even with identical case names/counts. A malformed base report gives CONFIG_ERROR (3). A governance-only change that affects a check must still invalidate that check. |
| AC13 release inventory (B10) | A named integrator reconciles every active Plan, requirement/WP, invariant, dependency and blocking Issue/Finding against one clean tree with a fresh release reviewer independent of WP authors and WP PASS reviewers. Exactly matching shared evidence serves two WPs. A technical PASS alone grants no publication authority. | Mark all but one WP ready, hide an active invariant outside the selected WPs, mismatch a tree or omit a distinct surface. The whole gate cannot pass. A genuine open blocker gives 1. Reuse a WP PASS reviewer and deny release. With `--require-release-decision`, technical eligibility cannot replace an explicit matching owner release decision. |
| AC14 hooks and cumulative gates (B08, C25) | Install/status/reinstall/uninstall portable Git pre-commit/pre-push and test direct-run mode. Simulate UserPromptSubmit/SessionStart refresh and Stop/TaskCompleted, with one JSON report and matching exit status. A configured 0 allows completion. | An existing unrelated hook survives or installation declines cleanly. Make an out-of-scope commit with `--no-verify`, then a clean edit. The push, CI, Verifier and completion hook using the same trusted `--base` still see the cumulative breach. Host denies codes 1/2/3, unconfigured observation, invalid schema and report/exit disagreement. |
| AC15 signed decisions | Use a disposable OpenSSH identity and trusted `allowed_signers` to sign the exact approved payload. Strict checks verify target, actor and payload. | Change its reason, revision or target, omit the signature, use an untrusted signer or remove the verifier. `--require-signed-decisions` cannot authorize a decision whose signature cannot be verified. |
| AC16 Spike and disambiguation (B14) | A presentation-only experiment can be noted, dropped or explicitly adopted as a reviewed commitment. For an ambiguous request present two choices with distinct observable consequences for the owner's decision. | Treat hiding a column as permission to expose its data via an API (C20), or change auth, storage or a public contract. The Spike conveys no such authority or release credit. Relabeling the same effect as two options, or selecting a consequential interpretation without approval, fails the agent scenario (C17/C18/C22). |
| AC17 deployed hotfix (B11) | `hotfix start` records exact deployed tag and `rollback_ref`. Verify ancestry and every active invariant or valid scoped exception. After integrating, `hotfix verify-merge-back` checks the fix and target-branch invariants on the named development line. | Branch from an unrelated tag, omit rollback, reintroduce the bug when merging, or relax an invariant on main. A green hotfix-only run cannot complete the lifecycle. |
| AC18 native action and host skill | On each native host with Python 3.9+ and no checkout/setup-python, verify the archive digest, relocate, run it and inspect the summary using a read-only fork token. The <=200-line skill covers both hook boundaries, roles and Spike decisions. | Damage one archive, request an unsupported target or withhold write permissions on a fork. Verify corrupt bytes never execute, unsupported hosts fail explicitly, and read-only reporting still works. |

### Real uncustomized heldout gate (B15, G08, G13)

Select public upstream revisions independently of parser development. Keep their source,
tests and native outputs unchanged. Stage 2 must correctly ingest **at least three
real outputs from distinct producers** drawn from cargo-nextest JUnit XML, pytest JUnit XML,
`go test -json -count=1`, and live CrateLens JSON v2. The inputs must span ecosystems.
Record the upstream commit, actual producer version/command, raw SHA-256,
expected case IDs, observed results and execution environment before the Keelume run.
Source-approved command options for standard output formats are sufficient. Native
producer invocations create the inputs. Preexisting public outputs and separate
declarative fixture policy may also be used when their provenance is verifiable.

Use **at most three total Keelume CLI calls** for the entire heldout run, including
its negative control and any initialization or status call. For example, qualify
passing nextest and live CrateLens outputs from the same Rust candidate in call one.
In call two, use an upstream Go revision with a real failing required test, retaining
its original output and expecting VIOLATION (1). In
call three, withhold one required ID or provide the wrong producer's candidate.
Multiple evidence arguments in one call share a real candidate and validated tuple
per check. Record exact argv, exits, ID-level verdicts, missing codes and counts.
A confirmed native tool failure must stay visible. A missing ID returns 2 even
when other cases pass. Duplicate files, synthetic booking examples, handwritten
XML, source edits, bespoke glue scripts, format converters and hidden extra
Keelume calls cannot qualify the gate. Report the observed coverage for each producer.

### Core and parser guardrail checks

Run pure core unit and property suites with in-memory ports and the same paired
cases as CLI qualification (G05, G07, G12). Permuting independent obligations,
adding an unrelated scenario or relocating the checkout preserves each prior
judgment. Removing the sole supporting witness for a previously satisfied required ID reopens that ID. Re-label the
booking domain as package delivery with identical relationships: the oracle must
still hold (G08). A shadow grant store, external Lean/VM process, fixture-name
special case, skipped/zero-test core or parser job, or an unmeasured reverse-index
cache accepted as a substitute for the pure evaluation fails architecture review.
Reuse the tested verdict table in CLI, report and hook aggregation (G10).
The twelve-command surface must accept a single normal operation without a
prepare step, a generated operation envelope or a private wrapper (G09).

## Owner-controlled release (Stage 3)

| Pair | Control | Negative variant and oracle |
| --- | --- | --- |
| AC19 promotion and publication | After explicit owner approval for each release action, use a reviewed candidate merge and matching tag. Qualify four native artifacts, publish those exact bytes plus SHA256SUMS and validate the live action. | In isolated workflow fixtures use an unapproved promotion, mismatched tag/version, failed smoke, missing archive or changed digest. The corresponding gate must prevent publication. A tampered download must also fail in the live-action test. |
| AC20 Quickstart and commands | Keep the English placeholder in Stages 0-2. In Stage 3 follow the external author's reviewed Quickstart from a clean project, reach a first local check with one invariant and repeat via CI. Exercise the twelve command families against their relevant pairs above. | A walkthrough that requires private governance data, a preinstalled project binary, undocumented commands or an unsupported platform fails the Quickstart acceptance review. |
