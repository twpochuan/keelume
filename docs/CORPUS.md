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

Run on each native AC03 host with unique synthetic sentinels for the checkout root,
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
| AC09 verdict and format cross-product | For each native host and each of text, JSON and Markdown, exercise a configured pass (0), an observed non-gating run (0), a scope breach (1), a missing check (2) and malformed configuration (3). Each output retains its safe diagnostic and expected verdict. | Repeat the entire cross-product with planted sentinels. Inspect stdout and stderr, saved reports and all newly written governance records in both layouts. A single leak fails regardless of exit code. Where a failure forbids a write, assert the absence of partial records. |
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
| AC01 English metadata | Review English identifiers, commit text, PR body and private records. | Insert prohibited prose in each respective synthetic source. Reject it at its applicable guard or review boundary. Keep these generated inputs out of canonical fixture files. |
| AC02 entry points and stack | Build the pinned locked workspace. Help identifies implemented commands, version matches the manifest and a relocated native binary runs doctor with Git available. | Supply an unknown command. Expect CONFIG_ERROR (3). Introducing a forbidden runtime or dependency also fails workspace acceptance. |
| AC02 purity and layering | The pure core consumes model facts and CLI adapters perform path and process operations. Both strict profiles accept this graph. | In separate variants use FS/process/env/time in either pure crate, reverse a layer edge, add a module cycle, use an unsafe or FFI operation, or move a restricted call outside its gateway. Expect the corresponding named rule to reject the change. |
| AC02 port contracts and registries | Inspect all six traits and versioned wire types. Compile a small alternate renderer against the existing port. Register it in the render category and run its positive/negative pair using only supplied data. Core and model remain byte-identical. | Have a renderer read a file, open a socket, start a process or call a sibling adapter through an undeclared dependency. Each variant fails its applicable boundary. Repeat for parsers as that category ships. |
| AC02 community entry points | Follow CONTRIBUTING.md and ADAPTERS.md from a clean checkout to identify the trait, category registry, architecture rule, fixture pair and external wire route. Open the PR and issue templates. | Remove the external protocol instructions or require changes to core, model or a dynamic plugin host for an ordinary adapter. The contribution-path fixture fails. |
| AC02 manifest, size, inventory | A policy matching the actual three crates and modules passes, with no unreferenced rules. | Independently add a patch, a workspace build script, an unowned module or a stale allowlist entry. Each must fail its applicable rule. A 151-line CLI main gives an error. A 451-line ordinary Rust file gives a size warning. |
| AC03 native packages | Build and test on all four specified hosts. Confirm fmt, locked clippy and tests, both live strict CrateLens profiles and English scanning succeed. Verify each archive against the shared SHA256SUMS. Run the extracted binary's version and doctor on its native host outside the checkout. | Change one archive byte after the manifest is produced. Its checksum verification must fail before smoke execution. A missing architecture, wrong binary format, excessive Linux glibc requirement or failing native smoke must withhold qualification. |
| AC03 workflow gates | After the first green native matrix, inspect branch protection and require its checks on main. A qualifying main push may open a draft candidate. | A failing required job blocks protected-branch acceptance. A PR build cannot grant publication authority. Inspect the scaffold without creating a release tag or publishing a release. |

## Adoption, commitments and shared judgments (Stage 1)

| Pair | Control | Negative variant and oracle |
| --- | --- | --- |
| AC04 root selection | Initialize a temporary in-repo root and an external root. A configured environment selects the latter. An explicit path selects its own identifiable policy. Repeating initialization preserves user records. | Point a reader at a missing explicit root while a default root exists. Expect CONFIG_ERROR (3) identifying the missing configured root without echoing its path. |
| AC04 strict records | Load one version-1 entity per file. Retry an interrupted write and race two updates. Readers see a complete record and each writer either takes effect or receives an explicit conflict. | Independently add an unknown TOML key, duplicate ID, dangling WP dependency or unsupported version. Expect CONFIG_ERROR (3) and a record-specific finding. |
| AC04 local auxiliary paths | Declare a synthetic local tool cache in the untracked local settings. Shared WP scope and policy digest are unchanged. | Try to classify an existing tracked out-of-scope product file as a local cache. The scope violation must remain visible. |
| AC05 progressive Plan | A configuration with one invariant and no Plan loads. Add PLAN-001 with WP-A for booking and WP-B for export, dependent on a satisfied WP-A. Evaluation preserves INV-001. | Omit INV-001 in a successor Plan and supply verified evidence of a five-seat weekday booking. Report the still-active INV-001 violation (1). |
| AC05 WP scope and dependencies | Modify only booking paths under WP-A. All owners and prerequisites match. | Move an out-of-scope file into booking. Its old path still violates scope (1). An unmet WP prerequisite yields 1. A dependency cycle yields CONFIG_ERROR (3) and identifies the cycle. |
| AC06 decisions | Record an owner amendment to the precise old and new obligation, then evaluate the new limit. An authorized withdrawal preserves its provenance. | Reuse a decision for a different target/change, delete an invariant, weaken an AC or replace a frozen check without authority. Each yields VIOLATION (1) identifying the unexpected delta. |
| AC06 expiring exception | Approve six seats on weekends through Sunday 2027-01-31. Six on that Sunday and four on weekdays meet the rule. | Five on Friday 2027-01-29 or six on Saturday 2027-02-06 violates (1). If the date needed to establish validity is unavailable, the exception cannot yield PASS. |
| AC07 cold handoff | Start a fresh process in the checkout. Status names the active Plan, both WPs, required obligations, active Spike and blocker and identifies the missing export evidence. | Remove a required receipt while retaining passing web evidence. Status must name the missing check or surface, so the next Verifier can locate it. |
| AC07 fine-grained impact | Compare two revisions of a Plan with 35 obligations. Add three and reformat the existing ones. All 35 existing digests and valid reviews remain unchanged. | Change one existing obligation and remove another. Only those old IDs are changed/removed. When comparison cannot establish an identity, report unknown and INCOMPLETE (2). |
| AC08 split review | Record passing requirement_coverage and verification_sufficiency against their own inputs. A formatting-only edit preserves both. | Change just the test method. Keep requirement coverage current, mark verification sufficiency stale and withhold readiness pending fresh review. A substantive requirement change also invalidates its coverage conclusion. |
| AC08 Issue continuity | Create a blocker in WP-A and authorize forwarding to WP-B. The origin_ref and its provenance remain identical, the current_binding changes and the blocker remains visible. | Change origin_ref, forward without authorization or silently close by changing binding. Each produces a violation (1). An unresolved, validly forwarded blocker still blocks release (1). |
| AC09 WORKTREE and base | A staged edit, a later unstaged edit and a new product file all appear in the local candidate without making a commit. The default dirty base is HEAD and an explicit base remains authoritative. | Stage an out-of-scope file then leave another change unstaged. Detect the scope violation (1) in the composite candidate. Attempts to seal a dirty candidate or use it for release remain INCOMPLETE (2). |
| AC09 deterministic reports | Evaluate the same committed data, explicit date and policy on all four hosts. Canonical JSON bytes agree. Text, JSON and Markdown identify matching policy, tree, counts and findings. | Add both a scope breach and missing evidence. Expect 2 and retain both findings. Introduce an invalid configuration and expect 3. A genuinely unconfigured non-gating run yields OBSERVED (0), distinguishable from configured PASS (0). |

## Local operation, PR evidence and delivery (Stage 2)

| Pair | Control | Negative variant and oracle |
| --- | --- | --- |
| AC10 external policy and roles | Give the Maker write access only to the product checkout. An independent Verifier reads a trusted external policy, runs checks and records split review. An owner decision authorizes a specified change. | From the Maker context attempt to modify the test policy, invariant and decision in the protected root. The host denies writes. A receipt recorded before an authorized policy weakening carries the old digest and cannot satisfy changed obligations. |
| AC11 direct execution | A declared process yields two passing named test cases. Check the actual process execution, exit code, parsed counts, policy digest and same pre/post tree in the report. | Preplant a passing XML file, then execute a check which produces zero tests or a failing case. The stale file gives no credit. Detect 0 tests as INCOMPLETE (2) and an observed failing required case as VIOLATION (1). |
| AC11 tree lock | Run against a clean commit and emit an authorized, sealed receipt. A dirty candidate can still produce an iteration report with observed counts. | Make the declared command edit a tracked product file and then exit successfully with two passing cases. Expect INCOMPLETE (2), differing tree identities and no valid sealed receipt. |
| AC12 CrateLens JSON v2 | Supply a schema_version 2 report with a complete passing required structural check for H. Credit the structural check and mark the test count inapplicable. | Use an incomplete collection report, wrong schema version or missing policy provenance. It cannot satisfy the required check. A valid report with a confirmed applicable rule violation yields 1. |
| AC12 JUnit XML | Supply nextest/pytest/vitest-style suites with named, passing required cases tied to the selected surface and candidate. Report actual case counts. | Skipping the required case, collecting zero cases or omitting its suite yields INCOMPLETE (2). A named failing case yields VIOLATION (1), including when summary attributes suggest success. |
| AC12 Go event stream | Provide package and named test start/pass events. Count the required test once. | A package-only pass, skip of the required test or truncated event stream gives INCOMPLETE (2). A named required test failure yields VIOLATION (1). |
| AC12 normalized receipt | Read an EV receipt bound to H, its actual tree, current policy, check ID and surface. Credit its observed results. | Supply conflicting trusted outcomes for the same candidate/check or an unrelated candidate. Preserve the conflict or mismatch and return INCOMPLETE (2). |
| AC12 external receipt v1 | A standard-library Python producer writes a keelume-receipt with schema_version 1, candidate and policy provenance, a named check and measured outcome. Feed it through `--evidence receipt:<path>` to an unchanged binary. Match the verdict and counts from equivalent native evidence. | Feed a report in place of the receipt, an unsupported schema version or a receipt for the wrong tree. Each fails acceptance, and none satisfies the required check. |
| AC12 surface coverage | Supply `export-valid` on both web download and scheduled export with real passing cases. Expect PASS (0). | Duplicate the web receipt and omit scheduled export. Expect INCOMPLETE (2) naming scheduled export regardless of the total passing count. |
| AC13 merge and squash | Create PR head H, a merge and a squash with different commits and identical product trees. Include a governance-only change with equivalent policy. Both candidates reuse H's evidence and retain the producer commit. | Change one product byte while preserving the check ID and count. The new tree cannot reuse H's evidence (2). Change the relevant policy alone and the old policy binding likewise fails. |
| AC13 report diff | Compare two saved schema-1 reports offline after removing the checkout. Show the newly uncovered surface, new path violation and changed verdict. | Use an invalid base report. Expect CONFIG_ERROR (3) with the input identified. |
| AC13 integrated release | Two eligible WPs share the same committed candidate and an identical surface/check obligation. A single integrator reuses its evidence with both reviews current and release approved. | Bind one WP to a different product tree, omit a distinct obligation's evidence or require a stale review. Release cannot pass. With otherwise complete evidence, an open blocker or unmet prerequisite produces VIOLATION (1). |
| AC14 hook lifecycle | On each host install, inspect, reinstall and uninstall hooks in a temporary repository. Check both pre-commit and pre-push and the direct-run option. | Seed an unrelated user hook. Installation and removal must preserve its content or decline the conflicting operation without data loss. Status must distinguish an absent hook from an installed one. |
| AC14 cumulative gates | Between B and H make only in-scope commits. Pre-push and a fresh Verifier using the same trusted base agree on PASS (0). | Commit an out-of-scope edit with --no-verify, then a clean in-scope edit. The cumulative pre-push, host completion, CI and independent Verifier checks still identify the earlier path and exit 1. |
| AC14 external report v1 | An independently written consumer parses one keelume-report with schema_version 1 from stdout. Check candidate identity, policy digest, counts, findings and matching process exit code. Feed the same bytes to a local hook and a CI consumer. | Present a future schema or a report whose verdict disagrees with the process code. The fixture consumer refuses to mark the work complete. |
| AC14 Stop/TaskCompleted | Simulate a host reading one schema-1 JSON report from stdout and consuming its matching exit code. A configured pass allows completion. | Inject each of a violation (1), missing required evidence (2) and invalid config (3). The host blocks all three and can show a reason from each report. |
| AC15 signed decisions | Sign the exact decision using a disposable OpenSSH identity in trusted allowed_signers. Strict check and release-check verify the matching actor and payload. | Retain the signature while changing the reason/target, omit it or present a key outside allowed_signers. None may authorize the change. Removing the verifier must yield an explicit non-pass under strict mode. |
| AC16 Spike isolation | Start a Spike, add a note and explicitly adopt it into a commitment. Its WP earns credit after the ordinary check and review. | Drop a Spike or leave it active and present the note as sole release evidence. Existing commitments remain binding and the missing formal evidence is reported. |
| AC17 hotfix merge-back | Branch from the deployed tag, verify the change, merge the accepted fix back and run hotfix check. Report the baseline and completed merge-back. | Use a different baseline or omit the fix on the development line. Green results on the hotfix branch alone cannot yield a completed merge-back. |
| AC18 action and agent instructions | Execute the composite action on all four clean hosts with Python 3.9+ and no project checkout or setup-python. Read-only fork execution writes its summary. The <=200-line agent skill leads a Maker and Verifier through distinct local roles. | Alter a downloaded archive and observe rejection before extraction or execution. An unsupported host fails clearly. With write permissions unavailable on a fork, the supported reporting path must still work. |

## Owner-controlled release (Stage 3)

| Pair | Control | Negative variant and oracle |
| --- | --- | --- |
| AC19 promotion and publication | After explicit owner approval for each release action, use a reviewed candidate merge and matching tag. Qualify four native artifacts, publish those exact bytes plus SHA256SUMS and validate the live action. | In isolated workflow fixtures use an unapproved promotion, mismatched tag/version, failed smoke, missing archive or changed digest. The corresponding gate must prevent publication. A tampered download must also fail in the live-action test. |
| AC20 Quickstart and commands | Keep the English placeholder in Stages 0-2. In Stage 3 follow the external author's reviewed Quickstart from a clean project, reach a first local check with one invariant and repeat via CI. Exercise the twelve command families against their relevant pairs above. | A walkthrough that requires private governance data, a preinstalled project binary, undocumented commands or an unsupported platform fails the Quickstart acceptance review. |
