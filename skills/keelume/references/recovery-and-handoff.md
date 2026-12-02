# Recovery and handoff

## keelume/1 recovery

Recover the goal, effective grant, fixed source, unaccepted WIP, unfinished duties
and next decision from the [single current work entry](../SKILL.md#keep-one-current-work-entry).
Use the designated binary and its actual roots; observe current owner facts
without inferring readiness from a summary. Follow the
[common operation contract](governance-workflow.md#common-operation-contract)
and [matching profile](governance-workflow.md#current-profile-and-operation-versions).
Unknown effects have three different recovery contracts:

| Affected effect | Recovery input and next action |
| --- | --- |
| Canonical governance mutation | [Complete original operation → query/Exact/pending](#canonical-operation-recovery) |
| Workspace/materials publication | [Original request, preimage and stage → inspect/current read](#workspace-and-materials-publication-recovery) |
| Earlier external execution | [Preserve the original request, handle, captures and provider](#herdr-in-flight-recovery-and-withdrawal) |

Do not use one family's success as another family's receipt. An unsupported
version retains its existing matching-version recovery obligations; it does not
authorize fallback, migration or a new governor. Stop the affected operation,
continue independent authorized work, and preserve the concrete unresolved inputs.

## Result retention and transition boundary

Keep complete inputs while an outcome or its remaining effects are unresolved.
Once settled, follow the owner's required request/result/receipt retention and
[evidence policy](engineering-guidance.md#keep-evidence-useful-without-duplicating-it).
Accepted raw-output retirement is different from a missing current recovery input.
Retain originals actually required by a fixed governor without blanket archives
or replacing its installed resources.

## Classify before retrying

| Observation | Next action | Do not infer |
|---|---|---|
| Host refused or never launched the command | Inspect the host result and actual process/session; use the normal permission route. A bounded retry may follow the user's instruction after checking side effects. | That Git/governor ran, deadlocked or failed. |
| CLI rejected a malformed request before any durable effect | Preserve the failure and verify no write occurred. If the matching public contract specifies the correction and the existing grant covers it, correct the payload with a new operation ID and continue. | That the original human approval expired, or that trial-and-error payloads may substitute for a missing contract. |
| Owner rejected before durable mutation | Fix the stated prerequisite through its public owner; reread current roots for a genuinely new request. | That a different tool, cwd or actor creates permission. |
| Durable receipt exists but runtime publication failed | Preserve the committed receipt and original operation; check canonical state, then follow that owner's publication path for a still-valid Attempt. | That the domain mutation should be repeated with a new operation ID. |
| Observation expired while a process/session remains live | Re-poll that handle or inspect its actual conversation/output. | That timeout or absence from a list proves termination. |
| Exact historical retry returns the original receipt | Retain its original event/candidate basis and compare current state separately. | That old success reopens an Attempt, re-resolves a later reopened Finding or grants a new lease. |

An operation ID identifies one exact logical request. Keep the original request unchanged for Exact retry. Changed roots, actor or payload make a new logical request. Conflict and corruption are not Missing. Never repair canonical events, immutable revisions or runtime receipts by hand.

## Recover a reading or handoff

For InProgress work, use the [active overview](governance-workflow.md#active-attempt-reading),
then its returned bound section requests to read complete commitments, rights,
checkpoint and applicable Finding originals. For ReviewPending, ChangesRequested
or Accepted, use the [postreview reader](governance-workflow.md#postreview-reader-and-freshheld-projections).
Aborted work remains available through exact-ID current/history audit reads.
To transfer an InProgress Attempt after a host disappears, recover the
[outgoing appointment, saved HEAD and named receiver](governance-workflow.md#assign-a-saved-attempt-to-another-implementer).
Keep the original workspace and pending operation locators. The incoming
implementer can recover saved work and the recorded participant history.
Unacquired working-tree changes remain unknown.
A null checkpoint or unavailable current source is not an empty obligation set.
Fresh reads recheck their contract; a held reading stays an old observation.

To continue an implementation judgment, retain its whole
[review subject](governance-workflow.md#implementation-review-preparation).
Same-Attempt CR/Resume/new Submit or changed judged Findings cannot silently
retarget an old statement. Reopen intended originals and revisit that judgment.
For separate Finding or Issue discovery, follow the owner's returned read requests
from status/active/postreview. Keep stable IDs, reasons and revisit conditions;
unknown impact or unavailable history is not closed work.

For long output, preserve the actual complete successful JSON stdout once and
follow [saved-output display](governance-workflow.md#saved-public-output-display)
using its whole `data.next_request` until null. A truncated tool preview is not
the original. Workspace text uses implementation_root; the bound materials reader uses the canonical root required by its request. A replace judgment keeps the selected original's hash;
a fresh reading cannot silently update its preimage to force an older intent
through. Display completion proves neither semantic reading nor current authority.

### Recover a private Save or source delivery

Reopen the original ordinary checkout with the same account state directory.
Use the returned private `read_binding` to read the original Save and its
owner's Exact, pending or missing result. Retain the selected private checkout,
its Git administrative directory and its account association. Its private Git
administrative directory contains the generation-specific source choices, Save
originals, prior file copies and delivery records under `keelume-private`.
Ordinary Git clones omit these local recovery files. A preserved private Git
commit proves its saved tree. Recovery of a selected local operation also uses
its actual bound administrative files. Preserve them in the private backup.

If a private Save is recorded and a public file conflicts, preserve the public
edit and inspect its preimage, index, source-commit identity and destination
before retrying the same selected delivery. The original private receipt
remains readable while delivery is pending. A recorded completed delivery can
return its previous outcome on retry. Check the current working file or
recipient commit for present contents. A private declaration, a source
selection, a working-file delivery and a Git commit each have a separate
result. A pending source delivery retains the public branch, original commit,
affected index preimage and expected working-file content and executable mode.
A changed branch, commit or affected index needs inspection and a fresh choice
if that change is intended. Use the ordinary source-delivery request
`{kind:"inspect_save",choice_digest,operation_id,relative_path}` to reread the
prepared public basis and any recorded completion, including after revocation.
Earlier receipts without a prepared basis remain available at their original
private location. Compare current contents and refs in the named destination.
To trace an interpretation privately, reopen from
the same ordinary checkout and use the returned `read_interpretation` binding.
The selected private Git directory holds the original and owner confirmation.


For early protected projects that created an exact Save or source-choice
original under `.keelume-local/privacy` during active work, the ordinary
`project privacy` action `{kind:"recover_storage",records:[{kind,id,raw_sha256}]}`
takes the private original's actual digest and its bound Save operation or
source-choice ID. It preserves a checked generation-specific copy and the
original file itself under the private Git directory. It refuses tracked
originals, unexpected bytes and unknown classes. Reentry inspects the two
locations and can finish the same relocation. Re-read the existing operation
after recovery and resume its returned owner step.

<a id="recover-an-enrollment-or-withdrawal"></a>

## Recover a historical enrollment or withdrawal

An interrupted change to an earlier installation belongs to the binary and
resource version that created it. Preserve the exact original entry, host,
Project roots, membership, request, pending markers and observed settings
digests. Check that owner's retained inventory and original material operations
before deciding whether the existing authorization covers recovery. A later
admission can have a different identity. Keep conflicting or incomplete
observations pending with the installation owner.

## Workspace and materials publication recovery

These effects return `canonical_receipt:false`. Their operation IDs bind private
reservations, not durable canonical receipts or replay idempotency. After a lost
reply, use `workspace inspect` or `materials inspect` with the complete original
request. Read current target facts and complete text through its authorized
reader, compare the retained preimage and intended result, and decide what still
needs to happen. Successful cleanup can leave attribution unknown.

For example, replacing `foo` with `foo bar` leaves `foo` uniquely matched and can
produce `foo bar bar` on replay. A remaining match is not permission to retry.
Keep the complete request, before-image and necessary stage materials while
uncertain. Use a fresh returned `observed_binding` and current rights/mode for
`workspace discard` or `materials discard`; inspection grants neither cleanup
nor a new edit. Bootstrap defaults use their separate `defaults-inspect` and
`defaults-discard` original-init contract. See the exact
[workspace](governance-workflow.md#workspace-editing-and-recovery) and
[materials](governance-workflow.md#material-storage-and-native-entry-use) requests.

## Canonical operation recovery

After lost output, use the complete original init, Plan candidate/decision,
Plan Review, WorkPackage candidate/Review, Attempt/Finding or current Release request
with `query operation`, preserving
that operation's original schema under its matching contract.
For retained operations, query returns the original Exact
result/audit, Conflict or Missing at one checked cut; it takes no writer,
fsyncs nothing, repairs no publication and issues no lease. Locator coverage
lag includes the unindexed canonical tail. Missing/corrupt required locator
data, unresolved partial tail, incompatible profile and unqualified owner
state are not Missing. A Missing observation reserves nothing against an
in-flight operation.

Preserve the original `operation_epoch` as part of the full operation key.
Closed retained epochs cannot admit new work; retired epochs return
`operation_retired` without reconstructing the old outcome, while future epochs
refuse. Do not replace an epoch to turn an unresolved request into new work.
Use the [retirement and pending contract](governance-workflow.md#operation-epochs-retirement-and-pending-operations)
for the exact public selectors. Pending Save and Evidence duties may survive a
closed/retired epoch because their current owner explicitly retains those
obligations, not because historical absence implies Missing.

When an original is unavailable, mixed `query pending` v2 lists Attempt and
Evidence keys, then retrieves the selected owner's retained complete request.
The separate v1 contract enumerates Saves only; do not mix their selectors or
cursors. Preserve the full original generation/epoch/operation key. Copy
continuations unchanged and reacquire on source drift. `not_pending` infers no
historical outcome and cannot exclude concurrent in-flight work.

An Attempt pending result supplies its Save request and intent receipt, not
completed Git Save. Inspect `query operation` with that unchanged request;
remaining Save effects still require its original authorization, restrictions
and current recovery conditions. Never replace the operation, reset the index or
move refs to hide an unknown outcome.

Continue and Save retain WorkPackage's closed Approved-successor originals, including
the exact basis and original cut. An own-intent append can advance the observed
cut without changing that fixed decision or request. Completed Save keeps the
necessary compact WorkPackage proof after pending recovery data retires; cold, tail,
lazy seeds and retained Exact must still validate it. Missing necessary originals
are a refusal, not Missing, a fresh preparation, or normal retirement.

Accepted-predecessor Start uses the explicit schema-3 Accepted-predecessor field and strict WorkPackage
ancestry. Once durable, the new Attempt remains current through publication
failure, lost output or later Abort; do not choose the historical Accepted as a
replacement. Preserve the current lineage's original base and necessary WorkPackage/Git
originals. The complete A4/F4 pairing does not decode or retry an unresolved
A3/F3 operation; its original profile/binary obligations remain separate.

For human close/reopen, preserve the exact decision subject, complete original
request and its acknowledgment. An unrelated owner cut may justify fresh
preparation before submission while the subject remains unchanged; it does not
justify replacing an unknown submitted request. Query that original operation.
Exact of an earlier close returns its original result and cannot re-close a later
Open version. Likewise, lost Resolve output is not proof that Resolve failed.
Inspect durable and publication outcomes separately; normal Automatic publication
can preserve a valid original lease but never creates or revives one here.

For a settled decision, follow the current Finding's chronological change index
to recover exact original note/confirmation/source, including after lawful
retirement and clone. The necessary owner chain remains distinct from operation
receipts: `operation_retired` does not reconstruct a receipt or mean the decision
original is missing. A broken necessary chain is a source failure, not an empty
history. A reopened version needs its own lawful proof; old Accepted/Resolved
references do not restore eligibility. Preserve the Open issue and actual proof
gap instead of creating a fake Approved revision, empty product diff or replacement
Finding to manufacture a route. Closing does not withdraw Plan/WorkPackage commitments.

An Evidence pending result supplies its canonical run request, retained manifest
and owner observation, with receipt availability explicitly not queried.
Use the [Evidence original-operation query](governance-workflow.md#controlled-evidence-and-original-operation-query)
to distinguish the final public receipt from an internal phase receipt and
pending recovery. Only an original final is public Exact; even that result may
retain unknown process completion. A legally retired phase can remain pending
without its old receipt. Arbitrarily missing required originals still fail.
Neither query nor retry grants another spawn, reconstructs a retired receipt or
proves descendants/external effects stopped. Preserve unresolved execution
observations and recovery inputs instead of treating old raw paths as authority.

Retirement preview is read-only and binds the proposed subject. A lawful
`project retire` preserves its receipt even when cleanup is incomplete; inspect
that receipt and cleanup state separately, then use the unchanged original for
supported recovery. Keep required current owner inputs, all still-selectable
direct Approved Plan originals, pending Save recovery contents, necessary Evidence
request/manifest/phase contents and current Release request/snapshot originals.
Also retain the owner-required Finding decision chain and current Accepted/current
lineage delivery bases, compact WorkPackage/ancestry originals and canonical membership;
completed Save is not permission to discard its proof. Equal necessary bases/keys
are deduplicated, not replaced with an agent summary. A clone still needs this
current closure, not every legally retired raw output or old operation request.
Missing required content must fail explicitly. Do not manually remove content or
assume a preview authorizes deletion. Successful
cleanup is neither WorkPackage acceptance nor release/governor adoption.

For Release, use the [current Release contract](governance-workflow.md#current-release-observations-and-reconciliation).
Snapshot/current are fresh observations; review-confirmation prepares a proposal.
None provides human approval or a lease. A prior reconciliation can remain
historically readable without being currently applicable. Preserve the genuine
review and human approval, their originally observed snapshot roots and the
complete reconcile request. Clock-only snapshot changes do not justify rewriting
those declarations; changed basis/readiness can still refuse fresh admission.
Finding changes can alter that semantic basis even when nonblocking; retain the
old reconciliation as history and obtain the genuinely rebound declarations when
needed. Do not substitute an older Accepted Attempt for the unique current source.
Lost reconcile output uses ordinary original-operation query/retry, not a
process recovery or legacy `scope:"whole_project"` fallback.

A lawful canonical retry keeps the complete original request and operation ID.
Exact confirms durability and returns the immutable first receipt with historical
publication; it does not append again, refresh bindings or resurrect runtime.
Only the Review courier has its documented semantic Exact exception. Preserve a
known receipt and any later publication limitation instead of calling it Missing.

Keep unresolved-submission inputs distinct from optional diagnostics attached
to a committed compact Review result. Ordinary current reads and historical
Exact do not require retired raw supporting outputs. Necessary current
dependencies, including the Project and required Plan artifacts, still apply.
An unsettled next Plan/WorkPackage publication is not an empty current state:
status/validation refuse it, while original init query can remain Exact with
`source_observation:"unsettled"`. Only its matching complete original can finish
that publication; never assign an orphan to a replacement operation.

### Tail, cache and publication repair

`doctor tail` is read-only. It reports the checked generation/profile,
`authority.last_sequence`, `authority.last_digest`, locator state,
`used_previous_base`, `owner_qualification`, an optional physical tail repair
plan and a recoverable action. Source drift is a failed read, not owner unavailability. A compatible valid
previous base plus checked tail can recover a rejected current base; it cannot
convert older profiles or unresolved operations. An unavailable owner remains
unqualified even when physical recovery succeeds.
An invalid pointer
or absence of every necessary base fails closed and preserves WIP. Checksums
alone do not establish semantic roots. Current bases and pointer are
authority-bearing, not disposable caches.

`recover cache-rebuild` takes exactly `protocol:"keelume/1"`, the observed
`generation_id`, `expected_last_sequence`, explicit nullable
`expected_last_digest` and `confirmation:"rebuild_cache"`. It rechecks the
physical cut under the writer and may rebuild the derived locator before
semantic owner qualification. Only qualified state can materialize a current
base, and only when rollover is due or a rejected current base is being
recovered. A successful locator rebuild alone is not successful owner/base
recovery. No-clobber collisions and missing required inputs remain errors.

Failures after locator work retain the original source/code/cause and expose
`derived_effects.locator`, `derived_effects.current_base`,
`domain_mutation_requested:false`, the expected cut and a newly checked
`domain_event_cut` of `unchanged`, `changed` or `unavailable`.
Report those actual or uncertain effects; do not claim the whole operation
had no effect, that the domain cut was unchanged when unobserved, or that the
owner qualified. Recovery does not request a domain mutation, mint a domain
receipt/approval/lease or substitute arbitrary full-history admission.

For an actual incomplete final line, `recover tail-plan` returns the complete
strict physical plan including protocol. Copy that returned object unchanged,
add only `confirmation:"apply_tail_repair:<returned plan_digest>"`, and submit
it to `recover tail-apply` under applicable recovery authorization. Do not
truncate manually, add legacy schema fields or calculate substitute digests.
Applied/AlreadyApplied preserve complete domain history.
The plan binds the observed physical file stamp as well as its bytes. If that
file changes, restoring equal bytes does not restore the old observation: keep
the stale refusal, obtain a fresh public plan and bind its new confirmation.
A physically valid
complete event with an unsupported semantic owner route does not prevent
removing a real partial suffix after it; the complete event remains unchanged
and owner qualification remains unavailable. A physically malformed complete
event is not a removable partial tail. Repair neither assigns an orphan to a
new operation nor publishes runtime.

Recovery cannot enable an absent route or convert a real legacy `.cpb`.
Same-root cutover, necessary backups and adoption retain their separately
authorized boundary. Preserve domain events and repair forward; never hand-edit
canonical history, current pointers or leases. For an unavailable implementation
checkout, use only the selected version's documented canonical-only Attempt
recovery; normal Abort is not an automatic fallback.

<a id="herdr-in-flight-recovery-and-withdrawal"></a>

## Recover external work started by an earlier provider

An earlier Herdr or native operation remains bound to its original binary,
resources and operation root. From the current work entry, locate the actual
commission, request, prepared reference or work handle, captures, latest complete
result, Report selection and each unresolved predecessor. Keep their paths and
the available official session locator. For an already authorized recovery use
the procedure shipped with that version and preserve its observations.

A timeout or a missing listing leaves the operation's effect unknown. A later
successful read, a child exit and a completed Report each establish only their
own result. For example, if delivery of a prior answer is uncertain, the
original send and its captures still matter after the Report arrives. Keep the
private originals needed to resolve that send. Reissuing a launch or an answer
could repeat a real effect. If the original owner cannot identify what happened,
record the missing input and the uncertainty. A governance mutation has its own
[original-operation recovery](#canonical-operation-recovery).

For a completed Report, use the [bound materials request](governance-workflow.md#read-a-completed-report-or-material)
to read the full attributed text. A new root requires a reader that the
materials owner binds there. A copied repository can carry the shared Report.
Private handles, captures, leases and active sessions retain their original
bindings. Follow [project-data selection](governance-workflow.md#project-data-and-fixed-workset-defaults)
for any still-needed original or fixture.

Withdrawing a commission, closing a particular terminal and removing a shared
installation have different owners and effects. Keep in-flight and unresolved
operations identifiable. Before touching shared resources, determine which
other work uses them and which action the applicable grant covers.

## One current work entry

The [Skill's work-entry rule](../SKILL.md#keep-one-current-work-entry) is the single
handoff definition. Link the originals still needed for next action, actual
recovery dependencies and checked durable copy where required. The receiving
owner rechecks authority and states which originals it needs. A copied fixture
neither relocates authority nor proves resumability; a completed Report does not
settle unknown execution effects.

<a id="hook-and-lease-recovery"></a>
<a id="workspace-rebinding-or-lawful-exit"></a>
<a id="storage-and-installation-recovery"></a>

## Legacy fixed-governor recovery — not a new-major fallback

The old hook/lease, workspace rebinding and storage anchors above refer to the
legacy edition. Use the project's designated fixed binary and its matching
installed recovery resource for exact actors, source references, requests and
allowed actions. The candidate no longer copies those version-specific schemas.
Keep the original requests and required recovery materials; do not substitute
`keelume/1`, switch binaries, change cwd/actor, disable hooks or hand-edit authority
to escape a refusal. [Legacy workflow navigation](governance-workflow.md#legacy-fixed-governor-workflow--not-a-new-major-fallback)
uses that same matching package, not the candidate's init schema.
