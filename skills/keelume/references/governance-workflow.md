# Keelume public workflow

## Choose the complete operation

| Intended work | Read this journey |
| --- | --- |
| Initialize or inspect an authorized project | [Init and current selectors](#initialize-or-inspect-a-project) |
| Open the release and check its executable and guides | [Installation and diagnostics](#installation-and-diagnostics) |
| Reopen a saved Report or interpret an interrupted external operation | [Bound Report reader](#read-a-completed-report-or-material), [original-operation recovery](recovery-and-handoff.md#keelume1-recovery) |
| Read/write materials or edit an authorized workspace | [Read a Report](#read-a-completed-report-or-material), [write/recover materials](#write-and-recover-materials), [workspace](#workspace-editing-and-recovery) |
| Author → save/freeze → independently review a Plan or WorkPackage | [Candidate intentions](#candidate-intention-preparation), [Plan review](#plan-review-journey), [WorkPackage preparation/review](#workpackage-preparation-and-review-journey) |
| Approve/select commitments or revise an Approved baseline | [Plan decisions](#plan-commitment-and-decision-preparation), [WorkPackage approval](#workpackage-durable-review-frozen-correction-and-approval), [baseline change](#current-responsibility-applicability-and-frozen-plan-baseline-changes) |
| Start → read rights → work/checkpoint → Submit | [Attempt preparation](#ordinary-operation-preparation), [execution/Save/Continue](#attempt-execution-save-and-continue), [active reading](#active-attempt-reading) |
| Submit → independent review → Finding/CR → correction → Resume | [Review preparation](#implementation-review-preparation), [Finding originals](#finding-discovery-decision-originals-and-human-changes), [Resume](#ordinary-operation-preparation) |
| Select verification → materialize manifest → save/Submit → run | [Controlled Evidence](#controlled-evidence-and-original-operation-query) |
| Record or decide an unresolved question | [Issue preparation](#issue-operation-preparation), [current Issues and decisions](#current-issues-and-decisions) |
| Review current release readiness → human decision → reconcile | [Release](#current-release-observations-and-reconciliation) |
| Read history or recover an interrupted operation | [History](#current-history-and-exact-id-audit-reads), [three recovery contracts](recovery-and-handoff.md#keelume1-recovery) |

## Common operation contract

Select the project's actual binary, protocol, canonical root, implementation
root and execution grant before using these routes. Observe that version's
status and [compatibility profile](#current-profile-and-operation-versions).
A fixed legacy governor keeps its matching installed resources until authorized
cutover. Product capabilities and limits are described here; fixed candidate,
verification, acceptance, adoption and unfinished delivery belong in the
project's single current work entry. A connected route, successful read or old
Accepted result does not establish present eligibility or permission.

Normal authors supply intent, exact subject choices, genuine text, decisions and
participant declarations; use the operation's producer for mechanical bindings.
Forward the whole returned request/subject and its named next requests. Do not
recalculate owner roots, silently choose newer originals or turn a returned
proposal into the author's judgment. Canonical intention preparation does not
change governance authority or reserve admission, and grants no write authority.
It is not mandatory: an already complete valid writer request remains accepted
by its original writer, which freshly checks owner, source, scope, decision and
publication conditions. A retained external operation follows its original custody and recovery procedure.

`operation_id` is `sha256:` followed by exactly 64 lowercase hexadecimal
characters. The caller chooses a fresh value once for each distinct logical
operation and retains it with the complete request before dispatch. Do not hash
a reused label such as “save” or “review” across operations/scopes, derive an ID
from a later reading, or mint a new ID on retry. Preserve the returned generation
and operation epoch too. The ID is neither an event root nor permission;
workspace/materials IDs do not supply canonical idempotency.

A declared reference is one to three `/`-separated path-safe ID segments (1–64 ASCII
bytes each, alphanumeric ends, no consecutive `..`). It is a cooperative
reference, without trimming, case folding, implicit host or authentication.
Preserve the actual worker's identity across continuation. A courier label
cannot erase authorship or make a participant independent. Actual human
originals and grant limits remain required wherever the owner demands them.

A whole subject pin protects the author's selected original. On drift, revisit
the affected reading/judgment rather than substituting the newest subject.
Overviews and previews navigate to complete originals; unread obligations remain
applicable. Digests and completed display are not evidence that someone read or
judged those originals. Reads neither issue nor renew runtime permission.

Use `--json` before the command group and `--request file.json` (or `--request -`
for stdin) where the route takes a request. Check both process exit and JSON
`ok`, then the domain result and publication. [CLI outcomes](#cli-outcomes-and-committed-failures)
explain committed failures. Retain an uncertain dispatched request unchanged;
canonical operations use original-operation query/Exact, file publication uses
inspect/preimage, and an interrupted external operation retains its original observation. Follow the
[specific recovery contract](recovery-and-handoff.md#keelume1-recovery), never
re-prepare unknown work or infer no effect from timeout, Missing or lost output.

Keep complete stdout/stderr and the exit result in the operation's original
location. Use the caller's JSON and file tools to take the selected whole
`request`, `save_input` or named next request from that output and pass it to
its consumer; `--request` takes the request object, not the enclosing response.
This avoids retyping mechanical bindings. Read the actual intent, subject,
authorization, restrictions and content to be acted on, and the domain result,
commit/publication, diagnostics and unknowns. A smaller display must still
provide those decision inputs. Fill only the producer's named missing inputs;
retaining or extracting an object neither authorizes dispatch nor resolves an
earlier uncertain effect. Use the returned text reader/display for long Reports.

Tool observations, reviewer judgments and human decisions are different facts.
Only tool-generated results establish their actual verification outcome. Keep
raw data while needed for present judgment or unresolved recovery; the
[evidence-retention rule](engineering-guidance.md#keep-evidence-useful-without-duplicating-it)
defines the end of that burden after acceptance. Current owner dependencies and
fixed-governor recovery originals still follow their actual retention contract.

## keelume/1 public operations

### Current public routes

Use the selected `keelume/1` version's observed capabilities. An unavailable
route is a product limit, not permission for a legacy or aggregate fallback.
Initializing an isolated fixture never authorizes replacing live project authority.

Current public CLI routes are `init project`, `status project`,
`validate project`, `doctor project`, `query operation`, `doctor tail`,
`recover tail-plan`, `recover tail-apply`, `recover cache-rebuild`,
`plan candidate-prepare`, `draft plan-save`, `plan freeze`, `plan revise`, `plan review-packet`,
`plan readiness`, `plan submission-prepare`, `plan review-record`,
`plan review-correct`, `plan approve`, `plan select`, `plan approval-prepare`,
`plan selection-prepare`, `plan commitment-prepare`; WorkPackage `candidate-prepare`, `save`, `freeze`,
`revise`/`revise-frozen`, `approve`, `preparation-context`, `readiness`,
`review-packet`, `review-record`, `review-correct`, `submission-prepare`,
`commitment-prepare`, `approval-prepare`, `rebase-prepare`; Plan/WorkPackage/implementation
`context review-handoff`; `query plan`, `query work-package` and `query history`;
`query retirement-preview`, `project retire` and `query pending`; Attempt `start`,
`save-prepare`, `save`, `continuation-prepare`, `continue`, `checkpoint`, `submit`,
`review`, `resume-prepare`, `resume`, `abort`, `start-prepare`, `checkpoint-prepare`,
`submit-prepare`, `abort-prepare`, canonical-only `recover`, `current`, `history`;
Finding `record-prepare`, `record`, `disposition`, `link-corrective`, `resolve`, `close-by-human`,
`reopen-by-human`, `query`, `current`, `history`;
Issue `record-prepare`, `record`, `change-prepare`, `change`, `decision-prepare`, `current`, `list`, `history`;
Evidence `manifest-materialize`, `verification-plan`, `run`, `current`; Release `snapshot`, `current`,
`history`, `review-confirmation`, `reconcile-prepare`, `reconcile`; `query active`, `context capsule`, `context execution-handoff` and `context section` expose the applicable governance state. Use `workspace issue-lease` for the ordinary runtime lease. Workspace operations include `tool-directories`, `check`, `read`, `edit`, `inspect` and `discard`. Use `materials read`, `work-prepare`, `permission`, `write` or `inspect` with their bound Project and workspace inputs. `context display` pages saved public output. Project defaults have their own inspect and discard routes.

### Open a private Project from an ordinary source checkout

Run `project privacy --request FILE` with the ordinary Git checkout as both root
selectors. Its request is `{"protocol":"keelume/1","schema_version":1,"action":ACTION}`.
A fresh checkout may have an unborn branch. Choose a durable, account-controlled
private location outside the source repository. The two repositories need
independent Git object databases. Choose the same physical account state base on
reentry. An explicit `XDG_STATE_HOME` must already exist. To enroll the same
private generation using a different state base, choose a location outside
every previously selected delivery checkout and its Git administration.

Use `action.kind:"enroll"` with `retain:true`, `private_canonical_root` and
`private_implementation_root`. For a new Project, include the complete ordinary
schema-2 init request as `bootstrap`. The product creates the private Git
baseline, initializes the generation and verifies its saved genesis commit. An
existing generation uses its own private roots without a new bootstrap. A new
private arrangement can also select additional owner-private directories through
`private_evidence_roots`. Earlier tracked governance and its existing refs remain
at their original repository. `{"kind":"open"}` returns the bound Project,
generation, private roots and exact status invocation.

For a private Issue, formal decision or Review, prepare the complete writer
request using the ordinary owner and selected private roots. At the ordinary
checkout, pass `{kind:"write_operation",retain,request}` as the privacy
action. A declined retention returns pending before the private writer. To
proceed, supply the separately permitted retention and the complete original
owner input. The selected writer handles its candidate, actor, restrictions
and receipt. This entry supports Issue record/change, Plan approve/select,
WorkPackage approve, and Plan/WorkPackage review record/correct. Reopen and
use `{kind:"read_operation",request}` with the same original to check its
outcome. The corresponding Issue history or Plan/WorkPackage reader exposes
the retained private content and Review through its own bound subject.

For a private controlled Save, use `action.kind:"save"` with `observations`
set to the full prepared Save input, an explicit `retain` choice, and
`declaration:{actor_reference,subject,source,restrictions,text}` containing
the actual decision. Declining retention leaves the operation pending. Preserve
the returned `read_binding` for `project privacy` to read the exact private
decision, original request and owner outcome later. The existing Save
authorization and Continue requirements still apply.

When an English privacy decision interprets an authorization, use the private
Project action `{kind:"interpret",request:{decision,retain_original,retain_confirmation,source}}`.
The decision records its `clause`, `version`, `subject`, `owner_reference`,
exact `english` rendering, `reason`, `limits`, `verification` and
`retention_scope` as strings. Obtain the original owner's actual confirmation
of this meaning and version. Supply `source:{kind:"confirm",original,
confirmed_by,confirmation}` with the exact text and the designated decision
owner's reference. These references are cooperative local declarations.
Declining either required retention leaves the decision pending before writing.
The returned private `read_binding` retrieves the exact original, confirmation
and English record. For the same decision, supply both applicable retention
choices and `source:{kind:"reuse",confirmation_digest}`. The reader checks
every decision field, including limits and version. When a Save depends on
this interpretation, pass the same request in its optional `interpretation`
field with the matching declaration subject and exact original text. A changed
meaning, owner or version needs its own confirmation. Named sharing and public
Git delivery continue to require their specific disclosure or source choices.

To deliver ordinary source files, use `action:{kind:"source_delivery",request:...}`.
The first request has this shape. Fill in the real receiver, purpose, decision
ID, absolute physical Git root, and exact public source paths.

```json
{
  "kind": "select",
  "retain": true,
  "choice": {
    "decision_id": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
    "actor_reference": "example-owner",
    "recipient": "local source reviewer",
    "purpose": "Review the selected source changes",
    "delivery_root": "/absolute/ordinary-checkout",
    "source_paths": ["src/example.rs"],
    "private_history_paths": ["old-private-record.txt"]
  }
}
```

The product checks the checkout's local branches and tags for the named private
paths and governance namespaces. A withheld result identifies the intended refs
and whether matching history or pending paths were observed. A user with an
unsafe history can select a separate independent source-only Git repository as
the delivery root. Choose a checkout whose working tree and Git administration
are separate from the account association, enrolled Evidence directories and
historical private captures. The first selection checks directories for the names
used by older account associations and captures, and checks the Git history
for their paths. Later Saves reuse the checked location. Both enrollment at a
new account state base checks previously selected source checkouts before reserving a private location. Keep the original directories available for recovery.

Earlier receivers may already hold objects. Actual recipient
access, private text embedded under other filenames and unselected refs require
their own observations.

To reuse the returned choice on future ordinary private Saves, send
`{kind:"use_for_future_saves",choice_digest,previous_choice:null}`. When
changing an existing default, supply its exact prior digest. Each new Save binds
the choice in its private original and reads the selected files from the actual
saved commit. `private_save` reports the canonical outcome. `public_delivery`
reports each selected regular file and any remaining work. Ordinary Git staging
and committing remain with the source checkout. An explicit
`{kind:"save",choice_digest,operation_id,relative_path}` can deliver one file
from a previously completed private Save. Revoke a source choice with
`{kind:"revoke",choice_digest}`.

A Report author can separately preview and confirm a public excerpt for a
specific ordinary path and purpose through the disclosure owner. For an
alternate delivery checkout, include the same `checkout` object in the public
destination starting with preview, for example
`{"kind":"public","relative_path":"excerpt.md","checkout":{"delivery_root":"/absolute/public-copy","recipient":"local reader"}}`.
Use the retained source choice's recipient and purpose. Preview returns the
physical checkout, path and selected text for confirmation. Omit `checkout` for
the enrolled ordinary entry. Send
`{kind:"excerpt",choice_digest,relative_path}` to read that confirmed excerpt
and place its exact bytes at the same ordinary path. The source choice must name
the same purpose and checkout. Exact Report text, approval and provenance stay
with their original private owners.

### Initialize or inspect a project

`query plan` and `query work-package` take exact schema-1 selectors with `protocol`,
`schema_version`, `generation_id`, `project_id` and `plan_id` or `work_package_id`.
Their schema-2 replies expose named current owner facts, the checked cut and
owner roots, never Attempt eligibility. These queries, `status project`,
operation lookup and history are canonical-only: they do not qualify Git state.
Preparation and mutation retain their operation-specific workspace checks.

New init requires top-level `schema_version:2`, explicit `generation_id:null`
and `operation_epoch:null`; it has no legacy `actor`, source locator or proof.
Duplicate keys at any depth, unknown/retired fields, wrong types and
missing fields are rejected before side effects. The nested Project retains
its own `schema_version:1`. For a newly authorized Git root without existing
governance authority, including a supported materials-only `.keelume/materials`
namespace, prepare and retain one request such as this (the operation digest is
illustrative; choose one fresh operation for the real logical action):

```json
{
  "protocol": "keelume/1",
  "schema_version": 2,
  "generation_id": null,
  "operation_epoch": null,
  "operation_id": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
  "actor_reference": "team/implementer",
  "project": {"schema_version": 1, "id": "EXAMPLE", "name": "Example"},
  "markdown_body": "# Example\n",
  "provenance": []
}
```

An empty provenance list is only appropriate when there are no inherited
sources; an actual handoff retains its real provenance and obligations.
The init owner derives generation from protocol, project ID and the first
operation ID. Do not hand-calculate generation or artifact/receipt roots.
Both null fields must be explicitly present for this init type and its
full-original-request query; they are not a general mutation exemption.

With the chosen executable and both absolute roots, run `init project --request
init.json`. Save its complete receipt. `status project` takes no request and
returns the verified generation and `write_authorized:false`; it grants no
lease, Approved candidate, Accepted or Evidence qualification. Existing legacy,
mixed or unrecognized authority is rejected before scaffolding or mutation.

To read an existing private Report from an ordinary checkout, use [Open a private Project from an ordinary source checkout](#open-a-private-project-from-an-ordinary-source-checkout). Open the already enrolled checkout with the same local state base used at enrollment. Pass the publication’s returned root selectors and complete `next_requests.read` to [the Report reader](#read-a-completed-report-or-material). Ordinary `init project` establishes the generation. The workspace association supplies access to the owner-bound material.

After lost output, retain `init.json` unchanged for canonical
[original-operation recovery](recovery-and-handoff.md#canonical-operation-recovery).
Only a lawful retry of that original can finish identifiable partial bootstrap.

Save the real initialized genesis in Git before Plan mutation. Subsequent valid
staged/live monotonic appends need not each be committed. Existing legacy,
mixed or unrecognized authority is not an empty initialization target.

### Installation and diagnostics

Verify the distribution for the selected platform and fixed source. Read the package receipt, the executable's `--json --version` result and the matching packaged guides. Open the command's protocol help with `keelume --json help <group> <action>`. In an existing Project, supply its canonical and implementation roots to `doctor project` and `status project`. The release's installation instructions give the actual archive layout, trusted checksum procedure and paths for its paired resources.

An operator using Antigravity CLI (`agy`), Codex CLI or Claude Code CLI invokes this same executable. The external client selects its own account, process and working directory. Keelume checks the Project, worktree, Attempt, permission and observed effect. A client-specific compatibility result belongs to its tested release, platform and actual CLI entry. Preserve the command, roots, candidate, original refusal or receipt, and file and Git observations when reporting compatibility.

<a id="material-storage-and-native-entry-use"></a>

### Project materials

#### Read a completed Report or material

Use the complete `next_requests.read` from the saved publication, with its returned root selectors and the same authorized ordinary checkout. Pass it to `materials read` with `--request`. A schema-2 Project read binds `project_id`, `generation_id`, `authorization`, `path` and its originally supplied content and workspace digests. The current local enrollment supplies the checked private roots. The response's `text` contains the complete bytes as UTF-8. Its `target` fixes the observed path, size and digest. Reopen the returned request when a current observation is needed.

For a historical Project Work, its public header identifies the saved Report paths, content digests and declared authors. Follow the Report's returned read selection. Its private operation identifiers remain with the original owner. For an earlier captured response, `context display` can read that saved output. Record the custody limit if the source or its access is missing.

#### Write and recover materials

When a repeat verification produces a local Work, use its returned `materials work-prepare` selection for that exact candidate and signal. To attach a Report, supply the bound original material read, its declared author, purpose and applicability. Read the returned selection and pass the returned import preparation intact. A named disposition identifies the Work and imported Report by confirmed operation ID, original request digest and bound read. Supply who decided, their basis and the actual next action.

An enrolled Project owner can issue a bounded choice through `materials permission` for the applicant, action and exact material paths. Preserve the returned `owner_decision_ref`. Add the ordinary checkout, applicant, decision reference and one stable operation ID to the preparation's `publication` object. Send its complete returned request to `materials write`. Inspect an interrupted publication using the same request with `materials inspect`. A confirmed operation returns its original result. An incomplete or unknown original retains its reservation and recovery dependencies. Check the Work preimage on replacement and the Report creation outcome. A decision records its next action independently of actually carrying it out.

### Project data and fixed workset defaults

The project-local private directory is separate from authority/runtime and from
shared materials. Ordinary private engineering originals use
`canonical/.keelume-local/work/<WorkPackage>/`; keep their locations in the
existing current work entry. Git or nested-repository fixtures require a durable
external location selected before initial Git/install/init, or their existing
active location. Ignore, auxiliary selection and a directory name do not grant
native writes, sharing, cleanup or an Evidence input exemption.

Project preferences use `schema_version = 3` in `canonical/.keelume/materials/preferences.toml`. The shared `[workset]` table selects literal repository-relative `auxiliary_directories` for future WorkPackage preparation. To inspect the current WorkPackage, pass its `protocol`, `schema_version: 1`, `project_id`, `generation_id` and `work_package_id` to `query work-package --request FILE`. In the JSON response, match the returned revision to your work and read `/data/facts/candidate/candidate/workset_policy` and the sibling `allowed_paths`. The `project defaults-inspect` command examines a supplied bootstrap request. An ordinary Git ignore entry describes Git behavior.

Each developer can inspect their workspace's local tool choices through `workspace tool-directories`. Use schema 1, the Project and generation IDs, and `action: {"kind":"inspect"}`. The reply’s `data.choice_token` identifies that workspace’s choice and `write_authority: "not_evaluated"` describes this inspection. To authorize a directory, use the same root selectors and pass a request with this structure to `workspace tool-directories --request FILE`. Replace the angle-bracketed fields with values from the Project, the inspection and the actual developer decision. Select the directory named in that decision.

```json
{
  "protocol": "keelume/1",
  "schema_version": 1,
  "project_id": "<project ID>",
  "generation_id": "<generation digest>",
  "action": {
    "kind": "authorize",
    "expected_choice": "<data.choice_token>",
    "directories": [".codegraph"],
    "beneficiary": "<authorized actor reference>",
    "decision": {
      "developer_reference": "<developer reference>",
      "source_locator": "<original decision locator>",
      "original_text": "<developer’s exact decision>"
    }
  }
}
```

A `set` choice alone records paths. A withdrawal includes the current choice token and decision. Each linked worktree owns its choice.

With an active Attempt lease the named beneficiary uses `workspace edit` schema 2 and the current `expected_tool_choice` to create the tool's configuration at its actual path or replace a checked preimage. For example, a create of `.codegraph/package.json` can create missing directory ancestors when the chosen directory is `.codegraph`. Git control files such as `.codegraph/.gitignore` remain protected. The external tool writes its own outputs under the developer's operating-system permissions. The personal path choice stays local. A product edit uses schema 1 and its WorkPackage scope. The workset owner checks tracked files, formal delivery paths and actual Evidence inputs before excluding auxiliary products. Preserve the file and Git effects and the exact Save/Submit candidate when transferring work.

WorkPackage intention schema 2 fixes the selected policy before candidate and
participant bindings. SaveDraft and ReviseFrozen with omitted
`candidate.workset_policy` read canonical preferences once through the strict
no-follow/single-link/root observation; genuine absence uses built-in defaults,
while invalid or unavailable required preferences refuse. The effective version-1
policy has profile `none`. Same-root defaults include the existing
`canonical_projection:verified-authority-v1`, checked against real authority
facts from the same cut, and exact directory selectors for `.keelume-local`,
`.keelume/materials/reports/reviews` and `.keelume/materials/evidence/runs`,
plus the configured generic directories. Mutually non-nested split roots add
only those implementation-relative configured directories and no canonical
projection; they do not exclude same-named implementation copies.

A complete explicit policy is preserved, including none/empty rules, without
unioning defaults; null refuses. Freeze omission uses the exact saved Draft's
policy, never later preferences; a different explicit policy retains the normal
Freeze refusal. Schema-1 intentions and complete writer requests keep their
original meanings. The schema-2 intention response adds
`workset_policy_preparation:{selection,preferences,effective_policy,delta}`, where
selection is `project_defaults`, `saved_predecessor` or `explicit`.
The delta names the exact previous candidate (or null), its complete policy,
whether the policy changed, and added/removed rules. Compare that policy with
`effective_policy` for profile and canonical-projection changes as well.
Preferences observations carry the path, parsed/missing status, digest/length
when present and selected directories; unused preferences are null. This records
selection provenance, not freshness authority or permission.

Save, Freeze, review, approval and Attempt consume that fixed candidate.
Changing preferences does not update an active policy, Submitted HEAD, scope or
Findings. The shared materials classifier permits only the exact
`reports/reviews` subtree and its descendants as review-directory selectors,
not the reports/materials/authority roots. Qualified untracked review Reports
can therefore coexist with Resume at the original Submitted HEAD under the new
policy. Tracked/force-added files, symlinks, special files, nested repositories,
gitlinks and actual Evidence inputs keep their original classification. Older
Attempts and explicit policies retain their own rules; do not delete, move or
commit a Report to disguise their refusal. Sharing uses a normal Git point
compatible with the Submitted binding.

### Workspace editing and recovery

A current declared implementer obtains the workspace lease from the admitted Attempt. When issuance is needed, use `workspace issue-lease` schema 1 with the current generation, Project, Attempt and actor references and the applicable `ttl_ms`. Read the actual issuance and expiry before writing. `workspace check` accepts the prospective edit and observes current policy at that point. Use `workspace edit` for the governed write and its effect receipt.

Use workspace edit with protocol keelume/1, schema_version 1, generation_id,
actor_reference, attempt_id, a stable operation_id digest, path, and action.
Obtain current selectors through the public owner context. The caller supplies
its own declared reference and uses the current Attempt lease. Explicit canonical and
implementation roots follow the ordinary CLI root selectors.

The action object carries kind create with text, kind replace with old_text and
new_text, kind remove with expected_content_sha256, or kind move with destination
and expected_content_sha256. Replace requires one exact fragment occurrence,
including overlapping matches. Remove uses actual unlink. Move requires an
absent destination and a supported no-replace rename on the same filesystem.
Both paths must satisfy the current scope and physical checks. Necessary
missing destination ancestors use exact CreateMissing effects within that
operation. A later refusal can retain those directories and report uncertain
effects. Inspection provides the current operands for the original request.

`workspace read` schema 1 takes `protocol:"keelume/1"` and `path` and retains
its original metadata-only response. Schema 2 requires the additional
`projection:"text"` and returns schema 2 with the same `target` facts plus the
complete `text`, `write_authorized:false` and `canonical_receipt:false`.
For example: `{"protocol":"keelume/1","schema_version":2,"path":"notes.txt","projection":"text"}`.
The existing implementation-root observation supplies both the facts/hash and
original text bytes; the App does not open the target again. Absent paths,
symlinks, nonregular or multiply linked entries, non-UTF-8 and NUL-containing
content refuse text projection. Root and target drift retain the original
physical checks. Schema 1 rejects the projection field, including null.

Capture the complete schema-2 JSON stdout once and use
[context display](#saved-public-output-display) at `/data/text` for a long value.
This observes current workspace bytes, including dirty/untracked content; it
neither fixes a Git candidate nor produces a write or reading receipt. A later
workspace edit does not update that saved observation; obtain a new workspace
read when current bytes are required. This route selects implementation_root.
For canonical materials before-images, use the owner-bound `materials read`
route above. In a split-root project an implementation copy is not the canonical
writer's target, even when both copies have the same relative path.

workspace inspect takes the complete original edit request. Create/replace
inspection reports the publication state; remove/move inspection also reports
current file facts and effect attribution. Successful cleanup can leave the
publication state or attribution unknown. Unknown does not mean not executed.

Workspace edits produce WIP and `canonical_receipt:false`; their operation ID
is not durable deduplication. After a lost reply, follow the
[file publication recovery](recovery-and-handoff.md#workspace-and-materials-publication-recovery)
contract before another edit. Keep the complete request and before-image.

workspace discard takes protocol keelume/1, schema_version 1, fresh generation_id,
actor_reference and attempt_id, the complete original_request, and the current
observed_binding returned by inspect. Current rights and exact reservation
observations govern cleanup. Private reservations remain visible to workset
inspection. The responses identify these effects as WIP through
canonical_receipt false. Use ordinary Save, Submit and Evidence for delivery.

### Saved public output display

Use `keelume --json context display --request /absolute/display-request.json`
to display one string from a complete successful public CLI response already
saved by the host. This action accepts no project-root or implementation-root
flags and does not acquire a project, Git, owner state or current eligibility.
Supported saved responses are `context capsule`, `context section`,
`context execution-handoff`, `context review-handoff`, `workspace read`,
`materials read` and compatible saved observation responses. Historical schema-2
`herdr_observation` and schema-1 `herdr_observation` or `native_observation`
are available through the saved-output reader. The saved response's kind and
original byte digest identify the display source.
The outer response must have schema 1, `ok:true`, its command and object `data`.
Recognizing that shape does not authenticate the file's origin. Arbitrary raw
logs, transcripts, attachments, URLs, directories and nonregular files are not
inputs; a saved public stdout under `/private/tmp` is still a public observation.

The initial request is exactly:

```json
{"protocol":"keelume/1","schema_version":1,"observation_file":"/absolute/public.stdout","pointer":"/data/text","max_utf8_bytes":8192,"continuation":null}
```

Select the exact RFC 6901 pointer in the saved CLI envelope. Examples are
`/data/approved_work_package/markdown_body` for execution-handoff,
`/data/postreview_handoff/approved_work_package/markdown_body` for the full
implementation-review handoff, `/data/sections/0/value` for a selected string
section, `/data/text` for workspace or canonical materials text, and
`/data/reports/0/text` for an observed native report. Other pointers must actually
identify a string; missing, null and non-string values refuse, while an empty
string succeeds. There is no wildcard, expression or external dereference.
The file path must be absolute and name a regular file without a final symlink.

The schema-1 `saved_observation_text_page` data returns `text`, `complete` and
`next_request`, along with `observation_file`, the SHA256 and byte length of the
complete original stdout, the exact `pointer`, and `source_utf8_bytes`.
`reference_base` is `saved_cli_response`, `reading` is `saved_observation`,
`authority` and `write_authorized` are false, and `currentness` is `not_observed`.
If `next_request` is non-null, send that entire object unchanged to the same
action. Its transparent continuation binds file/hash/length/pointer and carries
the producer's next UTF-8 byte position. Do not calculate offsets or put the
whole source in each request. Mismatched bytes, file or pointer and invalid or
out-of-range UTF-8 positions refuse; explicitly start with null only when a new
reading is intended. The final page has `complete:true` and `next_request:null`.

`max_utf8_bytes` is at least 4 and bounds original text bytes, not JSON bytes or
model tokens. Pages preserve BOM, CRLF, spaces and Unicode byte order; joining
all returned text bytes reproduces the selected string. Neither complete nor
a cursor proves that a human or model read any page or satisfied review coverage.
The original context digest/read-prefix remains provenance of the saved output,
not fresh validation, an authority input or proof of semantic reading.

Each display call rereads the saved JSON. Select necessary sections before
capture when useful, then follow the returned pages; this avoids reacquiring
live governance for display but is not a persistent CLI reading or a latency
claim. New judgments and writes keep their required fresh checks.

## keelume/1 current Plan candidates and review

### Candidate intention preparation

`plan candidate-prepare` accepts strict intention schema 1 (complete source
references) or schema 2 (raw clause selectors); `work-package candidate-prepare`
accepts intention schema 1 or schema 2 with the
[fixed workset defaults](#project-data-and-fixed-workset-defaults). Both return
`request`, the complete existing schema-2
writer input. Pass it unchanged to the route's original SaveDraft, Freeze or
ReviseFrozen command. These reads follow the [common preparation contract](#common-operation-contract).
A known/pending operation requires original-request recovery, not new preparation.

The WorkPackage preparation response (data schema 2) also returns
`proposal_comparison` from the same checked proposal. Its candidate content
root binds the proposed request. A null `baseline_approved` and null `changes`
mean this WorkPackage has no Approved predecessor at the observed cut.
Otherwise the baseline gives its exact reference, coordinate, content root and
artifact reference. `changes.request_fields` lists differing original WP
declaration, risk and milestone binding fields. Markdown and changes to
relevant Plan commitment sources have separate flags. The Approved baseline
also identifies its Plan. For a predecessor, `changes.plan_responsibility`
describes the responsibility of this WorkPackage between that exact Approved
Plan endpoint and the proposed endpoint. `same_endpoint` identifies identical
complete inputs without classifying them. Different endpoints use the Plan
responsibility owner's `unchanged`, `changed` or `unknown` with its comparison
root and, for `unknown`, its reason. The owner covers local responsibilities
and required upstream guarantees. A change to another Plan source may leave
these responsibilities unchanged. Each path describes an
exact input difference. A change in a dependent review projection adds no
extra input field. The producer supplies data for judging applicability;
method selection, consent and research have their own sources.

Read `proposal_comparison.structural_node` with its sibling facts. The status
`first` means the track has no Approved predecessor. A `relevant_change`
identifies a changed declared WP commitment or changed Plan responsibility.
Inspect the actual `changes.request_fields` and Plan comparison for the
evidence. A `no_relevant_change` may accompany an unchanged declaration, a
Markdown edit, or a change in Plan sources outside this WP's responsibilities.
Different milestone definition IDs can denote the same complete binding on
another Plan. When their difference could determine the result, the owner
compares the full definition-to-Verification contents and returns
`changes.milestone_binding_contents_changed`. A confirmed WP change suffices
even if Plan responsibility is unresolved. Its independent Plan diagnostic
remains visible. Without a confirmed change, an unresolved responsibility
gives `unknown`. Missing originals for a known predecessor
retain the preparation diagnostic. This read describes a structural event;
a decision about the meaning of the prose, applicability of earlier work,
or work-specific consent still belongs to its actual owner.


A proposal can carry explicitly selected independent Report material and a named disposition under its behavior contract. A new declaration must match its subject, Report content, authors and fixed method. Reuse across a changed subject requires an applicable predecessor original and a stated reason. `work-package review-packet` exposes the observed originals. The operator chooses and commissions any independent researcher externally.

For normal Plan authorship, use intention schema 2. In each
`responsibility_contract.definitions[*].source_refs`,
`guarantee_uses[*].source_refs` and `source_document_roles[*].source_refs`, select a
text clause as `{kind:"text",section:"constraints",text:"the exact original"}` or
an exit as `{kind:"milestone_exit",milestone_id:"M",text:"the exact exit"}`.
The text section is one of the five Plan text arrays. The Planning owner's
existing source universe derives the canonical JSON text digest and returns the
complete same-field source reference. Do not supply `text_digest` in this version,
even alongside `text`. Goal, requirement, milestone-outcome and dependency ID
references keep their existing shape. Owner/support assignments, guarantee
consumer/provider choices, source purpose, ordinary source reference locators and
external `observed_digest` claims remain the author's exact declarations; the
producer does not read external documents or infer their meaning.

Missing, stale, wrong-section/milestone, repeated ambiguous clauses, duplicate
references, unknown or conflicting selector fields are refused with the reference
location. Changing a clause requires explicitly reselecting its new exact text
in every affected use; reordering distinct clauses never selects by position.
Preparation neither normalizes Unicode/line endings nor guesses by substring or
latest version. The two classified sets and their reference lists are returned in
the original compiler's canonical order, without changing their chosen members.
The existing complete schema-1 intention and complete schema-2 writer remain
valid for their own digest-reference contract, including its original duplicate
clause policy. No global source registry is introduced.

Plan uses `plan_save_draft`, `plan_freeze` or `plan_revise`. A revision retains its
exact `revision_basis:{expected_review_state_root,finding_batch_root,participant_basis_root}`
from the chosen Frozen review. Optional `commitment_correspondence` contains
`{baseline_original,equivalences}` rows: pass the complete `approved` object from
`plan commitment-prepare` baselines (or `query plan` facts.latest_approval), plus
the actual before/after sources and reasons. The Planning owner matches that
exact retained original and derives its Approved reference and candidate root and reuses its normal complete-source comparison.
No equivalence or review judgment is inferred.

WorkPackage uses `work_package_save_draft`, `work_package_freeze` or
`work_package_revise_frozen`, with genuine `risk`, `milestone_bindings`, optional
`evolution`, and `selected_plan` containing the complete `facts.selection` object
from `query plan` (`selected_plan,coordinate,occurrence_root`). The selected Plan
and its exact occurrence are checked; another occurrence of the same Plan is not
substituted. The product derives the writer's Plan reference and selection event
from that checked original. For ReviseFrozen, copy the **whole `facts.revision_subject`** returned by the
exact predecessor's `work-package review-packet` or `work-package readiness`
into `revision_basis`. Keep that selected original; do not rebuild it from a
latest reading. Its existing five-field contract remains
`{work_package_spec_ref,work_package_root,candidate_root,participant_basis_root,finding_batch_root}`;
complete caller-supplied bases remain valid and face the same checks. Neither
this returned subject nor preparation discards inherited Findings.
An explicit `baseline_change` retains the existing rebase declaration,
confirmation, human/delegated decision and revocations. Its nullable mechanical
bindings and subject use the original rebase producer; non-null mismatches are
refused. Preparation cannot invent the decision or choose another baseline.

Plan and WorkPackage `submission-prepare` keep their seven binding fields and
exact packet/previous-result pins. Their own input versions are documented in
the review sections; candidate intention schemas 1/2 are separate contracts.

### Plan review journey

After [candidate preparation](#candidate-intention-preparation), save the complete
Draft, then Freeze its saved semantics. Obtain `plan review-packet` or
`context review-handoff` for the actual Frozen candidate. Read the complete
candidate, required slots/obligations, participant basis and inherited Findings;
one selected packet does not reduce candidate-wide review coverage.

Dispatch those obligations to genuinely independent reviewers. Each reviewer
forms actual verdicts, PASS obligation key/root pairs, new Findings and every
inherited Finding disposition. `plan submission-prepare` schema 4 accepts those
operator inputs plus its seven nullable bindings and returns
`request_template` and `confirmation_proposal`. Check that complete proposal
against the reviewer's judgment and obtain the reviewer's real confirmation;
submit the unchanged request to `plan review-record` or `plan review-correct`.
The [exact input reference](#plan-candidates-and-durable-review) defines this
intent envelope, compatible schema 3, correction and support fields. Schema 4
derives Project/generation/epoch; it keeps the author's selected packet, previous
result and every substantive judgment unchanged.

Plan uses compact `supporting_context`; WorkPackage uses complete-byte support.
Passing an obligation or correcting a result does not erase a Finding: every
inherited Finding needs its own disposition and even a minor Open Finding
prevents readiness. Revised content receives the owner's fresh/carried review
obligations. Ready is not Approved or selected. Continue with
[commitment and decision preparation](#plan-commitment-and-decision-preparation).

## keelume/1 current Plan decisions and WorkPackage

### Plan commitment and decision preparation

`plan commitment-prepare` takes the [full-candidate read selector](#plan-candidates-and-durable-review),
without `packet_root`, for the latest saved Draft/Frozen revision or an exact
retained genuinely Approved revision. It returns
`preparation.candidate`, `after_sources`, `prior_approved`, `selected_plan`,
`baselines` and `source_bundle`, plus the complete `candidate_artifact` and
`baseline_artifacts`. `after_sources` and each baseline's `before_sources`
are declared `{endpoint_ref:root}` references into that bundle; each baseline
retains its genuinely Approved record and candidate root. Only the
actual latest prior Approved and actual selected Plan are offered. This is a
read-only projection, not an equivalence judgment or permission to revise.

The same response includes `qualification_preview`, an independently self-contained
WorkPackage facts bundle for that exact saved candidate and read prefix. Each WorkPackage row
retains its original qualifying proof when observed, current qualification status/reason and finite
comparison, explicit execution dependencies and known missing or unobserved
prerequisites. Draft/Frozen facts have candidate provenance; they never become an
Approved WorkPackage context. The same pure comparison serves real selection, with its
separate actual occurrence and cut checks. Preview writes no event, revision,
receipt, lease or runtime content; `write_authorized` and `execution_ready` are
always false. A matching proof does not establish upstream acceptance, Attempt
eligibility or Release. A changed prefix requires a new preview.

The returned `source_bundle` holds complete assignment and source originals;
`after_sources` and baseline `before_sources` point into that same bundle.
Resolve declared references to their full content when comparing commitments.
A genuinely absent predecessor has an empty endpoint; unknown content is not
absence. Reuse returned IDs and references rather than computing source roots.

Plan-specific `responsibility_contract.version:2` explicitly declares
`guarantee_uses:[{consumer_work_package_id,consumer_definition,provider_work_package_id,
provider_definition,source_refs}]` and
`source_document_roles:[{source,purpose,source_refs}]`. Labels locate existing
definitions. A use consumer is in its declared definition scope; its provider
is the provider definition's owner; its ordered nonempty source refs name an
exact subset of that definition. A purpose names the complete original
source reference: `normative` requires nonempty responsibility refs, while `background`
and `unknown` require empty refs. Uses and purposes are strictly ordered and
unique; missing, dangling or incorrectly bound originals are rejected. Version1
retains unclassified use/purpose semantics. Missing purpose rows stay unknown.

`guarantee_use` and `source_purpose` are formal commitment-source kinds whose
content is `{declaration,sources:[{source_ref,content}]}`. Their exact declaration
and referenced originals enter canonical semantic content, source deltas and
existing definition review bases. A consumer use does not incorporate its
provider's unrelated siblings, complete assignment or definition root. Assignment/source children contain
neither a definition identity/root nor a Plan reference. Only declared assignment and
endpoint positions are references; reference-shaped fields inside own literals
remain opaque. Comparisons resolve complete own literals and assignments,
never infer equality from the reference or digest alone.

Approval/selection preparation retain that bundle and the complete delta.
Resolved review rows reference its endpoints; authored
`equivalences[].before_sources` / `after_sources` remain source-ID arrays.

When proposing Equivalent commitments, save the exact optional
`commitment_correspondence` on the candidate mutation before Freeze. It is an
array of `{baseline_approved,baseline_candidate_root,equivalences:[{before_sources,after_sources,reason}]}`.
Use returned source IDs from that real Approved baseline and saved candidate;
retain the actual substantive equivalence reason. Omit the field when no
correspondence is proposed; explicit null or an empty correspondence is invalid.
Freeze preserves the complete saved mapping, including its reason. Changing,
removing or replacing it after Freeze needs the normal lawful revision and
fresh affected review; it cannot be inserted or relabeled only at approval.
The review packet exposes complete before/after originals and correspondence.
Neither matching text nor a technical grant establishes Equivalent by itself.

`plan approval-prepare` takes the full read selector for the latest Frozen
candidate; `plan selection-prepare` takes it for the requested retained genuine direct Approved
candidate. Both reject `packet_root`. Without `request` they return
`status:"facts_only"`, complete `facts`, observed `bindings`, `proposal:null`
and `write_authorized:false`. Approval facts retain the actual Frozen candidate,
necessary Approved baseline, cumulative commitment delta and durable review.
Selection facts retain the actual current/target records and artifacts, original
Frozen review, delta and any `reusable_approval_dispositions`.

For a proposal, add `request` to that selector. Begin with every field of the
returned `bindings`; add the actual operation ID, transmitting actor,
`confirmation:{actor_reference,statement}`, `observed_revocations`, complete
`decision` original and `commitment_dispositions`. Every derived binding key
must be present: explicit null asks the producer to fill that field from the
same checked cut, and any explicit non-null value must match. Nested binding
objects must retain all their keys. Missing original text, restrictions or
operator judgment are errors, not fields the producer defaults for you.

A direct human decision is
`{authority:"human",transport:"direct",original:{decision_id,actor_reference,subject_root,statement,source_reference,original_text,permitted_couriers}}`.
The original is the complete actual decision text, not merely a summary or a
locator. In preparation only, an explicit null subject root asks the producer
to propose its exact binding; an explicit root must match. The main decision
binds the complete candidate, lineage, delta and all dispositions. Check that
the real human decision covers those exact effects before submission. A courier
cannot invent it, and a filled digest does not authenticate its author.

Each commitment disposition is
`{before_sources,after_sources,relation,reason,human_decision}` with relation
`equivalent`, `change`, `remove` or `add`. Use the public delta's source IDs and
cover its actual changes without omission or duplicate membership. Against an
existing commitment baseline, non-Equivalent changes need an applicable human
decision: either the main bound human decision or a complete disposition-bound
`human_decision` original. A technical delegation alone is insufficient.
Equivalent requires the exact baseline, members and reason saved on the Frozen
candidate and actually reviewed. Initial creation may use an applicable
standing grant; it is not a claim that changing an existing commitment needs
no human decision.

Delegated decisions use
`{authority:"delegated",transport,decision_id,decision_maker_reference,subject_root,statement,source_reference,original_text,grant}`.
The grant is either `{kind:"inline",grant:COMPLETE_ORIGINAL}` or
`{kind:"recorded",operation_id,grant_root}` referring to the exact retained
grant from a completed decision. The complete original contains `grant_id`,
`issuer_reference`, `delegate_reference`, `project_id`, `plan_id`,
`allowed_operations`, `maximum_revision`, `not_before_unix_ms`,
`expires_at_unix_ms`, `permitted_couriers`, `statement`, `source_reference` and
`original_text`. Allowed operations are the actual authorized `plan_approve`
and/or `plan_select`. The four restriction fields must be present; null means
the complete actual original imposes no such limit, never that the limit or
source is unknown. An empty permitted-courier array forbids relay. `transport`
is `direct` or `relayed`; the declared transmitting actor must satisfy that
original's actual restrictions. Human decisions also support `relayed` transport
under the complete original's permitted-courier restriction; the direct example
above is not a direct-only rule.

`observed_revocations` contains actual issuer revocations, each
`{grant_root,effective_at_unix_ms,original:HUMAN_ORIGINAL}`, and is an empty
array only when none are supplied. Saved revocations continue to apply even if
omitted from a later request. The current time, revision, Project/Plan, issuer,
delegate, permitted operation and courier are checked for a genuinely new
mutation. This finite Plan contract is not a general permission registry,
native identity authentication or an execution grant.

Selection requires its own complete decision. It may explicitly set
`approved_disposition_source` to the exact returned
`reusable_approval_dispositions` and use `commitment_dispositions:[]` when that
recorded approval covers the same delta. Otherwise retain explicit null and
supply the actual selection dispositions. Reuse preserves the original
approval; it is not a new human act or permission to hide changed commitments.

Successful proposal returns `status:"prepared"` and
`proposal:{status:"proposed_input",request_template,request_digest,decision_subject_root,disposition_subjects,resolved_grant,admission_observation,write_authorized:false}`.
`resolved_grant`, when present, retains `original` and `grant_root`. Preparation
checks admission only at the observed prefix/time and reserves nothing. It
acquires no writer, publishes no lease and creates no decision. Preserve the
whole output and original inputs; submit the unchanged `request_template` to
`plan approve` or `plan select` as appropriate. A changed source or expired
grant can still refuse a new mutation. An already-recorded operation must use
original-request recovery, not preparation to obtain fresh bindings.

Approval publishes the next Approved revision with reviewed semantics intact;
selection records the exact eligible Approved reference. Neither starts a WorkPackage,
Attempt or execution lease. `status project`, `validate project` and history
project the genuine Approved/selected state; later Drafts do not silently move
selection. Preserve complete original requests and distinguish their Exact
receipts from today's eligibility. Only a review's courier has the documented
semantic Exact exception; changing a decision original or its transmitting
actor is not an unchanged retry.

### WorkPackage preparation and review journey

Start from a genuinely selected Approved Plan. `work-package preparation-context`
returns its exact occurrence, required sources and formal duties. Use
[candidate preparation](#candidate-intention-preparation) to supply the actual
outcome, scope, complete behavior/AC/Verification coverage, risk, milestone
bindings and source originals. Save the complete Draft before freezing those
same semantics. Scope or commitment reductions still need their actual decision.

`work-package review-packet`, `readiness` and `context review-handoff` expose
complete candidate/participant/coverage facts, required slots and predecessor
Findings. Read returned references within their declared `this_bundle` base;
for handoff this is `packet.facts`. Resolve the declared wrappers to the complete
originals. Literal author text containing `$ref` is not another reference.
[Bundle and writer details](#workpackage-candidates-and-unified-behavior-coverage)
are available when interpreting transport or constructing a complete writer.

Give each required slot its actual independent reviewer. Follow
[submission, correction and approval](#workpackage-durable-review-frozen-correction-and-approval):
prepare from genuine judgments, check the complete returned `facts.request`,
confirm and submit to the original writer. Complete-byte support and inherited
Findings retain their owner checks. `ready:true` requires every assignment's
fresh or lawful carried satisfaction and no Open Finding; it grants neither
execution nor approval. For a successor, inspect
[commitments and conditional carry](#workpackage-approved-successor-commitments-and-conditional-carry)
before spending effort on review; use the owner's separate actual
[baseline-change](#current-responsibility-applicability-and-frozen-plan-baseline-changes)
route when the selected Plan changes.

### WorkPackage durable review, Frozen correction and approval

Unlike Plan's preparation envelope, `work-package submission-prepare` takes the full
proposed review request directly. It contains `protocol`, `schema_version:2`,
`generation_id`, `project_id`, `operation_epoch`, `operation_id`, `route` (`work_package_review_record` or
`work_package_review_correct`), `candidate_ref`, exact non-null `packet_root`, returned
`slot`, `reviewer_reference`, `courier_reference`, `verdict`, `summary`,
`passed_obligations`, `findings`, `predecessor_dispositions` and
`supporting_originals`. Its seven binding fields must also be present:
`workspace_binding_digest`, `candidate_root`, `participant_basis_root`,
`coverage_root`, `expected_planning_root`, `expected_work_package_root` and
`predecessor_batch_root`. Explicit null asks preparation to fill a binding from
one checked cut; an explicit non-null value must already match. Preparation
returns `facts.request` and `facts.prepared_result`; send that complete request
unchanged to the matching record/correct route. It creates no authority.

When submission is explicitly authorized for a `keelume/1` WorkPackage review,
the original reviewer can finish judgment, run `submission-prepare`, check the
entire `facts.request`
against that judgment and any supplied complete supporting originals, explicitly
confirm
submission, and call the matching record/correct route in the same turn. Read
back the receipt and publication outcome. Preparation neither chooses a verdict
nor authorizes submission. If consistency checking rejects, the reviewer resolves
the actual contradiction; the primary or courier must not silently change the
verdict, Findings or predecessor dispositions.

Keep a separate original-reviewer confirmation step for proposal-only work or a
proposal transformed outside the reviewer's checked turn. Obtain any missing
submission authorization
and tool permission before dispatch; preparation supplies neither. Substantive
changes return to the reviewer for judgment. A `resolved` predecessor disposition
requires nonempty, exact `supporting_uses` backed by complete supplied originals.
Every supplied original must have an actual candidate/Finding-bound use. When no
predecessor disposition is `resolved`, `supporting_originals:[]` is valid. Supplied
originals retain complete exact bytes; digests or summaries cannot replace them.

After source movement, compare candidate, participant, obligation and predecessor
bindings; do not relabel an old packet fresh. The public producer may refresh
applicable current-cut bindings, but changed judgment basis returns to the reviewer.
Concurrent preparation does not reserve admission: the writer rechecks its current
cut. If a dispatched mutation's outcome is unknown, retain the complete original
request and operation and use `query operation`, not a fresh preparation or new ID.
Legacy fixed governors still require their own native-final/source-reference
contract; this same-turn procedure does not omit it.

WorkPackage Review retains complete-byte `supporting_originals`: each object is
`{source:{kind:"submitted_original",label,declared_location,declared_version},encoding:"hex",byte_length,content_digest,content_hex}`.
Each original has no separate `schema_version`. Declared location/version
fields must be present and may be null. The content is the complete exact raw
bytes in lowercase hex, with exact byte length and SHA-256, including
empty/non-UTF-8 bytes, NULs, CRLF and absent final newline. Each original
requires a real candidate/Finding-bound supporting use.
This raw-byte shape is not accepted by current Plan Review;
do not substitute Plan compact context into WorkPackage admission. First Missing
validates the complete supplied bytes; committed WorkPackage review retains compact
descriptors, conclusion, participation and Finding dispositions, not the full
request or packet. Keep complete originals while a submission is unresolved.

Use returned `{obligation_key,obligation_root}` pairs for PASS; new Findings add
`severity`, `summary` and mandatory `required_risk_flags` (an empty array only
when none apply). Obligation keys retain their `formal`/`behavior` namespace,
not packet-local indices. Every assigned obligation must be covered by fresh
PASS, Findings or a currently permitted same-reviewer delta carry. Each
inherited Finding needs exactly one returned binding and
`open`, `resolved` or `not_applicable` disposition. Supporting-original and
candidate/Finding-bound use shapes are the retained complete-byte
forms described above, not current schema-3 Plan compact context. A PASS in
another slot or removal of an obligation does
not erase a Finding; required risk flags survive while that Finding is open.
Corrections add the exact `previous_result_root` and `correction_reason` and
retain all predecessor dispositions. Without explicit full strategy they keep
the slot's reviewer. Explicit full fresh review can use a new eligible reviewer
but still binds the actual latest result and retains previous actors,
necessary results and Findings. It does not retain full requests in current
state. Production participants cannot review; actual review
participation in another slot of this candidate remains excluded. A potential
carry no longer reserves its old reviewer after an actual full replacement.

Ordinary `work-package revise` uses the [full candidate request](#workpackage-candidates-and-unified-behavior-coverage) with
`route:"work_package_revise_frozen"`, the latest Frozen `previous`, and the next Frozen
candidate. It requires an actual current completed changes-requested review
with an open Finding, not completion of the other slots. It requires a real
semantic/risk/responsibility-binding change, preserves the selected Plan
occurrence and all participants/Findings, and requires new review of the
replacement candidate. This is directly Frozen-to-Frozen, not a Draft hop,
Approved amendment or authorization to change Plan baseline.

For approval, `work-package approval-prepare` takes the readiness selector plus
explicit `request:null`, returning an intentionally incomplete
`facts.request_template`. Supply a fresh operation, transmitting actor and
matching confirmation, and the actual decision in `approval.decision`; preserve
the template's reviewed roots, complete candidate, author, risk, bindings and
body. Resubmit the selector with that full `request`. Preparation fills only an
explicitly null decision `subject_root`, rejects a wrong non-null one, and
returns the checked `facts.request` for `work-package approve`. It does not invent the
decision or reserve eligibility. Evolution approval additionally binds and
disposes the cumulative commitments described below. Approval requires every
required assignment's actual fresh or lawful carried satisfaction and no open
Finding, and publishes the next Approved revision without
adding unreviewed production participants.

Human/direct/relayed and delegated decision shapes follow the Plan decision
forms above, but a WorkPackage grant names exact `plan_ref` and `work_package_id` instead of
`plan_id`, and `allowed_operations:["work_package_approve"]`. Preserve its complete
original, explicit restriction fields and actual observed revocations under
`approval.observed_revocations`. Recorded grants refer to exact prior completed
WorkPackage approval or baseline-change operations, not Plan grants. The WorkPackage owner checks current
Project/Plan/WorkPackage, delegate, operation, revision, time and courier restrictions;
these declarations are not native authentication or execution permission.

WorkPackage history uses the shared history selector with `kind:"work_package"`, retaining
readable committed conclusions, original event coordinates and artifact references,
not copies of all requests, raw inputs or packets. Keep the complete original
request while an operation is unresolved. `query operation` accepts that original;
it does not reconstruct retired input for the caller.
Only a review courier has the documented semantic Exact exception; decision
originals and candidate content cannot be changed under the old operation.
Current applicability is a separate read result below; successor approval and
Frozen baseline change do not grant Attempt execution or product adoption.


### Current responsibility applicability and Frozen Plan baseline changes

WorkPackage preparation, readiness, review-packet and handoff return the same
`facts.current_applicability` for one acquired prefix. `status project`
returns that same owner result as `current_work_package_applicability`; history keeps
past conclusions distinct instead of rewriting them as current proofs.
Each WorkPackage row separates its `latest_candidate_ref`, original Approved
`proof`, current `qualified`/reason and selected-frontier membership.
This is responsibility applicability, not satisfaction of a new candidate's
review, implementation acceptance, Evidence validity, Start or write authority.

The presentation declares
`applicability_encoding:"work_package-applicability-v6-with-bundle-json-pointers"`
and uses the same `common.plan_facts`, `common.responsibility_rows`,
`common.responsibility_projections` and
composed-root scheme described above. `keelume.work_package.current-applicability.v4`
binds finite decisions and proof descriptors.
This presentation belongs to the [current profile](#current-profile-and-operation-versions).
Packet v2 and Review result.v2 keep their finite root contracts and bind the
complete inputs. Unknown presentations are rejected before state use, Exact
or fallback. Retained historical outcomes and unresolved original-operation
responsibilities remain; this is no cross-version Exact or migration promise.

`keelume.work_package.local-responsibility.v3` binds the ordered finite descriptors for
own owner/support responsibility, membership, exact consumed guarantees,
applicable normative sources and genuine execution dependencies.
`keelume.work_package.responsibility-comparison.v3` binds both original Plan/facts/context
identities, WorkPackage, status/reason and finite before/after compositions. It excludes
whole provider closures and whole source-document roots. Equal digests never
replace complete relevant original comparison. Background sources preserve
provenance and Plan review visibility without independently disqualifying a
consumer. Removing, rebinding or reclassifying an originally required normative
source cannot carry its old proof.

Comparison precedence is absent WorkPackage → changed; missing responsibility
classification → unknown; a known relevant responsibility/use/normative/dependency
change → changed; remaining missing purpose or necessary observation → unknown;
only complete relevant equality → unchanged. Source-specific reasons identify
the category and originals. Consumers of different subsets retain separate
judgments even when they use the same provider. Provider re-acceptance never
rewrites an older consumer's proof. Current preparation, selection, rebase,
cold restoration and selection-tail application share this comparison policy
and rederive it from each exact original endpoint. Current evolution continues
to validate anchored finite `keelume.work_package.evolution-lineage.v3` without replaying
historical source-set/delta/carry policy. No new qualification store is implied.

The current `selection_cut` binds its actual selection operation/sequence and
occurrence root; older cuts remain explicit history, not a growing current list.
Only approvals completed at or before that cut can enter its carry. A direct
Approved proof on the target Plan takes precedence; otherwise an applicable
qualified predecessor may carry. Later head approvals overlay only today's
selected Plan and cannot backfill an earlier cut. Plan selection and WorkPackage
review preparation consume no caller-asserted unaffected flags or parallel
qualification database.

A latest Frozen WorkPackage whose original Plan is no longer selected may use
`work-package rebase-prepare` with the complete proposed next Frozen request and
`route:"work_package_revise_frozen"`. Supply the actual selected target Plan and
occurrence, complete replacement, risk/bindings/body, accumulated production
contributions and explicit `evolution` naming the actual latest Approved
ancestor, or `baseline_approved:null` when none exists. This exit needs no
fabricated Finding and can preserve behavior_contract and body semantics.
Ordinary same-baseline revision keeps its existing Finding/change requirements.

Add `baseline_change:{bindings:null,decision:null,observed_revocations:[]}`.
Facts-only preparation fills the explicitly null bindings slot and returns both
complete contexts, actual selection lineage and responsibility comparison with
`complete:false`. The binding includes original Frozen/ref/root, old/new
Plan/context roots, both selection event digests and lineage root, replacement
content root, old/new participant roots, actual Finding batch root and comparison
root. A supplied non-null binding must match exactly. These facts are not a
decision, reservation, saved candidate or write permit.

Supply the actual complete human/direct/relayed or delegated decision original
in `baseline_change.decision`, preserving real restrictions and revocations.
A delegated grant must explicitly include `work_package_frozen_plan_rebase`;
`work_package_approve` alone cannot authorize it. WorkPackage grants use a unique nonempty
list of those finite purposes and the same exact Project/target-Plan/WorkPackage,
delegate, revision, time and courier limits. Recorded grants may reference
either prior completed WorkPackage decision kind. Preparation fills only null subject
roots in actual originals, validates complete normal admission, and returns
`facts.request` with `complete:true`. Send that unchanged request to
`work-package revise-frozen` (or `work-package revise`).

The change remains Frozen, preserves participants/Findings and exposes complete
evolution for affected review. It does not produce approval, Attempt continuation
or a lease. Both contexts and the original-to-current selection lineage must
remain exact; wrong predecessor/cut/authorization or expiry refuses without
effects. The optional field is legal only on this revise route and is absent
from ordinary requests. When later proposing approval, omit it; its original
decision remains in the immutable Frozen history.

The approved exit is a different Plan reference. Returning P → Q → P does not authorize
an old Frozen bound to the earlier P occurrence to rebase to the same Plan reference:
that request remains stale and refused. A new decision purpose or additional
same-Plan-occurrence exit is not implied. This limitation is separate from
read-only reuse of a genuine historical Approved proof at a later selection.

### WorkPackage Approved-successor commitments and conditional carry

A genuinely new Draft after Approved must include
`evolution:{baseline_approved:{work_package_id,revision},equivalences:[]}`, naming the
actual latest Approved, never an intervening Draft or a caller-selected old
baseline. Subsequent Draft saves retain that actual Approved baseline; Freeze
preserves the exact last saved correspondence.
An ordinary lawful Frozen revision may opt into evolution with that exact
latest Approved reference, or explicit `baseline_approved:null` when none
exists. Omit the entire field for the old no-evolution workflow; explicit
`evolution:null` is invalid.

`work-package commitment-prepare` takes the complete proposed non-Approve candidate
request, not Plan's saved-candidate selector. It returns read-only
`facts.coverage` and `facts.evolution` for the same normal admission inputs,
with no writer, reservation or saved event. Preparation-context also returns
the actual `approved_commitments` sources. Retain the proposed request and
inspect the complete source universe, both necessary endpoint Plan contexts,
committed predecessor/baseline links and cumulative `commitment_delta`.
Intervening Draft originals are not recursively embedded. Draft-to-Draft
comparisons cannot erase commitments from the last genuine Approved.
Source IDs identify inputs; equality of IDs or roots is not semantic authority.

Before reviewing a continuation candidate, inspect the top-level
`continuation_requirements` returned by this complete-candidate preparation and
by the existing `work-package review-packet`. The WorkPackage review handoff
forwards that same packet. This read-only diagnostic compares the proposed
request or actual saved record with the current InProgress Attempt's effective
Approved binding at the same acquired cut, including a binding already changed
by Continue. No current InProgress Attempt gives explicit `not_applicable`;
it does not add a candidate-save or approval gate.

Each of the two closed bases reports necessary content conditions. A confirmed
difference reports `incompatible_at_observed_candidate` with its condition and
first differing field path; `no_known_content_mismatch` reports only the absence
of a detected content difference. Missing correspondence or review remains
`not_established`, and sources tied to another baseline remain `not_observed`.
The source state, declared reference and real candidate content root remain
visible. An explicit state-only Approved projection permits comparison of a
Draft or Frozen candidate under the assumption that normal Freeze and approval
preserve its content; it creates no Approved reference, predicted revision,
qualification, successor or authority root.

The WorkPackage owner shares complete content comparisons with the real
Approved endpoint guards. For `mechanical_scope_only`, only revision and
`allowed_paths` may differ in the declaration, the paths must be a strict Tree
expansion, and Markdown must be identical. For `direct_reviewed_method`, only
revision and `in_scope` may differ in the declaration; scope remains identical
and Markdown may change. Both retain complete risk, derived flags/class/slots,
Verification bindings and relevant Plan responsibility contents. Original Plan
identity is separate from the current selected Plan. The method diagnostic also
checks the exact direct baseline reference, coordinate and candidate root,
complete changed ReviewScope/Markdown sources and declared correspondence
membership. Declared membership is not a reviewed semantic Equivalent judgment.

These observations have `authority:false` and `write_authorized:false`. Actual
review, Approved Equivalent dispositions, Approved target and lineage, current
qualification, Attempt admission, accepted upstream dependencies, participants,
Findings, workset conflicts, human restrictions, Save authorization, runtime
publication and actual write permission have their own checks.
The ordinary readiness output keeps its own meaning. Corrupt or unavailable
required originals are errors, never a fabricated clean comparison. Do not turn
this diagnostic into a new workflow gate or treat it as permission to execute;
Save and Continue recheck their actual current inputs.

Candidate-time `equivalences` contains
`{before_sources,after_sources,reason}` using exact returned relevant source
IDs. Members must be nonempty, known and unique on each side. A split/merge can
name multiple explicit members. Preserve the substantive reason; changing or
withdrawing the mapping is a candidate change and refreshes affected review.
Freeze cannot add, remove or relabel it, and approval cannot introduce a new
equivalence that reviewers never saw.

Each evolved immutable packet exposes all assigned obligations, necessary
lineage/delta/correspondence, changed interaction inputs, `potential_carried`
and `required_fresh`. These are the fixed candidate's potential assignments,
not a promise of current carry. The packet-facts outer `evolution` and
readiness's `evolution` consume the same owner-derived current satisfactions,
unsatisfied assignments and saved interaction judgments. Another slot's new
judgment can change those current facts without changing the immutable
`packet_root`.

For an evolved candidate, supply
`review_strategy:{mode:"full"|"delta",interaction_dispositions:[{impact_root,judgment,reason}]}`
with every actual changed interaction impact exactly once. Judgment is
`local`, `common` or `unknown`. Local requires equal complete common
guarantee values and the reviewer's substantive consideration of the complete
changed inputs; equal roots alone cannot establish it. Common/unknown disables
the real dependent carry across slots and does not itself create a Finding.
Full fresh review can finish normally under common or unknown judgments.

Delta can omit only currently permitted obligations from that same source
reviewer; it cannot borrow another reviewer's result. Carry retains its
original candidate, reviewer, packet/result and event with `mode:"carried"`.
An explicit fresh PASS replaces that carry and is marked fresh. An entire
unaffected slot can remain satisfied without a new review. A new Finding may
target any assigned obligation, including one eligible for carry. Open Findings
cannot be washed by carry or another reviewer: an interaction Finding also
blocks its actual dependency carry until disposed, while unrelated fresh
PASS remain separately visible. Correct still needs the actual latest result
and complete predecessor dispositions, including after reviewer replacement.

Evolved approval's `approval.evolution_basis` contains the exact
`lineage_root`, `commitment_delta_root`, `satisfaction_root` and
`commitment_dispositions`. Use complete
`{before_sources,after_sources,relation,reason,human_decision}` groups covering
all changed relevant source members without duplicates. Relations are
`equivalent`, `change`, `remove` and `add`. Equivalent must match the
Frozen candidate's actual baseline/members/reason. Change or Remove requires an
applicable complete human original in the group or the main human decision;
a generic `work_package_approve` technical grant alone is insufficient. An Add label
cannot disguise a changed scope or removed existing commitment. Per-group
human originals use the complete human shape above, with explicitly null
`subject_root` only for preparation to bind; the producer never supplies the
actual judgment or decision text.

Outside the current frontier, only exact unchanged Approved WorkPackage maintenance
is connected: normalized complete candidate except revision/state, risk,
bindings, Markdown and all relevant Plan commitments must compare equal;
only the actual selection/frontier occurrence may change. The constructor
checks these complete endpoints, not a caller's no-impact flag or equivalence
assertion. Unknown inputs or expansion cannot use this exception and need the
normal frontier path. This is not Frozen Plan rebase, current Evidence
qualification, Start or a lease.

## Attempt execution, review and delivery

### Ordinary operation preparation

For new intent, these producers return the complete original writer `request`
under the [common operation contract](#common-operation-contract). Subject and
judgment choices remain the author's; no route silently chooses a later record.

`attempt start-prepare`, `checkpoint-prepare`, `submit-prepare` and
`abort-prepare` accept strict schema 1 with
`kind:"attempt_operation_preparation"` and one `intent`:

| Action | Intent fields |
|---|---|
| `start` | `{action:"start",attempt_id,work_package_spec_ref,implementer_reference,predecessor,statement}` |
| `checkpoint` | `{action:"checkpoint",subject:{attempt_id,record_root},summary,unfinished_responsibilities,evidence_limits,contributions:[{declared_reference,role}]}` |
| `submit` | `{action:"submit",subject:{attempt_id,record_root},candidate_commit,statement}` |
| `abort` | `{action:"abort",subject:{attempt_id,record_root},reason}` |

Start's required `predecessor` is explicitly `null`,
`{kind:"aborted",attempt_id}` or `{kind:"accepted",attempt_id}`. The author
chooses the kind and exact Attempt; the existing Start owner decides whether
that lineage is legal. The product derives the prior record root and preserved
delivery base. For Checkpoint, Submit or Abort, take `subject.record_root` from the exact
`attempt current` envelope's `data.facts.record.record_root`, or the matching
Attempt mutation receipt's `data.receipt.record_root` if that is the record
actually selected for judgment. Retain that Attempt and record; do not choose
a later receipt or refresh the pin after judgment.
Submit's `candidate_commit` is the author's exact commit choice;
it must equal the observed HEAD and the existing owner still requires the
proper clean cumulative workset. Checkpoint contributions preserve the declared
person and role while deriving this operation's source coordinates and Attempt
target. Normal Abort requires the implementation workspace. A failed acquisition
never turns it into canonical-only recovery. These produce existing Start
schema 3 or Checkpoint/Submit/normal Abort schema 2 requests.

`finding record-prepare` schema 1 retains its submitted-subject contract:
`kind:"finding_record_preparation"`, `subject:{attempt_id,submission_root}`,
`finding_id`, `origin_role`, `category`, `acceptance_ids`, `source_reference`,
`source_excerpt`, explicit nullable `source_digest`, and `summary`, together
with the common protocol, operation and actor. Schema 2 has the same authored
fields and selects one explicit subject:

| Subject | Intended original |
|---|---|
| `{mode:"submitted",attempt_id,submission_root}` | Exact submitted Attempt |
| `{mode:"attempt",attempt_id,record_root}` | Exact Attempt record, including lawful InProgress implementer/human origins |
| `{mode:"work_package",work_package_spec_ref}` | Exact currently qualified Approved WorkPackage for the existing no-Attempt human origin |

The Finding owner retains all state, role, independence, category and AC
obligation checks. The product derives Project/generation/epoch, current owner
roots, qualification and nullable origin; it never invents a source quotation,
actor, category or digest. Source text and optional digest remain declarations,
not source authentication. All successful variants return the existing schema-2
Finding mutation.

`attempt resume-prepare` accepts strict schema 1,
`kind:"attempt_resume_preparation"`, `operation_id`, `actor_reference`,
`subject:{attempt_id,review_root}` and `statement`. Pass the whole exact CR
root from the original reading. The producer uses the existing Resume owner to
check the actual actor, qualification, Finding facts and clean submitted
workspace, and returns the existing schema-2 Resume request.

<a id="assign-a-saved-attempt-to-another-implementer"></a>

### Work after a change of operator

The user or an external tool chooses the next operator and client. Open the
selected Project and workspace through the ordinary entry. Read the approved
Plan, WorkPackage, Attempt, fixed base, saved candidate and outstanding
operations. Compare the candidate with the actual Git tree. Obtain the current
grant for the acting reference and check its permitted actions before editing.
Keep the original request and observed effects of each unsettled operation.
An unavailable unsaved change belongs in the work record with its observed
limits. A saved candidate can be read from a new workspace under its own grant.

A client change alone does not require a governance operation. To continue
under a different acting reference after withdrawal, the external decision
names the receiving implementer. The outgoing implementer supplies that
reference, the recorded saved commit, the source reference and the statement
in the ordinary Abort preparation's `assignment`. A recovery delegate
appointed at Start can use the canonical-only recovery mode within its
specific authority. Retain the exact withdrawal request and receipt.

The named implementer opens the same repository at that saved HEAD and uses
ordinary Start preparation for the current Aborted predecessor. Supply the
original withdrawal operation ID in `handoff.withdrawal_operation_id`;
the other field, `recovery_appointment`, is nullable. Preparation with the
extended governance fields uses schema 2. Send the resulting schema-3 Abort
or schema-4 Start request to its ordinary operation. Start checks the actual
actor, original withdrawal, saved commit, repository and WorkPackage
revision. It carries the original delivery base, lineage and participants
into the new Attempt for later review eligibility. The user or external
tool controls the client and starts its process.

If the result of an earlier Start or Abort is unknown, use the
[original-operation recovery contract](recovery-and-handoff.md#canonical-operation-recovery)
with that exact original request. On Exact, use the existing receipt and
finish recovery without dispatching a writer. Preserve any unresolved
effects and their original identity.

### Attempt execution, Save and Continue

Begin with [Attempt preparation](#ordinary-operation-preparation) and pass its
complete request to Start. Ordinary Start uses schema 3 with nullable
`continue_from` and `implementation_successor_from`. At most one can name
the predecessor through `{predecessor_id,predecessor_record_root}`. A first
Start requires no current Attempt. Ordinary continuation from an Aborted
Attempt requires the unique current Aborted predecessor and checks the acting
implementer and workspace against the governing record. The Accepted-predecessor
implementation successor requires the unique current Accepted predecessor, a
strictly different current qualified Approved proved by WorkPackage's original ancestry,
and Finding's dedicated closed Start facts. It may name a newly authorized
implementer/workspace, preserves the original delivery base, cumulative lineage,
participants and unfinished responsibilities, and begins without a new Submit,
Evidence or implementation review. The existing `attempt start-prepare`
producer accepts the explicit Accepted predecessor described below;
the Start owner still decides its qualification and admission.

Durable successor Start changes the unique current Attempt even if publication or its
reply fails. A later FAIL, unknown result, ChangesRequested or Abort never selects
an older Accepted as fallback. New Submit can use the same HEAD, but must fix the
complete nonempty original-base diff under the new contract. Historical Accepted
and historical reading remain historical. Postreview reports this unique
current source separately from the requested historical Attempt; Release uses
the same current selection and preserves its refusal reasons. WorkPackage ancestry,
Finding Start facts, Attempt transitions and their required retention remain
with their original owners; these consumers do not reimplement those policies.

Use clean, same-Plan `attempt continuation-prepare` and
`attempt continue` for WorkPackage's two closed bases: `mechanical_scope_only` and
`direct_reviewed_method`. Normal preparation accepts strict schema 4:
`{protocol:"keelume/1",schema_version:4,operation_id,actor_reference,attempt_id,target_work_package_spec_ref,statement}`.
It derives Project/generation/epoch and rejects those supplied fields, even null.
The actual Attempt and Approved successor remain the caller's exact choices.
[Schema-3 compatibility](#continue-and-save-preparation-compatibility) remains
available for callers with complete observed identity.
Its schema-3 response returns a complete schema-3 `request`, `write_authorized:false` and
`publication:"not_attempted"`. Submit that exact request to `attempt continue`;
do not calculate expected roots or silently replace a stale prepared request.
WorkPackage supplies the complete Approved relation and retained compact originals.
The method branch preserves exact scope and hard commitments and requires the
original binding as its direct reviewed Approved baseline; it cannot chain two
unconsumed equivalences. Binding v2 retains that original cut and full typed
basis through cold, tail, retained Exact and seed restoration. Attempt checks the full original-base cumulative diff under the old
scope before adding the binding, including when work is already committed.
Zero product diff is allowed; dirty work uses the separate controlled-save route below.
The effective binding, participant chain, prior checkpoint and original base
survive continuation. Durable continuation and current publication are distinct:
an interrupted publication uses normal explicit issuance; Exact and operation
query return the historical receipt without issuance.

Dirty work uses `attempt save-prepare` and `attempt save`.
Normal Save preparation takes the same protocol/schema-4/operation/actor/
Attempt/target WorkPackage fields as continuation preparation, plus `paths`
and `metadata`, without `statement`. It likewise derives and forbids supplied
Project/generation/epoch; schema 3 remains available with all three. Metadata contains fixed `author` and
`committer` objects (`name`, `email`, `seconds_since_epoch`, `utc_offset_minutes`),
`message` and `intent_digest:{kind:"intent_digest"}`. Copy the returned
`save_input` unchanged except for the actual declaration fields listed in
`missing_inputs` and the cooperative `prohibition_sources` inputs. Preparation
is read-only and leaves authorization text, issuer/source, restrictions and
finite validity times null; it does not manufacture human permission.
The Save binding proposal fixes the WorkPackage basis and its root. It uses schema 3 for the current approval and schema 2 for a successor.
It is neither the future Continue binding nor permission to continue.

Save accepts exactly `{schema_version:1,request:COMPLETE_PREPARED_REQUEST,
prohibition_sources:[ABSOLUTE_PATHS]}`. Each supplied file is a strict JSON array
of human prohibition declarations; a declaration binds `issuer_reference`,
`authorization_source_locator`, `generation_id`, `project_id`, `attempt_id`,
`old_binding_root`, `original_text` and `source_locator`. These are cooperative
inputs, not a registry or host authentication. They are reread before effects;
known prohibitions persist for the invocation. Unreadable sources refuse.
Externally stated prohibitions not brought into the operation are unobservable.

Retain the entire original request, metadata and original package for retry.
The request fixes one intent/candidate and a finite save authorization, distinct
from an ordinary runtime lease. Save preserves the old binding/checkpoint and
records a saved candidate. A successor Save closes the prior ordinary runtime. Use
Continue and normal publication for the approved successor. A current-approval Save
can preserve a matching, still-valid original runtime grant. Neither Save path issues a
new ordinary grant. A busy writer requires waiting for its transaction to finish.

To require an existing grant throughout a current-approval Save, retain the
`issued_grant` from the original successful Start publication. Use preparation
schema 5 with the schema-4 fields plus `original_grant` containing that original
`start_event`, `issued_at_ms` and `expires_at_ms`. The Start event digest follows
that original lease across preservation. Explicit issuance, Resume and Continue
create distinct lifetimes. An older lease without this Start binding cannot
qualify. The producer checks the current local lease
and adds its `source_lease_root` to the schema-2 `save_authorization` in the
returned request. Preserve that complete request and supply the usual separate
human declaration and prohibition sources. The writer verifies the exact local
predecessor under its lock. The interval bounds the intent and every Git and
canonical admission. In-flight exclusion still applies to ordinary edits.

On a new committed Save, the reply reports `original_grant` and the separate
`publication.status`. The first reply also reports `original_grant_observation`.
`preserved_through_publication` requires completed activation and a subsequent
clock observation within the original interval. `interval_unconfirmed_after_publication`
records completed activation when the subsequent observation cannot confirm that
interval. `grant_not_published` records a closed ordinary-write context.
If the writer detects expiry after Git and before admitting the canonical append,
the durable intent stays pending. If the deadline passes during an admitted Store
append, the Save may already be committed. When expiry overlaps the append,
query the complete original operation to distinguish pending recovery from a
committed receipt. After a commit, expiry can yield `not_needed` with reason
`lease_unavailable`, a committed publication failure, or a completed activation
whose final interval is unconfirmed. Historical Exact identifies the canonical
result. For a pending grant-bound Save, `policy_only_at_observation` means the
Engine policy and time checks passed. The query leaves the local predecessor and
external prohibitions unchecked. The Save writer checks both on recovery. Keep
the actual first publication reply for its outcome. A later explicit issuance
has its own interval.
Saving or continuing does not transfer an old run, review or Accepted result
into a new one; affected facts retain their original applicability limits.

Use the complete inner `request` with `query operation`. Exact compares the
original and returns its historical receipt with a compact `audit_event` header;
it does not redo Git or require today's save authorization. A missing canonical
receipt may accompany pin/index/ref effects: `save_observation.git` reports the
same recovery classification used by Save, with current admission explicitly
unchecked. It is not permission to retry. Same-operation recovery needs the
unchanged complete original and all still-valid current conditions. Unknown
locks/third values, expired authorization, terminal Abort and observed prohibition
stop remaining writes; never reset/clean or invent a replacement candidate.
Ordinary Save history provides a request summary and checked first result;
necessary request/content originals follow the current retention and pending
recovery closure rather than being copied into ordinary history.

### Active Attempt reading

Use the declared actor, role, Attempt and project roots in the returned reading request. The capsule names its eligible actions and scope. Independent review uses the eligible participants and required slots of the fixed candidate.

For a current InProgress Attempt, `context capsule` and `context execution-handoff` accept
`{protocol:"keelume/1",schema_version:1,generation_id,project_id,actor_reference,attempt_id,mode:"active",role:"implementer"}`.
The optional `expected_context_digest` is a non-null digest, not a capability.
It uses the same owner qualification and live workspace checks as runtime
publication, but performs no issuance or repair: `write_authorized:false` and
`publication:"not_attempted"` remain explicit. A revoked runtime can coexist
with a successful eligibility observation; normal explicit issuance and the
runtime guard are still required before writing. The capsule carries the
original delivery base and the latest retained lineage checkpoint's summary,
unfinished responsibilities and evidence limits, including after Abort/Start
when the successor has not made its own checkpoint. ReviewPending, Aborted,
wrong actor and invalid source are not writable contexts; use the exact-ID
audit reads for retained terminal work. The separate [postreview v2 reader](#postreview-reader-and-freshheld-projections)
handles ReviewPending, ChangesRequested and Accepted without writable eligibility;
it does not enable active pending/reviewer modes.

Capsule startup includes the actual Plan goal/non-goals/constraints, WorkPackage outcome,
scope, stop conditions and effective binding's allowed paths/workset policy.
Its `execution_handoff_request` is directly usable with `context execution-handoff`:
the expected digest binds the same cut, workspace and complete reading. A changed
context refuses with `execution_context_stale`; reacquire instead of silently
substituting new text. The handoff provides the full selected Plan and exact
Approved WorkPackage declarations and Markdown, artifact references, approval/selection
coordinates, original and current qualification provenance, effective binding,
participants, lineage, checkpoint and Finding facts. A carried WorkPackage uses its
actual original, not `latest_approved`; its origin Plan may differ from the
selected Plan. Digests do not replace text. The complete bound handoff remains
available with its `execution-reading.v1` digest and complete bound reading.

`context section` has its own `keelume/1` schema-1 request. Use the same
generation/project/actor_reference/attempt_id and `mode:"active",role:"implementer"`
selector, adding `projection:"overview"`; `selectors` is forbidden on overview.
Like the capsule, overview accepts an optional non-null `expected_context_digest`.
It returns complete original goal/non-goals, outcome/out-of-scope/stop conditions,
observed paths/workset policy/rights and original delivery base/baseline root,
lineage and retained checkpoint. A null checkpoint does not establish that no
unfinished responsibility exists.

Overview's `navigation` contains exact JSON pointers relative to the complete
public execution handoff. Each root original remains discoverable; declaration
constraints and in-scope arrays have explicit entries. `sections_request` is
directly usable with `context section`: it already contains
`projection:"sections"`, the exact `expected_context_digest` and a nonempty
`selectors` batch for those complete arrays. Copy that request unchanged to read
them, or choose other exact pointers from its navigation while retaining the
binding. Unloaded originals remain applicable, not satisfied or exempt.

Active overview also returns a complete `finding_index`, separate from the
handoff navigation. Its `reference_base:"execution_finding_originals"` names a
root with a `records` array. Membership, order, current record roots, Open state
and blocked actions come from the same owner-produced applicable Finding facts;
a reader's display depth or remembered IDs never reduce that set. Each entry
has an exact `original_pointer` and a `preview`: its text is the first at most
80 Unicode scalars of the original summary, `truncated` reports an additional
scalar, and `source_pointer` identifies that complete original summary.

Copy `finding_index.sections_request` unchanged to read the first complete
original (or the empty records array). It uses the same schema-1 active
implementer selector and exact `expected_context_digest`, with
`projection:"finding_sections"`. Choose other exact pointers within that
reference base to read more; `""` selects `{"records":[...]}`, and
`/records` selects all complete originals. The response kind is
`execution_finding_sections`. Fresh requests first retain the original active
eligibility checks: a newly disqualifying Blocking Finding returns that original
eligibility rejection. If the updated context remains eligible, an old bound
digest returns `execution_context_stale`. Neither case replaces a held snapshot
or bypasses a gate to obtain the index. Each value is the same exact owner original
shown by `finding current`, including the latest formal change and real null
values. Invalid or missing targets reject the entire batch. This projection
is unavailable for schema-2 postreview and does not change Finding applicability
or lifecycle policy.

Sections requires a non-null digest and a finite nonempty array of exact RFC
6901 pointer strings. The empty pointer selects the complete public handoff,
including `context_digest`; `/context_digest` also selects that public value.
Object escapes are `~0` and `~1`; array indices are exact. There are no wildcards,
filters, slices, expressions or external dereferences. Every returned
`sections[]` entry preserves its `pointer` and exact original `value`, including
real null/unknown values. A missing target or malformed pointer rejects the
whole batch as `invalid_section_reference`; invalid request shape is
`invalid_request`. A changed context refuses `execution_context_stale`, without
substituting newer text. This route has no operation epoch, legacy SectionQuery
fallback, read receipt, evidence admission or write authority.

Each fresh overview or section batch acquires the complete context; batch
already-known pointers rather than repeatedly reacquiring the same reading.
Where a consumer supports a held reading, its projections perform no live I/O;
explicit refresh acquires new facts and failure leaves the old observation intact.
Smaller displayed output is not a measured endpoint speedup or current authority.

`query active` takes no request. Its schema-2 observation uses one eight-owner cut
and the same WorkPackage qualification/original resolver, Finding applicability and
Attempt eligibility owners as the active context. It includes the latest retained
Attempt per WorkPackage, including terminal work; `eligible`, `refused`,
`work_package_not_qualified` and `not_in_progress` remain distinct. Only eligible
InProgress rows contain an execution capsule, and every row/output still has
`write_authorized:false`. Necessary-original or source corruption is a failed
read, not ordinary ineligibility.

### Controlled Evidence and original operation query

`evidence manifest-materialize` is a read-only pre-Submit producer. The strict
schema-1 `verification_manifest_selection` has the same `native`, `adapter`,
limits, `read_set` and `verifications` fields as the manifest below, with
`executable_digest` and each input `digest`/`byte_length` optional. Supplied pins
must match. The caller chooses every path, executable, argv, cwd, environment,
declared version, test mapping, class, freshness and prerequisite. The product
observes those exact sources using Evidence's existing input-root policy:
canonical materials come from the canonical root, other inputs from the
implementation root. On Unix, a no-follow open failure below the material root
identifies the role that failed. A directory component is an ancestor the reader
must open before it reaches the input. A final file is the input it tried to open
under its opened parent. The diagnostic includes the operating system error and
omits component names, paths and contents. The enclosing Evidence observation
may still identify the caller's selected relative input. Project privacy uses the
same directory diagnostic when opening a chosen private Evidence directory.
The producer rejects protected namespaces and administrative `.git` path components that
cannot become normal Submitted inputs; tracked `.gitignore` and `.gitattributes`
retain their original manifest/run eligibility. It neither
chooses tools through PATH nor runs `--version`, infers dependencies, saves files,
Submits, or spawns processes. Executable digests observe the same resolved file
as the original run; they do not attest wrappers' dependencies or versions.

The result contains `manifest_text`, its digest/byte length, a parsed `manifest`
and input/executable observations, with `stage:"pre_submit_observation"`,
`authority:false`, `write_authorized:false` and `executed:false`. Save the exact
text bytes normally, fix the candidate and Submit. The parsed JSON is convenient
for inspection but a re-encoding may change its source digest. Every manifest
and declared input still needs its actual matching Submitted blob, including
canonical material inputs; live canonical bytes cannot fill a missing blob.
No proposal settles an unknown prior run or authorizes a respawn.

`evidence verification-plan` is a read-only producer. Preparation schema 1
retains its required absolute `raw_output_directory`:
`{protocol:"keelume/1",schema_version:1,kind:"evidence_run_preparation",actor_reference,attempt_id,operation_id,manifest_path,selected_verification_ids,raw_output_directory}`.
Strict schema 2 accepts the same fields but permits omission of that directory.
A legal explicit absolute path wins; null, wrong types and unsafe selections
refuse without fallback. Omission derives
`canonical/.keelume/materials/evidence/runs/run-<generation64hex>-<epoch-decimal>-<operation64hex>`
from the same checked generation/epoch and stable operation ID. Use the returned
path instead of composing it. The manifest path remains repository-relative;
the producer obtains Project/generation/epoch and current bindings itself.

The response matches the preparation schema and returns the complete schema-1
run `request_template`, including its absolute raw directory, current Evidence
evaluation and `write_authorized:false`. Schema 2 also returns
`raw_output_location:{path,selection:explicit|project_default}`. Preparation
creates no directories or raw files and grants no spawn authority. After the
original existing-operation lookup and admission checks, the run owner creates
the required legal parents and private new leaf, preserving no-follow, target,
Git-control/protected and existing-directory conflict checks and actual partial
effects. An unknown operation never gets a new root or another spawn.

A supported held-reading consumer may retain Evidence observations and prepared
templates from one cut. Refresh obtains new observations; neither held PASS nor
an old template grants present execution or acceptance authority. The standalone
fresh `evidence current` route remains canonical-only.

`evidence run` takes that complete template. Its canonical schema-1
`kind:"evidence_run"` request contains `protocol`, `project_id`,
`generation_id`, `operation_epoch`, `operation_id`, `actor_reference`,
`attempt_id`, `expected`, `expected_evidence_root`, `expected_record_root`,
`expected_binding_root`, `expected_fixed_candidate_root`, `manifest_path`,
`manifest_digest` and `selected_verification_ids`. The `expected` cut contains
`sequence`, `event_digest`, `planning_root`, `work_package_root`, `attempt_root`
and `finding_root`. The absolute `raw_output_directory` is an additional
invocation-local field; it is removed before canonical request identity.
Preserve the producer's exact bindings rather than calculating authority roots.

The fixed schema-1 `controlled_verification_manifest` declares native and
adapter commands, environment, executable digest/version, capture/time limits,
input read-set and verification mapping. It is acquired from the true submitted
candidate. Canonical state retains the request, manifest and compact phase
contents; external raw outputs are not a permanent verification archive.
Only the original invocation's observed fresh durable claim grants a single-use
process launch. A normal completed run advances through native claim, adapter
claim and final result. Native timeout, cancellation, unknown completion or
incomplete capture does not launch the adapter. An ordinarily completed nonzero
native result may still be parsed to record honest failure. This is not a
process sandbox: reaping the direct child does not prove that descendants or
external effects stopped.

After interruption or lost output, send the complete original run request to
`query operation`. The canonical recovered request is sufficient; the complete
invocation request is also decoded with its transport-only raw directory removed.
The schema-1 `kind:"evidence_operation_query"` response contains `operation`,
`outcome`, `receipt`, `phase_receipt`, `observation`, checked prefix and owner
roots, `write_authorized:false`, `publication:"not_attempted"` and
`spawn_authority:false`. Named outcomes include `exact`, `pending_recovery`,
`missing`, `unsettled`, `conflict`, `operation_retired` and `epoch_closed`;
corruption or missing required originals remains an error.

Only an original final receipt occupies `receipt` and establishes public Exact.
An internal native/adapter `phase_receipt` is diagnostic, not that final result.
Exact is not PASS or proof of known operating-system completion: a final result
may itself retain unknown completion and pending duties. A lawfully retired
internal phase may remain owner-pending without its receipt, including a closed
retained epoch whose phase lies before the checked retained-history boundary.
This does not turn an arbitrary missing required original into pending recovery.
Neither lookup nor retry launches the process again or reconstructs a retired
receipt. Use the [mixed pending contract](#operation-epochs-retirement-and-pending-operations)
to retrieve retained request/manifest originals when the local request is lost.

### Implementation review preparation

After Submit, obtain the schema-4 overview with no intent, read its whole
returned subject and bound complete originals, then form the actual verdict,
Finding dispositions and statement. Return that whole `review_subject` as
`review_intent.expected_subject`, prepare, inspect all V/B, gaps and proposal,
and send the exact `review_proposal` to `attempt review`. The reviewer must be
independent; PASS requires the fixed manifest and all required Finding judgments.
CR uses explicit null for the manifest. A proposal is not Review or Accepted.

For a judgment about an already-read submitted subject, use the strict schema-4
entry. Schema 2/3 remain lawful **current-target** preparation: they join the
intent to the fresh Attempt/Finding facts and cannot express an earlier subject.
Do not treat those older requests as preserving a retained judgment through a
same-Attempt CR, Resume and new Submit. Using them requires deliberately judging
or reconfirming the returned current subject; their original wire and outputs
remain unchanged.

The schema-4 initial reading is exactly:

```json
{"protocol":"keelume/1","schema_version":4,"kind":"implementation","generation_id":"RETURNED_GENERATION","project_id":"PROJECT","attempt_id":"ATTEMPT","reviewer_reference":"REVIEWER","projection":"overview","evidence_manifest_path":"fixtures/manifest.json","review_intent":null}
```

Use the actual selectors, and choose the fixed candidate's manifest path for a
PASS reading or explicit null for CR. The reviewer chooses their model in
their own client. Use the request fields shown above. This version requires overview and an
explicit top-level evidence_manifest_path even when null. Its schema-3
`implementation_review_overview` response adds nullable `review_subject` to the
same complete V/B, gaps, proposal and overview. A non-null subject contains
exactly `review_basis_root`, `findings:[{finding_id,finding_record_root,correction_lineage_root}]`
and `evidence_selector:null_OR_{manifest_path,manifest_digest}`. The references
come from the existing Attempt, Finding and selected fixed-manifest owners.
Unavailable qualification, Finding facts or selected manifest cannot become a
known subject; no-intent reading never creates a proposal.

After obtaining the necessary complete originals and forming the judgments,
retain the same selectors and manifest path. Set review_intent to exactly
`{operation_id,verdict,findings:[{finding_id,disposition}],statement,expected_subject}`,
copying the **whole returned review_subject** as expected_subject unchanged.
The manifest path belongs at the top level in schema 4, not inside its intent.
Do not calculate roots or build a replacement subject from current IDs.
The producer freshly compares the existing review-basis root, selected manifest
path/digest and each actually judged Finding's record/correction-lineage roots
before binding those judgments into a proposal. Missing, replaced or changed
judged references return `implementation_review_subject_mismatch`; unavailable
current facts return `implementation_review_subject_unavailable`. No new proposal
is returned on that refusal. Reopen the intended originals and decide whether
the judgment applies; do not silently retry with a newly generated subject.

The Attempt review-basis already binds Project/generation/Attempt, submission,
its binding, fixed candidate and participants. The subject includes the owner's
full applicable Finding reference set for direct forwarding, but only Findings
actually named in the intent are subject-compared; current V/B and the original
Review gates still determine required coverage. Unrelated canonical events,
unjudged Finding changes or evaluation time are not a universal stale rule.
This is not a new authority hash, persistent token, authentication or proof of
reading. Context digest/read-prefix, the complete reading and the writer's fresh policy are unchanged.
A later prepare-to-write drift still faces the original writer checks; a saved
proposal is neither Accepted nor permission.

### Finding discovery, decision originals and human changes

Use `finding query` to discover retained Findings without a remembered ID, active
Attempt or currently qualified WorkPackage. Initialized `status project` returns a bounded
`finding_summary` and `finding_read_request`; `query active` returns that navigation
even with no active Attempt. Postreview handoff/overview also returns it. Active
App handoff/overview adds `finding_navigation`, explicitly separate from the
execution context: following it acquires a fresh project reading, not a larger
Attempt applicable set or an extension of its digest-bound sections.

The exact query is
`{protocol:"keelume/1",schema_version:1,kind:"finding_read",generation_id,project_id,selection}`.
Use one of these strict selections; nullable fields must still be present:

| Selection | Required fields |
|---|---|
| List | `{mode:"list",limit:POSITIVE_INTEGER,continuation:null_OR_RETURNED_CURSOR}` |
| Current | `{mode:"current",finding_id,expected_reading:null_OR_RETURNED_BINDING,change_intent:null_OR_INTENT}` |
| Original change | `{mode:"change",finding_id,change_record_root,expected_reading:RETURNED_BINDING}` |

These sketches contain placeholders. Copy returned requests/cursors instead of
constructing binding roots. The schema-1 `kind:"finding_read"` output always
identifies its mode and `reading_binding:{read_prefix,finding_root}`, with
`write_authorized:false`. List orders all retained states by Finding ID and
returns exact state/classification/version, literal preview, `current_request`,
`next_cursor` and `has_more`. Its page limit bounds output, not acquisition work.
A partial page is not the project universe, Attempt V or a Release judgment.
A cursor binds the complete canonical prefix and Finding root; source drift
refuses continuation instead of silently paging a different reading.

Current returns `current_original`, chronological `change_index` with exact
`change_request` entries, `accepted_review_reference`, `proof_status`,
`human_subject`, `proposal_status` and `change_proposal`. An Accepted review
reference is not proof availability. With no intent, Resolve is `not_evaluated`;
a Resolve intent reports available/unavailable from the Finding owner's check.
Unavailable necessary source data still refuses; it is not an empty result.
Change returns the selected original, including its note, confirmation and source.
This comes from the owner change chain, not `last_change` or retained operation
history. Exact-ID `finding current` and execution originals keep their existing
current projection; they do not acquire the whole decision history.

An intent is exactly
`{operation_id,actor_reference,action,note,confirmation}`, with the same strict
tagged `action` as the change mutation above. Preparation fills the current
epoch, WorkPackage ID, owner/record roots and action-specific qualification. A complete
`change_proposal` is the schema-2 request to submit to the matching route.
Missing human confirmation returns its precise `human_subject` and
`proposal_status:{status:"human_confirmation_required"}`,
without inventing a decision or submittable request. Only actions that need WorkPackage
proof acquire it. Preparation grants no receipt or permission; mutation rechecks
its normal writer/source gates. An already submitted unknown operation must use
its unchanged original request, not a freshly prepared replacement.

`finding close-by-human` accepts `action:{kind:"close_by_human"}`;
`finding reopen-by-human` accepts `action:{kind:"reopen_by_human"}`.
They reuse the change request and human confirmation above, with
`confirmation.action` exactly `finding_close_by_human` or
`finding_reopen_by_human` and `target_plan_ref:null`. The subject binds Project,
generation, Finding ID, exact prior record root and action. An unrelated owner-cut
change permits fresh preparation with the same actual human decision only while
that subject is unchanged; a new prior version or action needs its own decision.

Only an originally nonblocking Open Finding may become `decision_closed`, and
only that state may reopen to the same ID's new Open version. Blocking, Resolved
and Invalidated Findings refuse these actions. Neither needs a current WorkPackage
original or active qualification. Closure records that the human presently stops
scheduling that issue; it does not assert repair, invalidity or fulfilled
commitments. Reopen preserves the problem, classification, sources, links and
necessary history; it does not restore old proof, Accepted eligibility or a lease.
Ordinary deferral remains Open; withdrawing a real commitment still needs its
own applicable decision. Agent notes cannot replace the human original.

These decisions use normal Automatic publication. It can preserve only an
already valid matching lease after fresh qualification/workspace/source checks,
with the same actor, Attempt, scope and original issue/expiry times. It cannot
create, extend or revive a lease. Inspect durable and publication outcomes
separately; close/reopen does not supply a general runtime recovery route.

A consumer with a held selected-Finding reading may project its retained change
originals without live I/O; a list does not hold arbitrary Finding originals.
Explicit successful refresh obtains current facts. Failed refresh leaves the
old observation intact, without making it current proof.

### Issue operation preparation

`issue record-prepare` and `issue change-prepare` accept strict schema 1,
`kind:"issue_operation_preparation"`, common protocol/operation/actor,
`confirmation` (the actual confirmation statement), explicit nullable `decision`,
`observed_revocations`, and one intent. Record uses
`{action:"record",record:ORIGINAL_RECORD_BODY}`. Change uses
`{action:"change",subject:{issue_id,issue_root},change:ORIGINAL_CHANGE_BODY}`.
Read the exact Issue root from its current original before choosing a change.

Both existing `general` and `reference_only` bodies retain their original
source attribution, complete text, disposition, reason, revisit conditions,
correction, note and variant fields. Replace only these reference subtrees with
semantic choices; unknown fields and malformed nested bodies are rejected:

| Position | Semantic selection |
|---|---|
| General `impact_bindings` and each link's `binding` | `{kind:"goal",plan:PLAN_REF}`, `{kind:"requirement",plan:PLAN_REF,requirement_id}` or `{kind:"ac",work_package:WP_REF,acceptance_id}` |
| Each link's `target` | `{kind:"plan",reference:PLAN_REF}`, `{kind:"work_package_spec",reference:WP_REF}` or `{kind:"attempt",attempt_id,submission_root}` |
| Reference-only `references` / `add_references` | `{kind:"finding",finding_id,version_root}`, `{kind:"plan_review_finding",candidate:PLAN_REF,result_root,finding_root}` or `{kind:"work_package_review_finding",candidate:WP_REF,result_root,finding_root}` |

For example a general record's semantic body may be
`{kind:"general",source:ACTUAL_SOURCE,content:COMPLETE_TEXT,impact_bindings:[{kind:"goal",plan:{plan_id:"P",revision:2}}],links:[]}`.
The product obtains exact candidate/source roots, owner coordinates and current
workspace/planning bindings from one acquired cut. It verifies retained originals
through their existing owners; unavailable historical references stay unavailable.
No reader serialization is parsed back into authority. Actual impact, link target,
reference version and source attribution remain author choices.

A general change reuses the existing Issue decision preparation. Supply the
real human or delegated decision original and real grant/revocation originals;
their proposed subject roots may be `null`. The original owner fills only those
subject bindings and applies its normal decision policy and current-time checks.
When `decision:null` omits an owner-required decision, the response instead has
`status:"requires_decision"`, `request:null`, `missing_inputs:["decision"]`
and the original owner's `decision_preparation` subject proposal. This response
has not passed complete Issue admission. Read that exact subject, obtain the
actual decision original, then prepare again. It never manufactures consent.
A successful complete response has `status:"prepared"` and the existing Issue
schema-1 writer request. The original `issue decision-prepare` route remains
available for complete originals and original-operation recovery.

### Current Issues and decisions

Use `issue record`, `change`, `decision-prepare`, `current`, `list` and `history`
with `--request`. Planning owns general Issue data and decision history. General
intake requires the normal Project/generation and transaction preconditions,
but no WorkPackage, Attempt or qualified WorkPackage. Keep the returned stable Issue ID,
receipt and original operation; intake is not a commitment or permission to work.
The Engine does not discover questions in chat. The primary registers authorized
important questions and updates the existing Issue when the same question changes.

For discovery, copy `issues.read_request` from `status project` or `query active`.
Active handoff/overview exposes `issue_navigation.read_request` with
`fresh_on_follow` navigation outside the execution digest. Postreview handoff
uses `issue_read_request`. Follow the applicable request for current Issue facts. All Issue wire uses `protocol:"keelume/1"`, schema 1. Read requests have
`kind:"issue_read"`, Project/generation, `expected_planning_root` (explicit root
or null) and `selection`. Use `mode:"current",issue_id`; `mode:"list",limit,after`;
or `mode:"history",issue_id,limit,after_sequence`, with positive limits and null
initial cursors. Copy `facts.result.next_after` or
`facts.result.next_after_sequence` into the matching selector; pin the returned Planning root for one traversal. On drift,
reacquire the current reading. These canonical-only reads expose facts and
originals without granting approval, Evidence or a lease.

Mutation requests use `route:"issue_record"` or `"issue_change"`, not a read
`kind`. Alongside Project/generation, retain the complete operation epoch/ID,
declared reference actor and matching confirmation, expected Planning root, workspace
binding, `decision` and `observed_revocations`; unknown/duplicate fields refuse.
Record supplies either `record.kind:"general"` with source, content, precise
impact bindings and commitment links, or `"reference_only"` with source,
content and exact owner references. General intake carries no decision authority.
Change supplies the existing `issue_id` and the corresponding full change
variant. Get exact commitment references/source IDs from the original owners'
public preparation and originals; do not invent relationships from labels.

General decision values are only `pending`, `adopted`, `deferred`, `not_adopted`.
The last two require a reason and revisit conditions. The declared source and
its corrections remain visible; changing source or removing a binding cannot
remove protected decision rights. Use `issue decision-prepare` with the complete
proposed general `issue_change` request. Read `preparation.subject`,
`preparation.subject_root` and `preparation.required_actions`. A nonempty
`preparation.required_actions` requires an applicable human/direct/relayed
decision or Issue-specific bounded delegation for that exact subject. An
ordinary supplement with an empty required-actions list may use `decision:null`.
When supplying a delegated decision, its grant must cover both
`preparation.subject.action` and every `preparation.required_actions` entry,
including `amend_protected` where returned. Plan approval/select grants retain
their original action scope. The mutation
rechecks the fresh writer cut and owner facts. An already-known operation may
instead return Exact; preserve that original rather than preparing a replacement.

Preparation also accepts an explicit null in a supplied decision's subject
or an observed revocation original's subject. Every other field, original text
and restriction remains required. Copy `preparation.request_template` after
checking the exact proposed bindings. Mutation requires completed subjects.
A complete saved request takes the original operation lookup first. An incomplete
proposal for a known operation refuses and requires the saved original.

Issue history rows retain `resolved_grant` and expose `recorded_grant` as
`{kind:"recorded",operation_epoch,operation_id,grant_root}`. Copy this whole
binding to reuse the grant admitted at that actual occurrence. For an issuer's
revocation, include `observed_revocations` rows with that `grant_root`,
`effective_at_unix_ms` and the complete human `original`; its explicit null
`subject_root` is filled by the same Issue preparation. Submit the resulting
template through `issue change`. Saved revocations apply to later decisions
even when omitted from a later request. Historical readback supplies provenance
and binding inputs; new decisions still undergo the current admission checks.

Planning supplies one Issue gate to Plan approval, WorkPackageSpec approval, Attempt
PASS acceptance and Release. Goal bindings affect the Plan and related Release;
requirement bindings additionally affect the owning WorkPackage's approval/acceptance;
AC bindings affect that WorkPackage's approval/acceptance and containing Release.
Applicable pending/adopted Issues without a valid commitment link block those
operations. A link must be real, relevant and in the applicable lineage; a
prepared candidate can qualify before Approved. A valid link clears only this
Issue blocker, never the linked commitment or other gates. Save, Start, Abort,
Resume and ChangesRequested gain no Issue gate. Ordinary safe or unrelated work
remains subject to its existing authority. Future changes are evaluated afresh;
historical Approved/Accepted and retained Exact keep their original meaning.

Finding, PlanReviewFinding and WorkPackageReviewFinding references are reference-only:
no general decision or duplicate open/closed state. Registration requires the
original owner's exact facts. Current status comes from that owner; after
retirement, `historical_reference` with `current_status_unavailable:true` is not
proof of closure or current eligibility. Follow the original Finding route for
its actual disposition. For an uncertain mutation, use its complete original
with `query operation`; retained Exact returns the first result, changed content
conflicts, and ordinary retired operations refuse. A new ID, subject or Issue
label cannot settle an unknown effect or replace protected recovery inputs.

### Postreview reader and fresh/held projections

The separate postreview v2 reader accepts ReviewPending, ChangesRequested and
Accepted Attempts without requiring writable eligibility. Use `context capsule`
or `context execution-handoff` with exactly
`{protocol:"keelume/1",schema_version:2,generation_id,project_id,actor_reference,attempt_id,mode:"postreview",role:"observer"}`.
Capsule/handoff reject `projection`, `selectors` and `expected_read_prefix`,
including explicit null. `context section` uses that same selector with
`projection:"overview"` and rejects `selectors` and `expected_read_prefix`,
including null; `projection:"sections"` requires a nonempty `selectors` array
and a non-null complete `expected_read_prefix`.
That prefix is `{generation_id,last_sequence,last_digest,byte_boundary}`.
Caller `evaluation_time_ms` and active-v1 `expected_context_digest` are unknown
fields on the v2 wire and are rejected.

The reading preserves the selected Plan and actual effective Approved WorkPackage
originals, Markdown and provenance, Attempt/binding/lineage/participants,
checkpoint, current qualification, Evidence evaluations and pending runs, current
Finding records/facts, Release snapshot and pending Save responsibilities across
the lineage, with a mixed pending request. A WorkPackage's historical approval remains
readable even when it no longer qualifies currently. Missing or corrupt necessary
originals still refuse the read. Without compatible current qualification or a
compatible manifest, Evidence remains `not_evaluated` with its reason. Preserve
null, unknown and disqualification; none is clearance or an empty obligation.
Historical Accepted and today's Release judgment remain distinct. The capsule's
`current_source` names the WorkPackage's unique current Attempt and whether it is the
requested Attempt; it is not an eligibility grant. Full handoff and overview
also provide `finding_read_request` for a separate fresh project Finding reading.

The observer role is only a reading-purpose label and does not assert independent reviewer status. The capsule's lease is
`{status:"unknown",reason:"runtime was not observed"}`, not an assertion that
no runtime lease exists. Every projection retains `write_authorized:false` and
`publication:"not_attempted"`; it issues no receipt, approval, lease or Evidence.

The complete handoff contains `startup` and `work_package_qualification`; the latter
preserves the current qualification or null, separately from the Attempt-bound
`approved_work_package`. Overview reuses its `startup`. Its `assessment` is an array of
`{pointer,value}` entries containing exact handoff field projections: current owner
states, unknown values and reasons. Each pointer resolves in the complete
handoff. These entries do not copy full Evidence, Finding or Release records and
do not decide a combined eligibility; those originals remain available through
handoff/sections.

Fresh acquisition includes the
current evaluation time and input observations: an unchanged canonical prefix
can still produce a changed digest or eligibility. Overview returns navigation
and a directly usable `sections_request` bound to its canonical prefix, not
the previous digest. Fresh sections reacquire the complete reading, observe time
again and return values from that newly computed digest. A changed prefix
refuses; do not silently drop its binding.

A supported held-reading consumer instead requires that exact held digest and performs no I/O or clock read.
A mismatch is a held ContextStale refusal. The empty RFC 6901 pointer `""`
selects the entire public handoff including `context_digest`;
`/context_digest` selects the exact public digest. Use `~0` / `~1` escapes and
exact array indices. There are no globs, filters, expressions or external
references. Null values remain null. Any malformed or missing pointer rejects
the whole batch as `invalid_section_reference`; invalid request shape is
`invalid_request`. Literal user data is not recursively dereferenced.

Explicit Application refresh checks the old anchor, then releases only the old
expected prefix and acquires a new current reading. Failure leaves the previous
snapshot readable as an old observation. The postreview/Release read family may
combine Active at one cut; it does not add an arbitrary aggregate fallback.
Each fresh section request still materializes and hashes the whole reading;
smaller output alone does not demonstrate endpoint speedup. Held projection
copies/encodes selected values without making them current authority.

### Current Release observations and reconciliation

`release snapshot` and `release current` take no request. Snapshot returns
schema 2, `kind:"release_current_snapshot"`, Project/generation, `cut`,
`evaluation_time_ms`, `basis`, `release_basis_root`, `observations` and
`snapshot_root`. Current returns schema 1, `kind:"release_current_read"`,
`snapshot`, `latest`, `current_reconciliation`, `release_root` and
`write_authorized:false`. A historical reconciliation remains readable;
`current_reconciliation` additionally requires the same semantic basis and
a currently ready snapshot.

Readiness combines current selected WorkPackage qualifications, each WorkPackage's unique
current Accepted Attempt and its exact saved PASS manifest selector, fresh Evidence
owner evaluations, requirement coverage, Finding Release facts and the Planning
Issue gate from the same cut. An unrelated
or incompatible manifest's PASS is not preferred. Blocking Applicable or Unknown
Findings prevent readiness; named unknown facts are retained. Historical
acceptance and an earlier reconciliation do not clear a current blocker. A missing,
non-Accepted or no-longer-qualified current Attempt retains its explicit refusal
reason; Release never scans history for a replacement Accepted. The global
Finding root participates in the semantic Release basis: even an unrelated
nonblocking change can require genuine review/human approval rebinding, without
automatically requiring resubmission or new Evidence. The current A baseline
also retains these coarse bindings for Issue-only changes: a changed basis may
require reviewer/human rebinding while compatible Evidence remains satisfied.
Fresh qualification, actual Issue blockers and all other owner gates still apply.
Do not infer Evidence invalidity solely from a different evaluation/basis root.

`release review-confirmation` is the read-only preparation route; there is no
separate prepare command. It accepts exactly
`{protocol:"keelume/1",schema_version:1,kind:"release_review_confirmation_preparation",generation_id,project_id,reviewer_reference,statement}`.
It returns `review`, `review_confirmation_root`, `snapshot`, `read_prefix`,
`write_authorized:false` and `publication:"not_attempted"`.
The producer checks readiness and reviewer exclusions. This is a proposal,
not an admitted review, human approval or Release result.

The returned `review` has `protocol:"keelume/1"`, `schema_version:1`,
`kind:"release_review_confirmation"`, Project/generation,
`reviewer_reference`, `release_basis_root`, `observed_snapshot_root` and
`statement`. Preserve it unchanged. The separately supplied real human approval
has `protocol:"keelume/1"`, `schema_version:1`,
`kind:"human_release_approval"`, Project/generation, `issuer_reference`,
`release_basis_root`, `observed_snapshot_root`,
`review_confirmation_root`, `statement`, `source_reference` and complete
`original_text`. Do not synthesize that decision from readiness or a standing
execution grant. The reconcile actor matches the human issuer; the reviewer
differs from production participants, PASS reviewers and that issuer.

`release reconcile-prepare` accepts strict schema 1 with
`kind:"release_reconcile_preparation"`, `operation_id`, `actor_reference`,
`review`, `human_approval`, and one or two complete caller-selected
`observed_snapshots`, plus `protocol:"keelume/1"`. The caller supplies genuine
review and human declarations, including their exact subject roots, source and
original text. Read and confirm the actual snapshot returned by
`review-confirmation` before using its proposal; a previous statement is not
confirmation of a newly returned snapshot.

The original Release owner checks current eligibility and the decisions, sorts
and deduplicates the supplied originals, and returns the complete `request`
accepted directly by `release reconcile`. It preserves the exact review and
human snapshot pins, even when they describe two different clocks on one
semantic basis. Fresh Evidence/readiness still applies. No grant or readiness
creates human approval. Preparation is read-only and non-authoritative, and
reconcile rechecks the fresh cut and complete original decisions. A known
operation refuses preparation: retain its complete original request for Exact
or recovery; an unobserved lookup never excludes in-flight dispatch.


`release reconcile` accepts exactly `protocol:"keelume/1"`,
`schema_version:2`, `kind:"release_reconcile"`, `project_id`,
`generation_id`, `operation_epoch`, `operation_id`, `actor_reference`,
`expected`, `release_basis_root`, `observed_snapshots`, `review` and `human_approval`.
Copy `expected` from the observed snapshot's `cut`:
`{sequence,event_digest,owner_roots}`. Copy its semantic basis root and the
actual review/approval originals. `observed_snapshots` contains the complete
snapshot originals named by those two declarations, sorted by `snapshot_root`,
with one entry when both roots match and two otherwise. Reuse the producer's
`snapshot` unchanged; do not maintain separate duplicate reviewer/human bodies.
Missing, duplicate, unreferenced or altered originals are rejected. The Release
owner checks each original's full snapshot root, Project/generation and semantic
basis before consuming it. It does not authenticate that a person read it.
Fresh admission rechecks the canonical cut,
semantic basis, readiness and current Evidence time/input observations before
the one shared canonical reconciliation event. It has no pending process protocol.

The semantic `release_basis_root` excludes mere fresh observation time;
`snapshot_root` covers the full observation, including time. The declarations'
observed snapshot roots identify the checked originals declared as observed.
Do not rewrite them merely to match a new clock-only snapshot root. Changed
semantic basis, expired Evidence or lost readiness can still refuse admission.

Use the complete original reconciliation request with `query operation` for
ordinary Exact/conflict/retired behavior; it does not create a second event or
refresh permission. Necessary current Release contents include the original
request (including its one or two declared snapshot originals) and fresh writer
snapshot. These are carried by the existing content closure, with no snapshot
registry or lookup fallback. Reconcile schema 1, mixed snapshot versions and
requests or records missing required originals are rejected; no automatic
compatibility or migration is provided.
`release history` uses the shared schema-1 history selector
with `kind:"release"` and its returned schema-1 continuation; it does not use the
legacy `scope:"whole_project"` form. Review-confirmation, human-approval and their
preparation remain schema 1, as do current-read, record, receipt and history
outer envelopes; their nested snapshot/request is explicitly schema 2.
The label `release:"current_v1"` does not accept old reconcile
schema 1 or the legacy schema-3 contract. The fixed governor and its legacy
forms remain separate below.

## Request and compatibility reference

Use this section when building a complete writer, interpreting a bundle or
maintaining a compatible consumer. Normal operation starts with the journeys
above and returned whole requests. These details do not require preparation or
add an authority gate; the selected binary's strict decoder remains authoritative.

### CLI outcomes and committed failures

For `keelume/1`, ordinary CLI exit codes classify the reported error source:
2 CLI, 3 Model, 4 Store, 5 Git, 6 Engine, and 7 host/Codex. Exit 8 means an
Application error retained a committed mutation response. In JSON mode it is
still `ok:false`; inspect `error.committed.receipt`,
`error.committed.publication`, and the preserved stage, cause and
`write_observation`. Do not interpret it as an unexecuted or rejected mutation.

Exit 0 means the command returned successfully, not that its domain result
allows the next effect: a successful operation query can report Conflict or
Missing, and preparation grants no write authority. Consume the actual result
before dispatching a dependent action. Conversely, codes 2–7, missing output,
transport interruption or an OS signal alone do not prove no effect occurred.
For an uncertain governed operation, retain the complete unchanged original
request and use `query operation`; do not generate a new ID or refresh bindings.
A known committed receipt does not itself renew runtime permission. Follow the
reported publication limitation and normal owner recovery. File edits use their own inspect/preimage contract.

### Operation epochs, retirement and pending operations

A public operation is identified by generation, positive `operation_epoch`
and operation ID. Copy the observed epoch from public current facts for new
work; never refresh an unresolved original into a new epoch. Read selectors do not gain an epoch merely because mutations have one; request,
response and declaration versions remain operation-specific. Use the exact
route's reference rather than extrapolating from another owner's schema.

Only the current epoch admits new operations. Closed retained epochs permit
qualified original-result lookup, not new admission (`epoch_closed`). A retired
operation returns `operation_retired` without inferring its historical outcome;
a future epoch is `operation_epoch_future`. Named pending Save and Evidence
operations retain their owner-specific recovery obligations across retirement. A key, locator, equal digest or
retired-history absence cannot establish Exact, Conflict or Missing by itself.

`query retirement-preview` accepts exactly
`{protocol:"keelume/1",schema_version:1,project_id,generation_id,expected_read_prefix,history_start_ordinal,retired_through}`.
Copy the prefix from a checked current observation. The read-only result binds
one complete `subject` and `subject_root`, current required inputs, pending
obligations and proposed cleanup. The existing `pending` array describes Save;
`pending_evidence` contains the Evidence owner's observations at that same cut.
Necessary current/base/event contents include Evidence and Release originals,
even when an unresolved operation's old event is outside retained history.
The preview is neither permission nor a reservation.
For the exact authorized subject, `project retire` takes
`{protocol:"keelume/1",schema_version:1,project_id,generation_id,operation_epoch,operation_id,actor_reference,subject,declaration}`.
Use `subject.source_operation_epoch`. A human declaration is
`{kind:"human",issuer_reference,subject_root,source_reference,original_text}`.
A delegated declaration uses `kind:"delegated"` and additionally retains
`delegate_reference`, `delegation_source_reference` and complete
`delegation_original_text`. The actor must match the stated issuer or delegate;
these are cooperative references, not authenticated host identities or reusable
write capabilities. Preserve the actual decision and delegation originals.

Retirement advances the epoch through the canonical transaction before
performing its exact declared cleanup. Keep the immutable receipt distinct from
cleanup completion; an interrupted cleanup may require the same complete request.
Do not delete `.keelume` paths manually or infer cleanup authority from a preview.
Current dependencies, still-selectable direct Approved Plan originals and named
unresolved-operation inputs remain required. Finding decision reads use the
owner's retained original/change chain, independent of retired operation receipts.
The current Accepted/current lineage also retains its necessary delivery bases,
compact WorkPackage originals, ancestry, canonical content and membership. Completed
Save removing its pending row does not remove those original requirements.
These owner closures are combined with duplicate bases/keys removed; they do not
require every retired raw output or operation request. Retirement does not revoke accepted
work, promise permanent historical Exact, grant an execution lease or constitute
Evidence/release acceptance. A checked retirement must not authorize deletion of
unrelated files or use a later decision to invent earlier Git membership.

For navigation without rebuilding lookup envelopes, `query pending` schema 3
accepts the same mixed selector fields as schema 2. Each list row additionally
contains `original_lookup_request`: pass that complete value directly to
`query pending`. Its retained schema-2 lookup returns the full Save request or
Evidence request plus manifest. Follow that original into `query operation`;
`not_pending` never means completed or no in-flight work. Schema-3 cursors stay
schema 3; schema-1/2 inputs and outputs retain their original shapes.

`doctor tail` has an additive `cache_rebuild_proposal` projection. It is present
only for an observed cache repair with a qualified settled owner reading. Pass
its complete `request` to `recover cache-rebuild` after the caller supplies the
real `confirmation:"rebuild_cache"` in the initially null field. The proposal
binds the observed generation and event cut, grants no lease, and never executes.
Unavailable owners or a partial tail yield no cache proposal; preserve their
original diagnostics. A rebuild can repair its locator before another failure:
consume `derived_effects`, stage/cause and publication, not just exit status.
The original tail-plan → caller confirmation → tail-apply contract is unchanged.

For mixed pending work, `query pending` accepts exactly
`{protocol:"keelume/1",schema_version:2,project_id,generation_id,selection}`.
Use `selection:{mode:"list",limit:1..256,continuation:null}`. Rows are ordered
by owner (Attempt, then Evidence), then the complete operation key within that
owner. A continuation binds protocol/version, Project/generation, the canonical
`read_prefix`, all actual `owner_roots` and `after:{owner,operation}`.
Copy it unchanged. A source mismatch is `read_source_changed`; a full last
page may require a final empty page. These are observations of retained
responsibilities, not proof that no operation is in flight.

Recover a named original with
`selection:{mode:"request",owner:"attempt"|"evidence",operation:KEY}`,
where KEY contains `generation_id`, `operation_epoch` and `operation_id`.
An Attempt result supplies the original Save `request`, `intent_receipt`
and `saved_result:null`. Evidence supplies the canonical run `request`,
parsed retained `manifest` and owner `observation`, with `receipt:null`,
`receipt_status:"not_queried"` and `spawn_authority:false`.
Neither result authorizes remaining effects or reconstructs a retired public
receipt. `not_pending` explicitly has `historical_outcome:"not_inferred"`.

The separate schema-1 pending contract remains Save-only. Its list selector has
the same limit/continuation keys, while request selection is
`{mode:"request",operation:KEY}` without `owner`. Do not send its
Attempt-root cursor to v2 or assume that v1 enumerates Evidence. Use each
complete recovered original with `query operation`. Save recovery retains
its actual authorization, validity and prohibition conditions; a Save intent
receipt is not a completed Save. Evidence lookup and retry never grant a second
spawn; its [controlled-run contract](#controlled-evidence-and-original-operation-query)
keeps unknown execution distinct from historical receipt availability.

### Freshness and recovery for operation preparation

Preparation reserves nothing; the writer checks again. On
`prepare_operation_already_recorded` or a dispatched unknown effect, preserve
and query the original request instead of preparing a replacement. Follow the
[common contract](#common-operation-contract) and
[canonical recovery](recovery-and-handoff.md#canonical-operation-recovery).

### Plan history and callers

Use the shared [current history contract](#current-history-and-exact-id-audit-reads). History is
readable committed context, not renewed eligibility or complete request replay.

### Current Attempt Review, Resume and Finding changes

Attempt Review uses schema 3; Resume retains schema 2. Neither takes a
postreview read selector. Review binds the exact submission, fixed candidate,
participant/review basis and current owner roots. Its independent reviewer must
be excluded from the candidate's production participants. A PASS also binds the
explicit fixed-manifest selector and a fresh Evidence owner evaluation; a saved
result from an incompatible manifest is not interchangeable. ChangesRequested
retains its Finding dispositions without requiring a successful Evidence run.
Resume binds the actual ChangesRequested review, preserves the original delivery
base, participants and closed review cycle, and requires the allowed current
WorkPackage/Finding/workspace conditions. PASS and Resume require a clean workset at
the submitted HEAD. A read, historical Accepted result or retained PASS does not
substitute for current admission or normal runtime publication.

Finding facts wire 2 always preserves the full applicable set V. The Finding
owner marks B using mandatory `pass_disposition_required`; an empty blocked-action
list does not mean optional. Review3 PASS requires B ⊆ dispositions ⊆ V with exact
versions/lineage, no duplicates, and resolved/not_applicable for B. A nonblocking
row may be omitted or explicitly open; omission does not resolve it. Evidence,
independence and all other admission gates still apply. Accepted does not close
canonical Findings. A review's `not_applicable` is not the separately required
human Invalidate decision. Nonblocking Resolve is limited to the same Project/generation/
WorkPackage and an exact Resolved disposition in the unique current Accepted review.
A genuine nonblocking Finding recorded after Submit enters the fresh full V and
can be reviewed without resubmission: submission and the current Finding version
must precede review, and review precedes Resolve. A later version or reopen makes
an old Resolved disposition insufficient. Blocking correction retains its existing
obligations, links and stricter timing. Historical restoration checks the original
cut proof; it does not re-admit an old effect using today's qualification.

The Finding owner alone determines classification, applicability, required B,
exact Resolve and human decision transitions. The Attempt owner retains Review,
Accepted and unique-current selection. Public preparation and downstream reads
consume their same-cut conclusions; they do not add another policy or waive gates.

Finding Record remains schema 2. The current change request is schema 2 with
`protocol`, `generation_id`, `project_id`, `operation_epoch`, `operation_id`,
`actor_reference`, `work_package_id`, `finding_id`, `expected_planning_root`,
`expected_work_package_root`, `expected_attempt_root`, `expected_finding_root`,
`expected_record_root`, `work_package_qualification_root`, `action`, `note` and
`confirmation`. The nullable fields remain explicit. `finding link-corrective`
uses `action:{kind:"link_work_package",work_package_spec_ref}` or
`{kind:"link_plan",plan_ref}`; `finding resolve` uses
`{kind:"resolve_accepted",attempt_id}` or `{kind:"resolve_plan",plan_ref}`.
`finding disposition` admits `{kind:"invalidate"}`; there is no separate
`finding invalidate` CLI route. WorkPackage actions require the checked qualification
root; Plan actions, Invalidate and human close/reopen instead require the
complete actual human
`confirmation`: `project_id`, `generation_id`, `finding_id`, `human_reference`, `finding_record_root`, `action`,
`target_plan_ref`, `statement`, `source_reference` and `original_text`.
Its Project/generation/Finding subject must match the exact request. Its action
binds the owner route, its record root binds the exact prior Finding,
and its nullable target binds the proposed Plan when applicable.

A link is not a resolution. ResolveAccepted requires the genuine Accepted proof
and exact Finding disposition/lineage required by the Finding owner; Plan proof
requires its separate exact authorized Plan decision. Acceptance alone does not
close a blocker. Current Finding facts may block new actions or Release while
retaining prior acceptance. Standalone Finding records remain distinct from
Findings nested inside Plan/WorkPackage review results. The legacy `reopen` and
`eligibility` routes remain unavailable; do not use a legacy request as a fallback.

### Current profile and operation versions

The supported profile is
`{"state_format":3,"enabled_owners":["bootstrap","planning","review","work_package","attempt","finding","evidence","release"]}`.
The complete owner tuple is Bootstrap3 / Planning6 / Review3 / WorkPackage8 /
Attempt4 / Finding4 / Evidence1 / Release2; the surrounding payload version is 3.
WorkPackage retains Plan facts4 / source rules3 and track encoding
`work_package_track_facts_v8`. Status reports the actual checked
`current_owner_versions`; `bootstrap_pending` reports null. Older or mixed
profiles/encodings refuse before state use, Exact or previous-base fallback.
An old unresolved request retains its matching-version recovery obligations;
a retained receipt does not migrate it or authorize a governor switch.

Request schemas, preparation response schemas, stored owner versions and
retention are separate. Ordinary Plan/WorkPackage reads return schema 2.

| Review owner | Record/correct and preparation input | Preparation output | Support |
| --- | --- | --- | --- |
| [Plan](#plan-candidates-and-durable-review) | Record/correct 3; prepare 4 (derived identity) or 3 (explicit identity), operator input plus bindings envelope | Schema 3 | Compact `supporting_context` |
| [WorkPackage](#workpackage-durable-review-frozen-correction-and-approval) | Schema 2; complete proposed review request | Schema 2 | Complete-byte `supporting_originals`; originals have no schema field |

Use each route's exact required fields, explicit nulls and response shape below;
a shared version label never substitutes for its decoder. Duplicate/unknown
fields and mixed contracts refuse. Status capability labels describe supported
routes, not an execution lease, verification or adoption.
Legacy Finding `reopen`/`eligibility`, record-only Evidence and aggregate
projections are not substitutes for the bounded current routes.

### Plan candidates and durable review

Use `validate project` on the same explicit canonical/implementation roots to
obtain `generation_id`, `project_id`, `planning_root`, `review_state_root` and
`workspace_binding_digest` from one checked cut. This read supplies the first
Draft's bindings without private-source access or hand-calculated owner roots;
it is not a grant. Preserve the complete original request for every mutation.
Candidate inputs require
`protocol:"keelume/1"`, `schema_version:2`, that generation and Project,
the observed `operation_epoch`, `operation_id`, `route`, `actor_reference`, separate `author_reference`,
`confirmation:{actor_reference,statement}`, `expected_planning_root`,
`workspace_binding_digest`, `previous`, full `candidate`, nonblank
`markdown_body` and `additional_contributions` (an array, empty only when true).
The confirmation actor matches the transmitting actor; it is not human approval.
Routes are `plan_save_draft`, `plan_freeze` and `plan_revise` respectively.
No legacy actor/source/participant envelope is accepted here. Author and actual
additional contributions accumulate in the candidate's participant basis;
courier labels cannot erase an author or manufacture an independent reviewer.

The candidate is the complete schema-1 Plan declaration: `id`, `project_id`,
positive `revision`, `state`, `goal`, the five arrays `observable_success`,
`non_goals`, `constraints`, `assumptions`, `unacceptable_failures`, plus
`requirements`, `milestones`, `dependencies`, `selected_frontier`, `sources`
and, before Freeze, the complete `responsibility_contract`. Requirements carry
`id,title,kind,owner_work_package_id`; milestones carry
`id,title,outcome,exit_conditions,work_package_ids`; dependency edges carry
`upstream_work_package_id,downstream_work_package_id,intent`. The responsibility definitions
assign every goal/text/requirement/milestone-outcome/milestone-exit/dependency
source to its declared owner and required support. In this complete writer format,
text source digests hash the exact canonical JSON string. Normal authors can use
Plan intention schema 2 above to obtain those references from exact text instead
of computing them. Do not invent returned compiler/authority roots or copy fixture
ownership as the real design.

Initial save uses `previous:null`, Draft revision 1. A later Draft save names
its actual latest Draft and next revision. A successor to an actual Approved
head uses that exact predecessor and preserves its commitment baseline.
Freeze names the latest Draft,
advances revision/state to Frozen without changing its saved declaration
semantics, and runs full Coverage/responsibility gates. If preparation changed
the content, save that complete Draft first. Revise names the actual Frozen
predecessor and next Frozen candidate, and additionally supplies
`revision_basis:{expected_review_state_root,finding_batch_root,participant_basis_root}`
from its real current review. A newer candidate does not silently close an old
Finding or carry every old result forward.

`plan review-packet` and `plan readiness` take
`{protocol:"keelume/1",schema_version:1,generation_id,project_id,candidate_ref:{plan_id,revision}}`.
Omit `packet_root` for all packets; supply an exact returned digest for one
packet, never explicit null. Both return the same checked current candidate, complete
artifact, coverage, participant basis, packet facts, current result,
predecessor Findings and readiness from the current owners. They require the
actual latest Frozen candidate; use history for an older immutable result.
The response declares `packet_encoding:"plan-packet-v1-with-response-json-pointers"`
and `reference_base:"this_response"`. Returned packet obligations refer to
`/common/packet_obligations/...`; coverage entries for returned packets refer
to `/packets/.../packet`. Resolve these JSON pointers inside the whole response
to reconstruct the original packet with its unchanged root. A packet-only
selector still retains candidate-wide coverage, including unselected packets;
it does not turn one slot into a complete review.
A selected packet does not make candidate-wide readiness a partial review.
Historical results are retained, not promoted to current eligibility.
`context review-handoff`
takes `{protocol:"keelume/1",schema_version:1,kind:"plan",packet_request:READ_REQUEST}`
and returns a schema-2 output with that same checked Plan read in `packet`, alongside
`kind:"plan_review_handoff"` and `write_authorized:false`.

Dispatch actual returned slots/obligations to genuinely independent reviewers.
Declared references are cooperative identities, not proof of native authorship.
For one actual record/correction, `plan submission-prepare` takes
`{protocol:"keelume/1",schema_version:4,request:OPERATOR_INPUT,bindings:BINDINGS}`.
This strict intent envelope derives Project/generation/epoch: omit outer
`generation_id` and `project_id` and inner `request.operation_epoch`, including
null. Its compatible schema 3 instead requires both outer identity fields and
the inner epoch. Both return the existing schema-3 `request_template` and
`confirmation_proposal`; the writer remains schema 3.
The operator input supplies `operation_id`, `route` (`plan_review_record` or
`plan_review_correct`), `candidate_ref`, `packet_root`, returned `slot`,
`reviewer_reference`, `courier_reference`, `verdict`, substantive `summary`,
`passed_obligations`, `findings`, `predecessor_dispositions` and
`supporting_context`. A correction also supplies its exact current
`previous_result_root` and nonblank `correction_reason`; it keeps that slot's
reviewer. A slot that carries an existing result retains its reviewer on the
successor; packet count or revision changes do not justify a different reference.
Copy obligation key/root pairs, not indices or invented roots. New
Findings add `severity` and `summary` to that key/root; they are durable review
Findings, distinct from standalone Finding records and their own dispositions.

The seven binding fields are `workspace_binding_digest`, `candidate_root`,
`participant_basis_root`, `review_coverage_root`, `expected_planning_root`,
`expected_review_state_root` and `predecessor_batch_root`. All seven must be
present in `bindings`; explicit null asks the producer to fill that field from
one checked source cut. An explicit value must match exactly. Missing operator
fields produce JSON-pointer diagnostics, explicit mismatches produce
`prepare_binding_mismatch`, and saved operations produce
`prepare_operation_already_recorded` rather than a rebound request. Preparation
does not change operator judgment or source bytes, append an event, acquire a
writer, repair a cache or publish a lease. Its `request_template` can be sent
unchanged to the matching record/correct route; `confirmation_proposal` is only
`proposed_input`, not an authenticated review or permission. Its statement
retains the complete request semantics except courier. Obtain the real
reviewer's confirmation before submission and preserve unresolved-operation
inputs; this does not impose permanent raw-report retention.

Each inherited Finding receives its returned `finding_root`, `obligation_key`,
`source_slot` and `disposition_slot`, plus `decision:"open"`, or
`decision:"not_applicable"` with `applicability_reason`, or `decision:"resolved"`
with `resolution_reason` and nonempty `supporting_uses`. A supporting use binds
`original_index`, the current `candidate_ref` and `candidate_root`, the same
four Finding/slot fields and a substantive `applicability_reason`. Passing an
obligation or submitting a correction does not erase an open Finding; even a
minor open Finding prevents readiness. On revision, Engine determines fresh
and legally carried obligations and retains predecessor Findings. Do not reuse
old roots or an old review merely because the prose looks similar.

`supporting_context` is a required array, empty only when no support is
submitted. Each compact object has exactly `observation_kind`, `source_kind`,
`source_locator`, `conclusion`, `limitations`, `material_digest` and
`diagnostic_location`. Observation kind is `reviewer_judgment`,
`tool_observation` or `human_decision`; source kind/locator, conclusion and
limitations are nonblank text. The last two fields must be present:
`material_digest` is null or an actual SHA-256 observation, and
`diagnostic_location` is null or nonblank text. These fields preserve a
declared conclusion and its limits, not raw output, authenticated authorship
or formal Evidence.

Every support entry needs a real candidate/Finding-bound supporting use.
The wire key remains `original_index`, now indexing this compact array; keep
the exact candidate root, Finding/obligation/slot bindings and substantive
applicability reason described above. Do not rename the key or invent uses.
Schema-1 Review and `supporting_originals`/`content_hex` are rejected on these
current routes. External diagnostic materials are not fetched or required for
normal current reads and historical Exact. Retiring an optional diagnostic
does not alter the saved compact context; changing its conclusion, limits,
source locator or other semantic fields under the same operation is Conflict.

Readiness is computed from durable results, current coverage, exclusions and
Finding dispositions; it always returns `write_authorized:false`. Ready is not
Approved, selected, executable, Accepted or releasable. To recover an uncertain
mutation, query the complete original candidate or schema-3 Review request with
`query operation`; only review courier is excluded from semantic Exact matching,
and the original receipt/audit remain unchanged.

### Sequential first-record consumer

`plan submission-prepare` is an optional input producer, not a registration,
token or permission required before a complete schema-3 `plan review-record`.
A consumer may construct sequential first records from the same actual Frozen
candidate's distinct required packets when each packet explicitly returns
`current_result:null`. Missing `current_result` is not null. Retain each
packet's actual obligations, inherited Finding dispositions and independently
confirmed reviewer content; this does not reduce the required review slots or
permit synthetic reviewer confirmation in real work.

Copy the public `operation_epoch` into the complete request. Copy
`workspace_binding_digest` and `expected_planning_root` from the public
packet response's `workspace_binding_digest` and `planning_root`. Copy
`candidate_root`, `participant_basis_root`, `review_coverage_root` and
`predecessor_batch_root` from that packet's own facts. For the first record,
copy `expected_review_state_root` from the response's `review_state_root`.
For each subsequent distinct first record, use only the previous correctly
correlated ordinary committed receipt's `resulting_review_state_root`.
Another packet's predecessor batch is not interchangeable, even when the
expected Review state root is current. Do not calculate authority roots.

Preserve the complete original request before dispatch and allow only one
unresolved record at a time. Before advancing, require a real committed
response and appropriate ordinary publication outcome; check the receipt's
schema 3, owner, protocol, route, generation, epoch, Project, operation, candidate,
participant and packet roots, full slot and event association against the
pending original. Required fields must exist with their proper types; absent
or null fields do not establish matching identity. Validate the resulting
Review root as a digest. This association check is consumer bookkeeping,
not receipt authentication or independent authority.

An error, malformed or unrelated reply, historical Exact, or unknown outcome
must not release the pending original or authorize the next request. Resolve
uncertainty using the unchanged complete original and the normal operation
query/Exact rules; do not refresh a root and blindly continue. A historical
receipt proves its original result, not that its resulting root is current.
After recovery, obtain fresh facts and reconcile remaining work as needed.
Do not generalize this first-record sequence to Correct.

Every mutation still acquires and admits its own fresh current cut, repeats
the writer checks, and retains normal Exact, revocation and publication
behavior. Packet Planning/workspace bindings remain expected inputs, not
permanently immutable facts; relevant concurrent drift is rejected by the
original mutation. The consumer supplies inputs, not a stale-cut exemption.

After all required durable records, the first `plan approval-prepare` facts
already expose `facts.review.readiness.ready`; checking that value can replace
a separate readiness read. In a cold decision workflow, retain both approval
preparation stages, the actual complete human decision original and all
required dispositions before `plan approve`. This is an existing-API workflow
choice, not a blanket call-count policy or a measured performance claim.

### WorkPackage candidates and unified behavior coverage

WorkPackage preparation requires a genuinely selected Approved Plan. Use
`work-package preparation-context` with
`{protocol:"keelume/1",schema_version:1,generation_id,project_id,work_package_id}`.
Its `facts` supplies the selected `plan_ref`, `selection_event_digest`, complete
`required_sources` and `formal_context`; the response also supplies current
`planning_root`, `work_package_root` and `workspace_binding_digest`. These are read-only
facts, not a reservation, reviewed result or write grant.

For a direct `work-package save`/`work-package freeze` writer, preserve a complete request with `protocol`,
`schema_version:2`, `generation_id`, `project_id`, `operation_epoch`, `operation_id`, `route`
(`work_package_save_draft`/`work_package_freeze`), `actor_reference`, `author_reference`,
`confirmation:{actor_reference,statement}`, `expected_planning_root`,
`expected_work_package_root`, `workspace_binding_digest`, `plan_ref`,
`selection_event_digest`, `previous`, full `candidate`, `risk`,
`milestone_bindings`, exact `markdown_body` and `additional_contributions`.
Use the checked returned bindings, not invented roots. Initial save uses
`previous:null`; further saves name the latest Draft or, with the explicit
[evolution declaration](#workpackage-approved-successor-commitments-and-conditional-carry), the actual latest Approved predecessor. Freeze
names the latest Draft and advances revision/state without replacing its saved
semantics, risk, bindings, body or evolution correspondence. A broad technical
grant cannot authorize commitment or public-use reductions.

The live candidate uses `behavior_contract` instead of `semantic_inventory`;
the old field is rejected even when null. One stable scenario set carries
preconditions, action, outcome, basis, effects and AC/Verification references.
Important decisions, necessary partitions and interactions reference those
same scenarios. The owner independently derives required Plan sources and
checks exact coverage, reciprocal references, source-local responsibility and
Verification/AC links, justified non-applicability and objective risk floors.
An owned requirement's scenario witness must reach that same requirement;
support duties do not claim ownership of another WorkPackage's requirement.
External excerpts and existing-behavior originals must retain nonempty exact
text and matching raw-byte digests, without trimming or normalization.
Mechanical checks cannot discover all omitted behavior or prove semantic
sufficiency; independent investigation and review remain necessary.

`work-package readiness` and `work-package review-packet` replace `work_package_id` in the read selector
with `work_package_spec_ref:{work_package_id,revision}`. Readiness exposes current revision and
selected Plan occurrence, coverage, required slots and open Findings.
`ready:true` means that current Frozen candidate has every required obligation
assignment satisfied by a valid fresh PASS or currently permitted carry,
and no open Finding; `execution_ready` and `write_authorized` remain false.
Packets are in `facts.packets`, with candidate/participant/coverage roots,
namespaced formal/behavior obligations, current result and complete predecessor
Findings. WorkPackage query, preparation, readiness and packet facts declare
`facts_encoding:"work_package-facts-v5-with-bundle-json-pointers"` and
`reference_base:"this_bundle"`; packets declare
`packet_encoding:"work_package-packet-v2-with-bundle-json-pointers"`.
The reference base is the containing facts bundle, not the surrounding API
response. A handoff therefore uses `packet.facts`; nested preparation or
commitment bundles declare and own their own base.

`common.plan_facts` contains complete actual Plan endpoint facts version 4
. Each fact set separately retains
`commitment_sources`, `source_assignments` and `source_review_bindings`.
The first two contain the same complete source and assignment originals
described above; bindings are `{definition_id,assignment_ref,source_refs}` in
strict definition-ID order. Unknown classification has all three fields null,
never a proven empty set. Exact root/closure checks do not replace WorkPackage's
scope/support/provider and review-binding semantic checks. Facts4 also retains
the complete original responsibility declaration and explicit execution
dependencies. Required behavior sources and relevance add exact consumer uses
and applicable normative sources to the consumer's existing Verification/AC/scenario
chain. Required support, guarantee uses and execution dependencies remain distinct.

`common.work_package_facts` contains version-specific WorkPackage originals and finite scenario
projections; its `originals.plan_sources` members are declared references to
complete source rows in `common.plan_facts`. `common.work_package_projections` contains
finite derived behavior projections. `common.responsibility_rows` contains
unique nonempty groups `{facts_ref, rows:[{source_index,key,value},...]}` in
strict facts-ref order. Each key is the complete original serialized source
key. Rows retain their original values and declared Plan leaf references;
their order within a group is first use while traversing ordered projections.
`common.responsibility_projections` contains one ordered
`(facts_ref,work_package_id,purpose)` tuple with present/classification metadata and
`value:null` or an array of global row indices. The global index space
concatenates groups and rows; it is not an index into the tuple's own group.
Indices follow complete serialized source-key order, so their numeric values
need not increase. Known present empty content uses `[]`; absent/unknown
content remains `null` with its distinct metadata.

Before using rows, check the complete tables once: unique ordered groups and
tuples, nonempty groups, numeric bounds, exact endpoint/source-index/key/kind
and declared-leaf agreement, first-use row ordering, and complete references.
Reject duplicate indices, two variants of one key in a projection, wrong key
order or inconsistent presence/classification. Then borrow the needed rows
by index. Do not rebuild every old object, fetch external data, or rederive
roles, selection or responsibility policy to consume the bundle. Full old
object reconstruction is an explicitly named test oracle only.
`common.work_package_literals` and original contents reached after resolving the
declared wrappers are opaque literal data. Before/after and retained Frozen/actual
Approved candidates remain distinct unless their complete facts are equal.
The actual public record candidate is never replaced by the Frozen candidate
retained for its behavior basis. All referenced content is in the same bundle;
no repository access, selector execution or recomputation supplies omitted facts.

Interpret `$ref` only at declared WorkPackage composition positions: behavior basis,
commitment-source content, interaction guarantee/full basis, their finite
projection leaves, packet obligation entries and packet shared evolution or
satisfaction fields. Declared positions also include `originals.plan_sources`
members, Plan source-document leaves, responsibility `work_package` wrappers, and the
responsibility row table's source leaves. Known responsibility wrappers retain
ordered `consumed_guarantees`, `normative_sources` and `execution_dependencies`;
explicit no-use is an empty array, while unknown responsibility remains null.
GuaranteeUse and NormativeSource row variants point only at their same-endpoint
complete finite relation content. A normal PlanSource basis stays a direct named
leaf reference to source-table content; only its declared responsibility
`assignment_ref` resolves into `source_assignments`. Responsibility scope and
support leaves address that assignment's original fields. A responsibility reference still targets the exact
projection's `value`; under this encoding that array must be interpreted via
the named row table, not mistaken for the former complete object returned by
one ordinary JSON Pointer lookup. Resolve those layers before treating the
reached originals as opaque. Projection leaves may address a fact set's scenario or
the original objective risk, Plan source, candidate AC/Verification, scenario,
external basis or existing-behavior basis. A reference to an opaque original
returns that exact literal without recursively interpreting its contents.
Candidate originals, declarations, requests, request templates and user data
containing `$ref` are not references merely because of that spelling.
Missing, cyclic or wrong-category targets are not valid bundle transport.

These references provide complete same-bundle presentation. They are not an
authority locator or permission to omit common facts or applicable originals.

WorkPackage handoff uses
`{protocol:"keelume/1",schema_version:1,kind:"work_package",packet_request:READ_SELECTOR}`
and returns that same read under `packet`, not another review authority.

### Continue and Save preparation compatibility

Normal Continue/Save preparation uses schema 4, deriving Project/generation/epoch
from the checked source. The retained strict schema-3 input uses the same chosen
operation, actor, Attempt, target WorkPackage and authored fields, plus required
`project_id`, `generation_id` and `operation_epoch`. Nonmatching identity refuses;
schema 4 rejects those fields even when null. Unsupported schema/protocol returns
`invalid_request`, not an instruction to change generation or select another subject.
Continue still returns the schema-3 response and original schema-3 writer
`request`. Save still returns its schema-1 preparation result/`save_input`, whose
inner writer request is schema 3. Supply only actual `missing_inputs` and
`prohibition_sources`; no response creates a human authorization or runtime lease.
Direct complete writer requests remain lawful without prior preparation.

### Implementation review current-target compatibility

`context review-handoff` accepts the separate schema-2 implementation request
`{protocol:"keelume/1",schema_version:2,kind:"implementation",generation_id,project_id,attempt_id,reviewer_reference,review_intent}`.
Plan/WorkPackage schema-1 handoffs remain unchanged. `review_intent` is null or exactly
`{operation_id,verdict,findings:[{finding_id,disposition}],statement,evidence_manifest_path}`.
Verdict is `pass` or `changes_requested`; each unique Finding judgment is `open`,
`resolved` or `not_applicable`. PASS requires the fixed manifest path; CR requires
explicit null. The caller supplies the genuine judgments and statement, never V,
B, computed roots or default resolutions. The actor is the declared reviewer;
this route adds no courier or native authentication.

The schema-1 `kind:"implementation_review_handoff"` result contains the full
`postreview_handoff`, `finding_facts_status`, complete `applicable_findings` (V),
`required_pass_finding_ids` (B), `gaps` and nullable `review_proposal`.
A complete lawful intent produces the schema-3 Review request with exact current
record, binding, Submit, candidate, review-basis, Finding/Evidence/cut bindings,
lineage and manifest digest from the same reading. A missing intent, missing
qualification, insufficient Evidence or failed admission cannot become a
submittable PASS; invalid shapes/sources may refuse the read. The owner checks
independence and B ⊆ dispositions ⊆ V. Normal mutation checks again at its writer
cut. A proposal is neither Review nor Accepted, and ordinary postreview reads do
not require an intent or prepare a Review implicitly.

For the existing postreview overview instead of the full handoff, use schema 3
with the same implementation fields and `projection:"overview"`. Its schema-2
`implementation_review_overview` output has `postreview_overview` in place of
`postreview_handoff`; complete V/B, gaps, nullable proposal, preferences and
permission markers retain their meaning. The overview projects the context
already acquired for that proposal, without a second reading. Null intent still
cannot produce a proposal. Schema 2 rejects the projection field, including
null; schema 3 requires exactly overview. The original schema-2 request,
schema-1 full output remains unchanged. This output
choice does not reduce the original reading or review obligations.

<a id="current-plan-history"></a>

### Current history and exact-ID audit reads

`query history` takes
`{protocol:"keelume/1",schema_version:1,generation_id,project_id,kind:"plan"|"work_package"|"attempt"|"finding"|"release",limit:POSITIVE_COUNT,continuation:null}`.
Plan/WorkPackage/Attempt/Finding outputs and continuations are schema 2. Release uses
the same schema-1 input with `kind:"release"`, a schema-1
`kind:"release_current_history"` output and the returned continuation.
All bind the observed canonical source cut, not unrelated Git state. Copy a continuation unchanged; source drift or a
mismatched cursor is a refusal, not permission to combine pages. The limit
counts matching owner rows, skipping unrelated physical events without false
EOF. Plan selection appears in both histories because it changes WorkPackage applicability.

Every page includes `history_retention` with `status`, `before` and `start`.
`status:"from_genesis"` has null `before` and `start`: the retained range starts
at genesis. It does not certify that every historical byte has been read or
validated by this page. `status:"history_retired"` means earlier detailed
history is outside the retained range. Its exact `before` is the checked
predecessor cut `{sequence,event_digest,encoded_byte_count}`, and `start` is
the retained segment position `{ordinal,byte_boundary}`. The boundary is
generation-wide and independent of the selected owner and page contents.
It cannot establish whether that owner had any event in the retired prefix.
An empty retained page therefore does not mean that no earlier history existed.
Retained suffix items and their same-cut continuation remain available;
history retirement does not infer an operation's original outcome.

Each item has `event` (the original EventReceipt), `route`, `actor`, `subjects`,
`artifacts` (references only), `conclusion` (the saved first result) and
`judgment` (the owner's readable historical projection). Decision originals,
substantive reasons, review conclusions and Finding dispositions remain readable;
candidate rows identify publication, predecessor, author and correspondence.
This is not a copy of complete owner deltas, requests, packets or artifact bodies.
Optional raw supporting outputs are `support_outputs:"not_retained"`.

History checks the requested events and the current source cut, without
re-admitting old requests or reopening retired declaration/support bodies.
Artifact references identify their original location/version/digest; they do
not assert that every original remains available. History does not repair a
locator, grant current applicability or qualify old output as new Evidence.

The connected `attempt history`, `finding history` and `release history` aliases
use that same request and pagination contract, and require the matching `kind`. They retain
the owner's checked original conclusion even when its origin is now terminal;
they do not re-admit it against today's state. A Plan-selection event remains
a Plan/WorkPackage row, not an Attempt/Finding history row.

The candidate's `attempt current` and `finding current` take exactly
`{protocol:"keelume/1",schema_version:1,generation_id,project_id,attempt_id}`
or the same object with `finding_id` instead. These exact-ID audit reads return
the retained record at one checked canonical cut, including terminal Attempt
state, effective binding, fixed candidate and unfinished checkpoint context.
Their `facts.authority` is `retained_current_state`; Attempt `eligibility` and
Finding `applicability` are explicitly `not_evaluated`. They neither require a
usable implementation checkout nor issue a lease. Do not treat this audit
surface as effective eligibility or an active Application consumer.
Unknown records, malformed selectors and source
corruption remain refusals, not empty successful records.

<a id="recover-real-inputs"></a>
<a id="source-aware-writes-and-genuine-authors"></a>
<a id="setup-and-installation"></a>
<a id="plan-preparation-and-selection"></a>
<a id="task-preparation-and-review"></a>
<a id="attempt-execution-and-independent-acceptance"></a>
<a id="git-preservation-checkpoint-and-successor-start"></a>
<a id="findings-evidence-and-release"></a>

## Legacy fixed-governor workflow — not a new-major fallback

These compatibility anchors refer to the **legacy edition**, including its
`.cpb`, actor/source, init, install, Task and recovery schemas. Use the project's
designated fixed binary and the four matching resources shipped with that exact
package. Its installation marker/package identifies those resources; a candidate
checkout is not their replacement. Consult that package's workflow for setup,
source-aware review, Git preservation and release, and its recovery guide for
unknown effects. Do not apply the `keelume/1` examples to legacy authority or
switch binaries to evade a refusal. An authorized cutover remains a separate
human decision; maintaining this redirect does not perform one.
