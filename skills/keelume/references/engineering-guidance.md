# Engineering judgment inside an authorized WorkPackage

These are decision aids inside the actual execution grant, not new gates or a
universal project layout. Use the project's architecture rules, language tools,
data protections and verification commands. The selected product's
[common contract](governance-workflow.md#common-operation-contract) defines
identity, preparation, currentness and recovery; its owner-specific procedures
retain exact review support, successor and decision requirements. Project
progress and candidate evidence limits belong in the existing work entry.

## Choose work that changes the outcome

First identify what the user is asking for now: discussion, diagnosis, planning, implementation, review or handoff. Describe the useful result and the smallest complete behavior that would establish it. Do not implement a diagnosis request or turn exploratory conversation into commitments without consent. Track only assumptions whose failure would change the chosen action, safety boundary or acceptance.

Prioritize correctness and a usable, maintainable behavior before speculative optimization. A new issue becomes current work only when its credible trigger, consequence, acceptance relationship and cost of deferral justify it. Record low-return cleanup with a concrete reopen condition. Rare data loss, unauthorized writes or false receipts cannot be dismissed merely because they are unlikely. Conversely, do not expand every theoretical edge case into the current WorkPackage.

Use the [Issue routes](governance-workflow.md#current-issues-and-decisions) for
authorized important unresolved questions, including external exploration;
Finding and review findings retain their own owners. If registration intent is
unclear, clarify it at a useful pause without treating silence as consent or
cancellation. Mandatory Finding duties still apply. If the selected product lacks
a lawful route, say the question is not formally registered; do not invent an ID.

Reframing must change the next decision. In existing `content`, `reason`,
`revisit_conditions` and precise links, distinguish established observations,
unknowns explicitly accepted within the real grant, questions that must be
resolved before proceeding, and justified deferrals with a concrete trigger.
These are explanations, not new decision states, forms or gates. Keep the same
Issue ID for the same question; original provenance and decision history remain.
Being answered or changing policy/session does not discharge a commitment.
Actual authorization disagreements go to the existing authority holder;
technical uncertainty goes to investigation and independent review.

Use original commitments to determine scope, challenge the few assumptions whose
failure would change the solution before expensive integration, then update the
existing work entry and affected remaining work when evidence changes a premise.
Name what changes, stops or remains undecided and which results still apply;
revise formal commitments normally when necessary. Do not merely append a
warning to history, broaden scope through an Issue, or claim that exact links
find every semantic dependency. Keep only the originals needed for the decision
at hand; the existing owner remains the source of truth.

## One policy owner, explicit consumers

Locate the owners of policy, fact acquisition, transaction coordination, storage and presentation before changing a cross-layer behavior. Keep each policy and each shared transaction outcome in one responsible location. Full/current, cold/warm, CLI/hook and online/recovery paths may acquire different facts; they must not independently maintain approximations of the same rule. Pass narrow verified facts to pure policy instead of passing services or callbacks that can reach back into callers.

Prefer a small owner-local shared function when the responsibility is the same. Do not collect unrelated functions into common/utils, merge owners, or hide coupling behind re-exports, traits or callbacks merely to make a dependency graph look acyclic. Split modules for independent responsibilities, not for a line-count quota. A framework, registry, plugin mechanism or new public API needs a concrete consumer and benefit that justify its ongoing cost.

Use the project's declared architecture checker and inspect what it actually analyzed, including required configurations. Missing tools, incomplete analysis and zero analyzed inputs are evidence gaps, not proof of no cycles. Do not install a universal analyzer or relax a rule just to get a green result. Propose a proportionate way to close the actual gap; disclose manual review's limits.

Before fixing write scope for a cross-owner batch, trace the complete promised
behavior from its actual contract originals through the policy owner to affected
public and recovery consumers, including unchanged entries, and direct witnesses.
In the existing work entry, retain the original references, consumer locations
and original-backed exclusion reasons that determined scope. Searches and diffs
locate inputs; they do not establish this chain. When "already synchronized",
"historical", "not applicable" or "handled later" determines an exclusion,
identify the actual entry and explain its applicability and any remaining
obligation. A caveat elsewhere, a recorded Finding or planned later work does
not itself satisfy current AC. Give this decision chain to the existing
reviewers so they check the scope reasons against the originals and affected
entries alongside the candidate diff and SPEC.

When preparing successor bindings, start from the exact preceding Approved
original and make the intended differences explicit. Compare the bound
definitions and complete Verification contents as well as the binding edges;
IDs or roots alone do not establish equivalent coverage. In the existing
preparation materials, identify added or removed edges and changed contents.
For each removed edge, state its reason and identify the applicable replacement
witnesses or justify why none is needed. Keep the Approved-to-candidate commitment
comparison separate from the preceding-Frozen-to-candidate review comparison.
An earlier binding does not prove sufficiency, and removal is not automatically
a defect. The existing reviewers check the principal public outcomes against
the witnesses actually bound to them.

Distinguish owner-produced originals, mechanical differences and the author's
semantic judgments. A script deriving differences from originals is not a
public compiler, authority or coverage decision. Reuse the existing owner's
preparation and delta outputs; do not create a second binding policy, permanent
checklist or approval stage.

Reuse the project's impact/verification mapping and its inspection result;
keep these scope decisions in the existing work entry rather than a separate
caller inventory or architecture policy. Include shared fixtures, embedded
resources, configurations, added/deleted files and both ends of a rename.
Distinguish applicable implementation/evidence, missing witnesses, necessary
out-of-scope edits and unknown impact. Known scope gaps require normal revision
before writing; unknown impact needs explicit conservative verification.
Stop the inventory when the examined entries are classified and consequential
contract unknowns are resolved enough to arrange the batch, not when every
possible future caller has been imagined. Stabilize shared contracts before
adapting their callers.

## Measure the whole behavior before optimizing

Start with a compact cost model, not a full-suite run. For the slow user workflow,
name the endpoint and include setup, input acquisition, decoding/materialization,
policy/root work, external processes, writer/durability/publication and read-after
where applicable. Record relevant dimensions (unique/repeated bytes, state size,
references, changed entities and suffix length), how many times each phase runs,
and why each pass is necessary or repeated. Distinguish a different safety cut
from redundant work on the same verified cut. A shared helper, checkpoint or
absence of genesis replay does not prove the whole operation is bounded.

For native-work costs, label each metric's scope as current invocation, cumulative
or unknown, with the tool/version and observation's start/end boundaries. A
resumed host may report cumulative or scope-unknown totals. Derive current-invocation
dollars from a cumulative total only with compatible prior values and a known
matching scope; otherwise keep them unknown unless a trustworthy per-invocation
cost is directly reported. That direct cost needs no prior value. Keep price-based estimates
separate from reported costs, stating their rates and assumptions. Measure source
size from original raw bytes, and retransmission from the actual prompt/request
payloads; reserialized character counts are not byte counts. Neither size alone
proves model-read tokens, repeated reasoning or time saved.

Report the sum of process durations separately from the union of their observed
time intervals and end-to-end elapsed time. Overlapping work and gaps change those
quantities. Do not add nested host, CLI or tool durations again to their enclosing
interval, or treat all confirmation time as removable. Distinguish fixed-governor,
product CLI, host/model and test-runner costs, noting containment before combining
observations. Check predicted savings during the next genuinely needed workflow;
retain unknown benefit when observations are missing. This accounting adds no
measurement gate, quota or reason to rerun completed reviews merely to create a
favorable comparison.

The primary maintains this cross-owner explanation in the existing work entry;
owners retain implementation and policy responsibility. Before freezing a
cost-sensitive representation, root, persistence or lifecycle contract, explain
its expected read/update/recovery growth and any material cross-owner multiplier.
Use credible existing investigations; do not remeasure an established cause just
to recreate local evidence. Stop inventory when the main decision-driving causes,
necessary consumers/recovery paths and material contract alternatives are known;
unknown residuals do not require explaining every sample or every possible caller.

Keep evidence kinds separate. Observed timings/counts bind their actual candidate
and workload. Counts derived from control flow or payloads are source-derived
work, with assumptions. Algebraic growth and extrapolations are conditional design
arguments: they may justify a structural proposal before a large benchmark can
finish, but do not establish observed latency, speedup or acceptance. An estimate
of necessary work is not a proven physical lower bound. Unit costs vary with
hardware, parser, data shape and required validation; do not turn one project's
instructions-per-byte, process timing or 3/10-times ratios into universal gates.
High constant repetition can be structural even with linear growth; superlinear
work can be legitimate. Identify the cause and retained obligations, not a label.

Choose the smallest observation that can change the design choice. Prefer
optional counts at the actual read/parse/encode/hash/process/effect boundaries
when they distinguish competing explanations; bind their scope and include
retries or conditional paths. Counts avoid much timing noise but do not prove
wall time, and an expensive fixture does not become cheap by adding counters.
Reuse representative fixtures and vary the expensive dimensions separately,
rather than a full Cartesian matrix. Owner-level synthetic builders may diagnose
representation/growth inside authorized scope; label their impossible or omitted
lifecycle states and never treat them as public admission, transaction or
performance proof. A SPEC requiring public fixture construction must be revised
before substituting such a builder for its witness. A disposable worktree is not
exempt from actor/scope/hook rules and grants no exploratory product-write right.

Choose a batch by one causal problem and its necessary producer, consumers and
recovery paths, not by a file/helper, and not by bundling every optimization.
Before changing it, state which work term should shrink or disappear, which
public outcome should change, what remains, and the cheapest useful discriminator.
Rank benefit, correctness risk and maintenance cost together. If the necessary
work itself comes from a costly contract, compare retaining it with a concrete
representation/contract alternative; do not confine the discussion to the current
WorkPackage's writable files. Consolidate the known scope and compatibility consequences
through normal owners/gates. Ask the human only for the actual changed guarantee,
scope, risk or cost boundary, not for technical uncertainty by proxy.

Use three distinct evidence levels: direct witnesses protect correctness; a
bounded same-workload public observation checks this case's improvement; a wider
matrix checks generalization. Do not use the first level's PASS for the second,
or rerun the third after every edit. Preserve required formal verification and
still-applicable evidence with its original binding. Saving/checkpointing WIP is
not a request for full validation, independent review or a fresh performance
claim. Fix a complete behavioral candidate for concentrated review and meaningful
timing; a justified reproduction, failed correction or resampling may require
another run, so do not impose an absolute one-run quota.

Use observations to choose the next action:

| Observation | Next action before more implementation or broad measurement |
| --- | --- |
| The adjacent chain repeatedly reveals already-present work after local patches, or work counts improve without the predicted endpoint change | Reconcile the complete cost model, attribution and missed consumers; stop automatic continuation to the next helper. |
| A required full-state representation or per-prefix algorithm repeatedly processes large unchanged content, or drives a material growth term | Compare a structural contract option with the constant-factor option, including retained guarantees and owner sequence. No measured latency-share threshold is required to consider an option. |
| Setup/early samples are pathological or a long run has not produced a decision-useful observation | Inspect stage, side effects and available observations; stop or narrow the safe diagnostic run, then fix the feedback path before expanding it. Do not kill unknown durable work blindly. Stopping a run does not waive its formal verification obligation; retain its incomplete result. |
| The remaining delay is acceptable under the actual commitment and the next mechanism has low benefit/high maintenance cost | Stop optimization and record the residual and reopen trigger; if a committed target is unmet, present the specific measured tradeoff instead of silently waiving it. |

The trigger is a mismatch between evidence and the model, not a fixed number of
patches or checkpoints. Keep historical candidate timings separate; source
counts and directory/run totals alone do not quantify wasted time. A later faster
endpoint can establish real progress without proving that every earlier run was
necessary or that the learning transferred to the next generation.

## Respond to observed anomalies, not quotas

Use an existing source-bound execution report where one exists. Confirm its candidate, inputs, binary/toolchain, profile, configuration and completed/skipped/failed work before comparing costs. Missing costs or incomparable runs are unknown, not zero or proof of inefficiency. Unconnected shell work and the value of a strategy reason remain outside a runner's observation.

| Observed fact | Proportionate response |
| --- | --- |
| Same work/prerequisite scheduled twice within a batch | Let the runner merge an identical execution while retaining all coverage reasons; do not merge independent sampling or different environments/configurations. |
| Wrong source, no required witness, or selected work not executed/completed | Do not claim success. Correct the selection or execution gap; preserve the refused/failed result. |
| A comparable prior report shows the same full verification is requested again | Before the managed run, use still-applicable evidence, change the batch/selection, or state the concrete reproduction, sampling or diagnostic purpose. Prior success is not a new fresh execution. |
| Formal revisions repeatedly add necessary paths while commitments remain unchanged | Inspect the missed owner/consumer/fixture chain and revise the known impact set together. A revision count alone is not a failure, wasted-time estimate or blocking Finding. |
| An expensive path has no comparable baseline or reliable work counts | Obtain one bounded direct observation if useful; otherwise disclose the gap and a reasoned deferral. Do not begin an unbounded optimization program. |

Link a disposition to the triggering report and the actual next action, not just “reassessed.” Reusing evidence, changing batch size, tracing a producer or deferring a low-return improvement can all be lawful. A new label, nonce or explanation does not change the underlying inputs; a disposition cannot expand scope, waive acceptance or become a permanent exemption. The tool can check bindings and missing disposition, not prove that the reason is valuable. Use engineering judgment and proportionate independent review for that remaining question.

Record the conclusion at the WorkPackage's existing work entry when it changes the next action. Separate a missed caller, a newly discovered regression and a new user requirement; do not call all three normal convergence. Do not block safe saving, read-only diagnosis, lawful Abort or a changes-requested review on a cost warning. Never terminate a possibly durable operation merely because it is slow: inspect its execution stage and side effects first. Only an explicit, justified work_package budget can supply a hard cost stop.

## Verify changed contracts, not file counts

Select nonzero direct witnesses for the changed behavior and its consumers. Documentation-only work normally needs structure/link/provenance checks; a local policy change needs the affected rule family; transaction changes need success, failure and retry evidence; public wiring needs a representative compiled/installed operation. Shared contracts, build changes or unknown impact justify wider verification. These are scope cues, not fixed test-count quotas.

For an installed guide, check whether normal callers are asked to copy or
calculate bindings the product already supplies, whether internal types or hash
algorithms displaced the caller's task, and whether new prose left its replaced
instructions active. Remove the displaced obligation in the same behavior batch.
Keep necessary caller contracts in installed resources; source owns internal
implementation details. Put any necessary precise compatibility reference at the
end of the relevant installed document, not in an unpackaged dependency. Report
actual byte/line observations only as size observations, not token or time savings.

For shared fields, enum values, defaults, public error sources and persistent paths, inspect the change for host names introduced outside the adapters. For each one, identify whether it records the origin of a fact or controls behavior, who knows the fact, and which caller uses it. Let the adapter report native requirements and observations. A wire name can describe the origin of a retained fact even when callers use the same product procedure.

When a workflow supports several external clients, give each client the same intent and use the ordinary requests or templates returned by the product. Supply only the listed choices and original inputs. Trace edits to returned fields, manual selection of an already known installation or lookup of private records back to the responsible producer. Exercise the failure and recovery affected by the change.

Before adding a test, name the independent behavior it protects and why existing evidence is insufficient. Before removing one, identify the replacement witness. Reuse fixtures without shared mutable state; do not repeat every negative branch through a full governance lifecycle. Check actual selected counts, reached assertions and skipped/failed results. Do not default to clean builds, full suites on every edit or tests of wording/file layout.

Concentrate independent review on a fixed complete-behavior candidate, with its
cumulative unaccepted diff, AC mapping and evidence limits. For a performance
batch, the existing reviewer also challenges whether the chosen cause explains
the public cost, whether adjacent repeats/necessary consumers were missed, and
whether the predicted reduction justifies the mechanism. Review the governing
Plan/guarantees, not only the author's SPEC interpretation or tests derived from
the implementation. This broadens the review question, not the number of seats
or gates. Earlier review should resolve a specific high-risk question. After
correction, review changed semantics and explicitly reuse still-valid unchanged
evidence; do not label reused results fresh. Mandatory formal roles remain intact.

Retiring accepted raw output changes retention, not the truth or sufficiency of
the current checks. In existing preparation, review and integration, use a real
user scenario to challenge whether the SPEC solves the intended problem, test
the few assumptions whose failure would force expensive redesign, and exercise
an important change or interruption as delivered capabilities permit. Disclose
unavailable parts instead of fabricating prerequisites. Check whether a reasonable
change can be handled locally without invalidating unrelated work. These are
purposes of existing review, not additional gates or seats. Tool completion does
not prove that the right behavior was tested; a severity label alone cannot waive
a Finding that affects a commitment, necessary acceptance, safety or a downstream
premise. Changes to required coverage or blocking policy need their actual decision.

## Keep evidence useful without duplicating it

Separate the formal obligation, actual execution, Evidence binding and physical artifacts. One execution can support several obligations when each applicability is explained and accepted by the existing gates; several Verification IDs do not inherently require repeated execution, identical source manifests or binary copies. Share only equivalent prerequisites within the batch. Do not invent a cross-run result cache or bypass environmental, temporal or resampling requirements.

Formal execution observations must be generated by the executing tool at run
time and bind the fixed candidate, actual command/procedure, necessary environment,
completion, observed pass/fail/skip/unknown, coverage and limitations. An agent
may explain but cannot author or rewrite a successful check. Exit zero alone,
zero selection, all skips, interruption or unparseable results cannot establish
completion. Sufficiency and weakened assertions remain engineering-review
questions; tool output is neither review nor human approval.

Keep raw output at its execution location for current diagnosis and acceptance;
do not duplicate complete stdout/stderr, native reports or packets into Evidence
events. After acceptance, compact tool results carry the recorded outcome.
Retirement or loss of raw materials does not undo acceptance, disqualify accepted
upstream work or require historical retesting. Future verification responds to
present changes and real defects, not archive repair. Exploratory tests need not
all become formal Evidence.

Before citing temporary producer output in a Finding, Report or recovery
request, acquire the original through that producer's supported handoff.
Record its receiving owner and release condition, then use the returned source
reference and digest. A project whose producer cannot transfer ownership
keeps the necessary original under its existing custodian until delivery is
resolved.

In checkouts that ship the Keelume product's architecture verification runner,
acquire a managed failed run's captured stdout or stderr with
`node tools/architecture/check.mjs retain-native-source <absolute verification.json> <report SHA-256> <absolute stream> <stream SHA-256> <owner> <release condition>`.
Use the returned source reference and digest only after the operation reports
`retained`. Each live owner declares its own use. A retry with the same values
recovers the same disposition. Quote an owner or condition containing spaces.
Once the condition is satisfied, use `release-native-source` with the same
arguments. The last owner releases the member after the producer has finished.

An intact failed-command stream can also have outstanding bare citations.
The runner tracks that decision under the `failed-command-diagnosis` owner,
including after an interrupted diagnosis closure. Registering another owner
preserves both uses. The close result supplies the source and this owner's
release condition, `all references to this failed command source have been resolved or transferred`.
Once the diagnostician confirms that condition, the same release operation
can acknowledge it before or after closing diagnosis. The declared receiving
owners then release independently. For older already retired runs, read the
remaining evidence at its original owner and record any missing source.

Keep approved commitments, decision sources, review conclusions, important
problem dispositions and outcome/version relationships as readable history,
not a promise of exact replay or forever-runnable old environments. Preserve
unresolved issues and minimal request/result/effect records for safe recovery.
Do not routinely archive development binaries and all their dependencies.
Existing data may stay in place: stop unnecessary reads and reproof first.
Concrete cleanup still requires exact targets, active-use checks and the actual
deletion grant. Never rewrite old events or historical FAIL as PASS.

## Recover, delegate and finish honestly

Distinguish an unstarted host command from an executed failure, and a pre-commit rejection from durable success followed by publication failure. Preserve the original request/operation and receipt; inspect side effects before a bounded retry. Use [recovery and handoff](recovery-and-handoff.md), not another tool or cwd to evade a refusal.

Delegation does not share the primary agent's identity or lease. Assign bounded responsibility only with actual host and project authority; keep integration ownership explicit. A missing list entry or observation timeout is not a failed worker: inspect the known session/process or actual conversation before classifying it. Implementers do not supply their own independent review.

Report which useful behavior now works, which candidate and evidence support that claim, what remains and who acts next. Development tests, independent candidate review, WorkPackage acceptance and current release eligibility are different claims. A goal tracker, command exit code, saved document or historical acceptance cannot substitute for the required evidence. Transfer operation and recovery knowledge, not just a list of changed files.
