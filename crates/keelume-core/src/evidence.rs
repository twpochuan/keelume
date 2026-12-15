//! Evidence for check-list entries: which inputs count (EVID-01), which cases an entry names
//! (EVID-03) and what each entry of an obligation is owed (EVID-02).

use crate::{digest::sha256_hex, root::Root};
use keelume_model::records::{CaseResult, Counts, ExecutionEnv, Outcome, Project, Receipt};
use keelume_model::report::{
    CaseCoverage, CaseMatch, Gap, Notice, Obligation, PathCounts, ReceiptComparison,
    RejectedReceipt, Report, ReportInput, Verdict,
};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// The cases of one output of a check: native output, or the results a receipt keeps.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Input {
    pub check: String,
    pub raw_sha256: String,
    pub results: Vec<CaseResult>,
    pub source: Source,
}

/// Equal inputs sort by priority, so a duplicate always keeps the current run.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    Run,
    Native,
    Receipt(Origin),
    Reused(Origin),
}

/// Origin breaks ties only after comparison against the candidate commit.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Origin {
    Explicit,
    Automatic,
}

/// A selected run needs its own evidence even if it yielded nothing (RUN-03).
#[derive(Default)]
pub struct Evidence<'a> {
    pub runs: BTreeSet<&'a str>,
    pub inputs: Vec<Input>,
    pub coverage: bool,
}

/// Both sources use the same eligibility rule. Only explicit rejections belong in the report.
pub fn add_receipts<'a>(
    inputs: &mut Vec<Input>,
    head: &Root,
    report: &mut Report,
    env: &ExecutionEnv,
    automatic: impl Iterator<Item = &'a Receipt>,
    explicit: Vec<(usize, Receipt)>,
) {
    let commit = report.comparison.receipt_reference_sha.as_deref();
    let credit = |r: &Receipt, origin| credited(r, head, &report.tree_sha, env, commit, origin);
    inputs.extend(automatic.filter_map(|r| credit(r, Origin::Automatic).ok()));
    for (evidence_ordinal, r) in explicit {
        match credit(&r, Origin::Explicit) {
            Ok(input) => inputs.push(input),
            Err(reasons) => report.rejected_receipts.push(RejectedReceipt {
                evidence_ordinal,
                reasons,
            }),
        }
    }
}

fn identity_mismatches(
    receipt: &Receipt,
    head: &Root,
    tree: &str,
    env: &ExecutionEnv,
) -> Vec<&'static str> {
    let mut reasons = Vec::new();
    match head.check_digests.get(&receipt.check_id) {
        None => reasons.push("unknown_check"),
        Some(d) if *d != receipt.check_digest => reasons.push("check_digest_mismatch"),
        _ => (),
    }
    if receipt.tree_sha != tree {
        reasons.push("tree_mismatch");
    }
    if receipt.execution_env != *env {
        reasons.push("environment_mismatch");
    }
    reasons
}

/// Explain the binding alone. Only policy-declared check names are public.
pub fn compare_receipt(
    receipt: Receipt,
    head: &Root,
    tree: &str,
    env: &ExecutionEnv,
    counts: Option<(usize, usize)>,
) -> ReceiptComparison {
    let identity_mismatches = identity_mismatches(&receipt, head, tree, env);
    let known = head.check_digests.contains_key(&receipt.check_id);
    ReceiptComparison {
        id: receipt.id,
        check_id: known.then_some(receipt.check_id),
        commit_sha: receipt.commit_sha,
        tree_sha: receipt.tree_sha,
        raw_sha256: receipt.raw_sha256,
        identity_mismatches,
        changes: counts.map(|(path_count, md_suffix_count)| PathCounts {
            path_count,
            md_suffix_count,
        }),
    }
}

/// A supplied or selected receipt only credits the same tree, check definition and host.
pub(crate) fn credited(
    receipt: &Receipt,
    head: &Root,
    tree: &str,
    env: &ExecutionEnv,
    commit: Option<&str>,
    origin: Origin,
) -> Result<Input, Vec<&'static str>> {
    let reasons = identity_mismatches(receipt, head, tree, env);
    if !reasons.is_empty() {
        return Err(reasons);
    }
    let source = if commit == Some(&receipt.commit_sha) {
        Source::Receipt(origin)
    } else {
        Source::Reused(origin)
    };
    Ok(Input {
        check: receipt.check_id.clone(),
        raw_sha256: receipt.raw_sha256.clone(),
        results: receipt.results.clone(),
        source,
    })
}

/// Compare normalized IDs, including when a receipt and a native input describe the same run.
pub(crate) fn deduplicate(inputs: &mut Vec<Input>) {
    inputs.sort_unstable();
    inputs.dedup_by(|b, a| {
        a.check == b.check && a.raw_sha256 == b.raw_sha256 && a.results == b.results
    });
}

/// Keep row positions stable after deduplication. Each result is tallied once for the report.
pub(crate) fn summarize(report: &mut Report, inputs: &[Input]) {
    let mapped = report.evidence_map_sha256.is_some();
    let has_reference = report.comparison.receipt_reference_sha.is_some();
    let mut total = Counts::default();
    report.inputs = inputs
        .iter()
        .map(|input| {
            let (source, receipt_relation) = match &input.source {
                Source::Run => ("current_run", None),
                Source::Native if mapped => ("mapped_import", None),
                Source::Native => ("unbound_import", None),
                Source::Receipt(origin) | Source::Reused(origin) => {
                    let source = match origin {
                        Origin::Explicit => "explicit_receipt",
                        Origin::Automatic => "automatic_receipt",
                    };
                    let relation = match input.source {
                        Source::Receipt(_) => "same_commit",
                        _ if has_reference => "other_commit",
                        _ => "unknown",
                    };
                    (source, Some(relation))
                }
            };
            let counts = tally(input.results.iter());
            total.passed += counts.passed;
            total.failed += counts.failed;
            total.skipped += counts.skipped;
            ReportInput {
                check_id: input.check.clone(),
                raw_sha256: input.raw_sha256.clone(),
                source,
                receipt_relation,
                counts,
            }
        })
        .collect();
    report.counts = (!inputs.is_empty()).then_some(total);
    if report.verdict == Verdict::Pass {
        let failed = report.inputs.iter().filter(|row| row.counts.failed > 0);
        for check in failed.map(|row| &row.check_id).collect::<BTreeSet<_>>() {
            report.notices.push(Notice {
                code: "unlisted_failed_case",
                subject: check.clone(),
            });
        }
    }
}

/// Counts shared by report summaries and receipt readers and writers.
pub fn tally<'a>(results: impl Iterator<Item = &'a CaseResult>) -> Counts {
    let mut counts = Counts::default();
    for result in results {
        match result.outcome {
            Outcome::Pass => counts.passed += 1,
            Outcome::Fail => counts.failed += 1,
            Outcome::Skip | Outcome::Error => counts.skipped += 1,
        }
    }
    counts
}

/// The obligation `id` over the check-list `entries` of a surface (EVID-02): each
/// `<check>:<case>` entry and each `required_ids` case of a check it names reported once and
/// passed, each case of a bare `<check>` passed. It cites every input of those checks.
pub(crate) fn obligation(
    id: String,
    project: &Project,
    entries: &[String],
    evidence: &Evidence,
) -> Obligation {
    let inputs = &evidence.inputs;
    // Each check named, to the cases it is owed, `None` for all of them (a bare entry).
    let mut named: BTreeMap<&str, BTreeSet<Option<&str>>> = BTreeMap::new();
    for entry in entries {
        let (name, case) = entry.split_once(':').unzip();
        let check = name.unwrap_or(entry);
        let required = &project.checks[check].required_ids;
        let cases = named.entry(check).or_default();
        cases.insert(case);
        cases.extend(required.iter().flatten().map(|id| Some(id.as_str())));
    }
    // Reverse makes min() on case problems and first() on sorted gaps pick the worst verdict.
    // Gaps with the same verdict are ordered by ID, then code.
    let mut gaps = BTreeSet::new();
    let (mut witnesses, mut overlap) = (BTreeSet::new(), BTreeSet::new());
    let mut coverage = evidence.coverage.then(Vec::new);
    for (check, cases) in &named {
        let matching = inputs
            .iter()
            .enumerate()
            .filter(|(_, input)| input.check == *check);
        let fresh = matching
            .clone()
            .find(|(_, input)| input.source == Source::Run);
        let absent = matching.clone().next().is_none();
        let missing_run = evidence.runs.contains(check) && fresh.is_none();
        let results = matching.flat_map(|(i, input)| input.results.iter().map(move |r| (i, r)));
        for &case in cases {
            let entry = || label(check, case.unwrap_or_default());
            let mut problems = Vec::new();
            let mut missing = |code| problems.push((Reverse(Verdict::Incomplete), code));
            if absent || missing_run {
                missing("no_evidence");
            }
            if let Some(case) = case {
                // An entry E names each case equal to E or ending in ::E (EVID-03).
                let suffix = format!("::{case}");
                let found: Vec<_> = results
                    .clone()
                    .filter(|(_, r)| r.id == case || r.id.ends_with(&suffix))
                    .collect();
                let absent_from_run =
                    fresh.is_some_and(|(index, _)| !found.iter().any(|(i, _)| *i == index));
                if !absent && (found.is_empty() || absent_from_run) {
                    missing("missing_required_id");
                }
                problems.extend(judge_case(check, &found, &mut witnesses, &mut overlap));
                if let Some(rows) = &mut coverage {
                    let matches = by_input(&found)
                        .map(|group| CaseMatch {
                            input_index: group[0].0,
                            outcome: (group.len() == 1).then(|| group[0].1.outcome.clone()),
                        })
                        .collect();
                    rows.push(CaseCoverage {
                        id: format!("{check}:{case}"),
                        verdict: problems
                            .iter()
                            .min()
                            .map_or(Verdict::Pass, |(Reverse(worst), _)| worst.clone()),
                        matches,
                    });
                }
            } else if !absent {
                // A bare entry is owed each case that its inputs report, by its full ID.
                let mut ids: BTreeMap<_, Vec<_>> = BTreeMap::new();
                for (i, result) in results.clone() {
                    ids.entry(&result.id).or_default().push((i, result));
                }
                if ids.is_empty() || fresh.is_some_and(|(_, input)| input.results.is_empty()) {
                    missing("no_cases");
                }
                for (id, found) in ids {
                    let judged = judge_case(check, &found, &mut witnesses, &mut overlap);
                    gaps.extend(judged.map(|(verdict, code)| (verdict, label(check, id), code)));
                }
            }
            gaps.extend(
                problems
                    .into_iter()
                    .map(|(verdict, code)| (verdict, entry(), code)),
            );
        }
    }
    let input_indices = inputs
        .iter()
        .enumerate()
        .filter_map(|(i, input)| named.contains_key(input.check.as_str()).then_some(i))
        .collect();
    let verdict = gaps
        .first()
        .map_or(Verdict::Pass, |(Reverse(worst), _, _)| worst.clone());
    Obligation {
        id,
        verdict,
        input_indices,
        cases: coverage,
        witness_input_indices: witnesses.into_iter().collect(),
        missing: gaps
            .into_iter()
            .map(|(Reverse(verdict), id, code)| Gap { verdict, code, id })
            .collect(),
        witnesses: Vec::new(),
        overlap: overlap.into_iter().collect(),
    }
}

type Match<'a> = (usize, &'a CaseResult);

fn by_input<'a>(found: &'a [Match<'a>]) -> impl Iterator<Item = &'a [Match<'a>]> + Clone {
    found.chunk_by(|a, b| a.0 == b.0)
}

/// Matches arrive in input order. An ambiguous group cannot witness a conflict or
/// hide one between the remaining inputs.
fn judge_case(
    check: &str,
    found: &[(usize, &CaseResult)],
    witnesses: &mut BTreeSet<usize>,
    overlap: &mut BTreeSet<String>,
) -> impl Iterator<Item = (Reverse<Verdict>, &'static str)> {
    let groups = by_input(found);
    let ambiguous = groups.clone().any(|group| group.len() > 1);
    let unique = groups.filter(|group| group.len() == 1).flatten();
    let mut outcomes = unique.clone().map(|(_, result)| due(&result.outcome));
    let first = outcomes.next().flatten();
    let gap = if outcomes.any(|outcome| outcome != first) {
        for &(i, result) in unique {
            witnesses.insert(i);
            overlap.insert(label(check, &result.id));
        }
        Some((Reverse(Verdict::Conflict), "contradictory_evidence"))
    } else {
        first
    };
    let ambiguity = ambiguous.then_some((Reverse(Verdict::Incomplete), "ambiguous_locator"));
    gap.into_iter().chain(ambiguity)
}

/// What a case's outcome owes: nothing for a pass, `failed_case` for a failure, else
/// `not_executed`.
fn due(outcome: &Outcome) -> Option<(Reverse<Verdict>, &'static str)> {
    match outcome {
        Outcome::Pass => None,
        Outcome::Fail => Some((Reverse(Verdict::Violation), "failed_case")),
        Outcome::Skip | Outcome::Error => Some((Reverse(Verdict::Incomplete), "not_executed")),
    }
}

/// A case of a check as gaps and overlaps name it: `<check>:<case>`, or the bare check for
/// the empty ID of a `cratelens-v2` output.
fn label(check: &str, case: &str) -> String {
    match case {
        "" => check.to_owned(),
        _ => format!("{check}:{case}"),
    }
}

pub fn hex(text: &str, width: usize) -> bool {
    text.len() == width
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Only policy-declared case components are public. Represent everything else by stable
/// digests, keeping the separators used by suffix locators. An old receipt becomes readable
/// when a previously opaque component is later declared.
pub fn case_ids(head: &Root) -> impl Fn(&str, &mut [CaseResult], bool) {
    let opaque = |part: &str| format!("#{}", sha256_hex(part.as_bytes()));
    let mut public = BTreeMap::new();
    let lists = head
        .invariants
        .iter()
        .flat_map(|i| i.record.surface_checks.values());
    let requirements = head
        .requirements()
        .flat_map(|r| r.positive_checks.values().chain(r.negative_checks.values()));
    let named = lists
        .chain(requirements)
        .flatten()
        .filter_map(|s| s.split_once(':'));
    let required = head.project.record.checks.iter().flat_map(|(name, check)| {
        check
            .required_ids
            .iter()
            .flatten()
            .map(|id| (name.as_str(), id.as_str()))
    });
    for (name, id) in named.chain(required) {
        let table = public.entry(name).or_insert_with(BTreeMap::new);
        for part in id.split("::") {
            table.insert(opaque(part), part);
        }
    }
    move |check, cases, stored| {
        let table = public.get(check);
        for case in cases {
            let encode = |part: &str| {
                if part.is_empty() {
                    return String::new();
                }
                let known = stored && part.strip_prefix('#').is_some_and(|h| hex(h, 64));
                let key = if known { part.to_owned() } else { opaque(part) };
                table
                    .and_then(|parts| parts.get(&key))
                    .map_or(key, |id| id.to_string())
            };
            case.id = case
                .id
                .split("::")
                .map(encode)
                .collect::<Vec<_>>()
                .join("::");
        }
    }
}
