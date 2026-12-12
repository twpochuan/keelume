//! Evidence for check-list entries: which inputs count (EVID-01), which cases an entry names
//! (EVID-03) and what each entry of an obligation is owed (EVID-02).

use crate::{digest::sha256_hex, root::Root};
use keelume_model::records::{CaseResult, Counts, ExecutionEnv, Outcome, Project, Receipt};
use keelume_model::report::{Gap, Obligation, Verdict};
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
    Receipt,
    Reused,
}

/// A selected run needs its own evidence even if it yielded nothing (RUN-03).
#[derive(Default)]
pub struct Evidence<'a> {
    pub runs: BTreeSet<&'a str>,
    pub inputs: Vec<Input>,
}

/// A supplied or selected receipt only credits the same tree, check definition and host.
pub fn credited(
    receipt: &Receipt,
    head: &Root,
    tree: &str,
    env: &ExecutionEnv,
    commit: Option<&str>,
) -> Option<Input> {
    if receipt.tree_sha != tree
        || receipt.execution_env != *env
        || head.check_digests.get(&receipt.check_id) != Some(&receipt.check_digest)
    {
        return None;
    }
    let source = if commit == Some(&receipt.commit_sha) {
        Source::Receipt
    } else {
        Source::Reused
    };
    Some(Input {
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

/// The cases of all `inputs` by outcome, `None` without an input.
pub fn counts(inputs: &[Input]) -> Option<Counts> {
    (!inputs.is_empty()).then(|| tally(inputs.iter().flat_map(|input| &input.results)))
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
    // Each gap as its verdict, `id` and code: worst verdict first, then by `id` and code.
    let mut gaps = BTreeSet::new();
    let (mut witnesses, mut overlap) = (BTreeSet::new(), BTreeSet::new());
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
            let mut missing = |code| {
                gaps.insert((Reverse(Verdict::Incomplete), entry(), code));
            };
            if absent || missing_run {
                missing("no_evidence");
                if absent {
                    continue;
                }
            }
            let Some(case) = case else {
                // A bare entry is owed each case that its inputs report, by its full ID.
                let mut ids: BTreeMap<_, Vec<_>> = BTreeMap::new();
                for (i, result) in results.clone() {
                    ids.entry(&result.id).or_default().push((i, result));
                }
                if ids.is_empty() || fresh.is_some_and(|(_, input)| input.results.is_empty()) {
                    missing("no_cases");
                }
                for (id, found) in ids {
                    let judged = judge_case(check, inputs, &found, &mut witnesses, &mut overlap);
                    gaps.extend(judged.map(|(verdict, code)| (verdict, label(check, id), code)));
                }
                continue;
            };
            // An entry `E` names each case whose ID is `E` or ends in `::E` (EVID-03).
            let suffix = format!("::{case}");
            let found: Vec<_> = results
                .clone()
                .filter(|(_, r)| r.id == case || r.id.ends_with(&suffix))
                .collect();
            let absent_from_run =
                fresh.is_some_and(|(index, _)| !found.iter().any(|(i, _)| *i == index));
            if found.is_empty() || absent_from_run {
                missing("missing_required_id");
            }
            let judged = judge_case(check, inputs, &found, &mut witnesses, &mut overlap);
            gaps.extend(judged.map(|(verdict, code)| (verdict, entry(), code)));
        }
    }
    let cited: Vec<&Input> = inputs
        .iter()
        .filter(|input| named.contains_key(input.check.as_str()))
        .collect();
    let evidence_method = match () {
        _ if cited.is_empty() => "none",
        _ if cited.iter().all(|input| input.source == Source::Reused) => "reused",
        _ => "direct",
    };
    let evidence: BTreeSet<&String> = cited.iter().map(|input| &input.raw_sha256).collect();
    let verdict = gaps.first().map_or(Verdict::Pass, |gap| gap.0.0.clone());
    Obligation {
        id,
        verdict,
        evidence_method,
        evidence: evidence.into_iter().cloned().collect(),
        missing: gaps
            .into_iter()
            .map(|(Reverse(verdict), id, code)| Gap { verdict, code, id })
            .collect(),
        witnesses: witnesses.into_iter().collect(),
        overlap: overlap.into_iter().collect(),
    }
}

/// Matches arrive in input order. An ambiguous group cannot witness a conflict or
/// hide one between the remaining inputs.
fn judge_case(
    check: &str,
    inputs: &[Input],
    found: &[(usize, &CaseResult)],
    witnesses: &mut BTreeSet<String>,
    overlap: &mut BTreeSet<String>,
) -> impl Iterator<Item = (Reverse<Verdict>, &'static str)> {
    let groups = found.chunk_by(|a, b| a.0 == b.0);
    let ambiguous = groups.clone().any(|group| group.len() > 1);
    let unique = groups.filter(|group| group.len() == 1).flatten();
    let mut outcomes = unique.clone().map(|(_, result)| due(&result.outcome));
    let first = outcomes.next().flatten();
    let gap = if outcomes.any(|outcome| outcome != first) {
        for &(i, result) in unique {
            witnesses.insert(inputs[i].raw_sha256.clone());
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
