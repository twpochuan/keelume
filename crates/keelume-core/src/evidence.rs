//! Evidence for check-list entries: which inputs count (EVID-01), which cases an entry names
//! (EVID-03) and what each entry of an obligation is owed (EVID-02).

use crate::root::Root;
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

/// What the caller gathered for a judgment besides the head side's stored receipts.
pub struct Evidence {
    /// Native outputs, given as `--evidence CHECK=PATH` or left by runs.
    pub inputs: Vec<Input>,
    /// Receipts given as `--evidence receipt=PATH`.
    pub receipts: Vec<Receipt>,
    /// Check to eligible stored receipt ID. An empty ID excludes all, an absent key allows all.
    pub selected: BTreeMap<String, String>,
    /// The host of this judgment.
    pub env: ExecutionEnv,
    /// The head's commit: the `--head` one, else the checked-out `HEAD`, if any.
    pub commit: Option<String>,
}

/// The inputs that count (EVID-01): the native ones, and each receipt, stored on the head side
/// or given, of the judged tree, a declared check's current digest and this host. Inputs of a
/// check with equal `raw_sha256` and results count once, as one of the head commit if any is;
/// with other results they all stay, to disagree (EVID-02).
pub fn credited(head: &Root, tree_sha: &str, evidence: Evidence) -> Vec<Input> {
    let mut inputs = evidence.inputs;
    let stored = head.receipts.iter().map(|entry| &entry.record).filter(|r| {
        evidence
            .selected
            .get(&r.check_id)
            .is_none_or(|id| *id == r.id)
    });
    for receipt in stored.chain(&evidence.receipts) {
        let digest = head.check_digests.get(&receipt.check_id);
        if receipt.tree_sha == tree_sha
            && digest == Some(&receipt.check_digest)
            && receipt.execution_env == evidence.env
        {
            inputs.push(Input {
                check: receipt.check_id.clone(),
                raw_sha256: receipt.raw_sha256.clone(),
                results: receipt.results.clone(),
                source: if evidence.commit.as_ref() == Some(&receipt.commit_sha) {
                    Source::Receipt
                } else {
                    Source::Reused
                },
            });
        }
    }
    inputs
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
    inputs: &[Input],
) -> Obligation {
    // Each check named, to the cases it is owed, `None` for all of them (a bare entry).
    let mut named: BTreeMap<&str, BTreeSet<Option<&str>>> = BTreeMap::new();
    for entry in entries {
        let (check, case) = match entry.split_once(':') {
            Some((check, case)) => (check, Some(case)),
            None => (entry.as_str(), None),
        };
        let required = project
            .checks
            .get(check)
            .and_then(|c| c.required_ids.as_ref());
        let cases = named.entry(check).or_default();
        cases.insert(case);
        cases.extend(required.into_iter().flatten().map(|id| Some(id.as_str())));
    }
    // Each gap as its verdict, `id` and code: worst verdict first, then by `id` and code.
    let mut gaps = BTreeSet::new();
    let (mut witnesses, mut overlap) = (BTreeSet::new(), BTreeSet::new());
    for (check, cases) in &named {
        let matching = inputs
            .iter()
            .enumerate()
            .filter(|(_, input)| input.check == *check);
        let no_evidence = matching.clone().next().is_none();
        let fresh = matching
            .clone()
            .find(|(_, input)| input.source == Source::Run);
        let results = matching.flat_map(|(i, input)| input.results.iter().map(move |r| (i, r)));
        for &case in cases {
            let entry = case.map_or(check.to_string(), |case| label(check, case));
            if no_evidence {
                gaps.insert((Reverse(Verdict::Incomplete), entry, "no_evidence"));
                continue;
            }
            let Some(case) = case else {
                // A bare entry is owed each case that its inputs report, by its full ID.
                let mut ids: BTreeMap<_, Vec<_>> = BTreeMap::new();
                for (i, result) in results.clone() {
                    ids.entry(&result.id).or_default().push((i, result));
                }
                if ids.is_empty() || fresh.is_some_and(|(_, input)| input.results.is_empty()) {
                    gaps.insert((Reverse(Verdict::Incomplete), entry, "no_cases"));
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
            if fresh.is_some_and(|(index, _)| !found.iter().any(|(i, _)| *i == index)) {
                gaps.insert((
                    Reverse(Verdict::Incomplete),
                    entry.clone(),
                    "missing_required_id",
                ));
            }
            let judged = judge_case(check, inputs, &found, &mut witnesses, &mut overlap);
            gaps.extend(judged.map(|(verdict, code)| (verdict, entry, code)));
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
            .map(|(_, id, code)| Gap { code, id })
            .collect(),
        witnesses: witnesses.into_iter().collect(),
        overlap: overlap.into_iter().collect(),
    }
}

/// Matches arrive in input order, so two adjacent matches from one input are ambiguous.
/// Disagreeing inputs join the witnesses and their case IDs join the overlap.
fn judge_case(
    check: &str,
    inputs: &[Input],
    found: &[(usize, &CaseResult)],
    witnesses: &mut BTreeSet<String>,
    overlap: &mut BTreeSet<String>,
) -> Option<(Reverse<Verdict>, &'static str)> {
    let incomplete = Reverse(Verdict::Incomplete);
    let Some((_, first)) = found.first() else {
        return Some((incomplete, "missing_required_id"));
    };
    if found.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Some((incomplete, "ambiguous_locator"));
    }
    let owed = due(&first.outcome);
    if found.iter().any(|(_, result)| due(&result.outcome) != owed) {
        for &(i, result) in found {
            witnesses.insert(inputs[i].raw_sha256.clone());
            overlap.insert(label(check, &result.id));
        }
        return Some((Reverse(Verdict::Conflict), "contradictory_evidence"));
    }
    owed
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
