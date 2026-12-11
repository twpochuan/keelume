//! Evidence for check-list entries: which inputs count (EVID-01), which cases an entry names
//! (EVID-03) and what each entry of an obligation is owed (EVID-02).

use crate::root::Root;
use keelume_model::records::{CaseResult, Counts, ExecutionEnv, Outcome, Project, Receipt};
use keelume_model::report::{Gap, Obligation, Verdict};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// The cases of one output of a check: native output, or the results a receipt keeps.
#[derive(Clone)]
pub struct Input {
    pub check: String,
    pub raw_sha256: String,
    pub results: Vec<CaseResult>,
    /// Whether it is a receipt of another commit than the head's.
    pub reused: bool,
}

/// What the caller gathered for a judgment besides the head side's stored receipts.
#[derive(Clone)]
pub struct Evidence {
    /// Native outputs, given as `--evidence CHECK=PATH` or left by runs.
    pub inputs: Vec<Input>,
    /// Receipts given as `--evidence receipt=PATH`.
    pub receipts: Vec<Receipt>,
    /// The host of this judgment.
    pub env: ExecutionEnv,
    /// The head's commit: the `--head` one, else the checked-out `HEAD`, if any.
    pub commit: Option<String>,
    /// Each RUN-02 code of a run that credits nothing, with its check.
    pub run_codes: Vec<(String, &'static str)>,
}

/// The inputs that count (EVID-01): the native ones, and each receipt, stored on the head side
/// or given, of the judged tree, a declared check's current digest and this host. Inputs of a
/// check with equal `raw_sha256` and results count once, as one of the head commit if any is;
/// with other results they all stay, to disagree (EVID-02).
pub(crate) fn credited(head: &Root, tree_sha: &str, evidence: Evidence) -> Vec<Input> {
    let mut inputs = evidence.inputs;
    let stored = head.receipts.iter().map(|entry| &entry.record);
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
                reused: evidence.commit.as_ref() != Some(&receipt.commit_sha),
            });
        }
    }
    inputs.sort_by_cached_key(|i| (i.check.clone(), i.raw_sha256.clone(), i.reused));
    inputs.dedup_by(|b, a| {
        a.check == b.check && a.raw_sha256 == b.raw_sha256 && a.results == b.results
    });
    inputs
}

/// The cases of all `inputs` by outcome, `None` without an input.
pub fn counts(inputs: &[Input]) -> Option<Counts> {
    let mut counts = Counts::default();
    for result in inputs.iter().flat_map(|input| &input.results) {
        match result.outcome {
            Outcome::Pass => counts.passed += 1,
            Outcome::Fail => counts.failed += 1,
            Outcome::Skip | Outcome::Error => counts.skipped += 1,
        }
    }
    (!inputs.is_empty()).then_some(counts)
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
        let of: Vec<&Input> = inputs
            .iter()
            .filter(|input| input.check == *check)
            .collect();
        for &case in cases {
            let entry = case.map_or(check.to_string(), |case| label(check, case));
            if of.is_empty() {
                gaps.insert((Reverse(Verdict::Incomplete), entry, "no_evidence"));
                continue;
            }
            let Some(case) = case else {
                // A bare entry is owed each case that its inputs report, by its full ID.
                let ids = of.iter().flat_map(|input| &input.results);
                let ids: BTreeSet<&str> = ids.map(|result| result.id.as_str()).collect();
                if ids.is_empty() {
                    gaps.insert((Reverse(Verdict::Incomplete), entry, "no_cases"));
                }
                for id in ids {
                    let exact = |result: &&CaseResult| result.id == id;
                    let judged = judge_case(check, &of, exact, &mut witnesses, &mut overlap);
                    gaps.extend(judged.map(|(verdict, code)| (verdict, label(check, id), code)));
                }
                continue;
            };
            // An entry `E` names each case whose ID is `E` or ends in `::E` (EVID-03).
            let suffix = format!("::{case}");
            let names = |result: &&CaseResult| result.id == case || result.id.ends_with(&suffix);
            let judged = judge_case(check, &of, names, &mut witnesses, &mut overlap);
            gaps.extend(judged.map(|(verdict, code)| (verdict, entry, code)));
        }
    }
    let cited: Vec<&Input> = inputs
        .iter()
        .filter(|input| named.contains_key(input.check.as_str()))
        .collect();
    let evidence_method = match () {
        _ if cited.is_empty() => "none",
        _ if cited.iter().all(|input| input.reused) => "reused",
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

/// The gap a case is owed by the inputs `of` its check, each with the cases that `names` picks
/// in it, or `None` when it passed in every input that reports it. Inputs that disagree join
/// the `witnesses` by their `raw_sha256`, and the cases they report the `overlap`.
fn judge_case(
    check: &str,
    of: &[&Input],
    names: impl Fn(&&CaseResult) -> bool,
    witnesses: &mut BTreeSet<String>,
    overlap: &mut BTreeSet<String>,
) -> Option<(Reverse<Verdict>, &'static str)> {
    let mut found = Vec::new();
    for input in of {
        let cases: Vec<&CaseResult> = input.results.iter().filter(&names).collect();
        if !cases.is_empty() {
            found.push((input, cases));
        }
    }
    let incomplete = Reverse(Verdict::Incomplete);
    if found.is_empty() {
        return Some((incomplete, "missing_required_id"));
    } else if found.iter().any(|(_, cases)| cases.len() > 1) {
        return Some((incomplete, "ambiguous_locator"));
    }
    let owed: BTreeSet<_> = found
        .iter()
        .map(|(_, cases)| due(&cases[0].outcome))
        .collect();
    if owed.len() > 1 {
        for (input, cases) in found {
            witnesses.insert(input.raw_sha256.clone());
            overlap.insert(label(check, &cases[0].id));
        }
        return Some((Reverse(Verdict::Conflict), "contradictory_evidence"));
    }
    owed.into_iter().next().flatten()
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
