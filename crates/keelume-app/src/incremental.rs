//! Release benchmark observations for Planning and Attempt checkpoint restoration.
use crate::error::AppError;
use keelume_engine::attempt::replay::{
    AttemptEventCoordinate, AttemptRawReadBasis, AttemptRawReadRestore, AttemptReplayV1,
    AttemptSourceCut, AttemptSummaryInput,
};
use keelume_engine::planning::draft::{
    PlanningCurrentRestore, PlanningPublicationBasis, PlanningReplayV1, PlanningRevisionSummary,
    PlanningSourceCut,
};
use keelume_model::{
    ObjectRef, ProjectId, Sha256Digest, WorkPackageId, canonical::CanonicalPayload,
};
use keelume_store::{
    Store,
    history_index::{HistoryKey, PlanningRevisionKey, SummaryCut},
    read::CurrentGenerationCandidate,
};
use sha2::{Digest, Sha256};

thread_local! {
    static RESTORE_COSTS: std::cell::RefCell<Option<Vec<RestoreCost>>> = const { std::cell::RefCell::new(None) };
}

// Opt-in App test observations, never Engine authority or production tracing.
// Rows are supplied container sizes, not visits/hashes; bytes are existing
// canonical payloads, not serialized-again estimates or physical I/O.
#[derive(Clone, serde::Serialize)]
pub(crate) struct RestoreCost {
    boundary: &'static str,
    input_rows: usize,
    payload_bytes: usize,
    changed_owner_delta_bytes: Option<usize>,
    elapsed_ns: u128,
    completed: bool,
}

pub(crate) struct RestoreCostProbe(std::marker::PhantomData<std::rc::Rc<()>>);

impl RestoreCostProbe {
    pub(crate) fn start() -> Self {
        RESTORE_COSTS.with(|costs| {
            let mut costs = costs.borrow_mut();
            assert!(costs.is_none(), "nested restore cost probe");
            *costs = Some(Vec::new());
        });
        Self(std::marker::PhantomData)
    }

    pub(crate) fn snapshot(&self) -> Vec<RestoreCost> {
        RESTORE_COSTS.with(|costs| costs.borrow().as_ref().expect("active probe").clone())
    }
}

impl Drop for RestoreCostProbe {
    fn drop(&mut self) {
        RESTORE_COSTS.with(|costs| *costs.borrow_mut() = None);
    }
}

struct RestoreTiming {
    started: Option<std::time::Instant>,
    cost: RestoreCost,
}

impl RestoreTiming {
    fn start(boundary: &'static str, input_rows: usize, payload_bytes: usize) -> Self {
        Self {
            started: RESTORE_COSTS
                .with(|costs| costs.borrow().is_some().then(std::time::Instant::now)),
            cost: RestoreCost {
                boundary,
                input_rows,
                payload_bytes,
                changed_owner_delta_bytes: None,
                elapsed_ns: 0,
                completed: false,
            },
        }
    }

    fn finish(mut self) {
        self.cost.completed = true;
    }
}

impl Drop for RestoreTiming {
    fn drop(&mut self) {
        if let Some(started) = self.started {
            self.cost.elapsed_ns = started.elapsed().as_nanos();
            RESTORE_COSTS.with(|costs| {
                if let Some(costs) = costs.borrow_mut().as_mut() {
                    costs.push(self.cost.clone());
                }
            });
        }
    }
}

pub(crate) fn producer() -> Sha256Digest {
    Sha256Digest::new(format!(
        "sha256:{:x}",
        Sha256::digest(
            b"keelume-app/planning-attempt-work_package-spec-finding-evidence-release-current/v19"
        )
    ))
    .expect("fixed SHA256 encoding")
}

fn unavailable() -> AppError {
    AppError::cli(
        "attempt_cache_unavailable",
        "Attempt generation does not match the checked source",
    )
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCurrent {
    schema_version: u64,
    planning: serde_json::Value,
    attempt: serde_json::Value,
    work_package_spec: Option<serde_json::Value>,
    finding: Option<serde_json::Value>,
    evidence: Option<serde_json::Value>,
    release: Option<serde_json::Value>,
}

struct CurrentCheckpoints {
    planning: CanonicalPayload,
    attempt: CanonicalPayload,
    work_package_spec: Option<CanonicalPayload>,
    finding: Option<CanonicalPayload>,
    evidence: Option<CanonicalPayload>,
    release: Option<CanonicalPayload>,
}

fn payload(value: serde_json::Value) -> Result<CanonicalPayload, AppError> {
    CanonicalPayload::new(
        keelume_model::canonicalize_json_value_v1(&value).map_err(|_| unavailable())?,
    )
    .map_err(|_| unavailable())
}

fn encode_current(
    planning: &CanonicalPayload,
    attempt: &CanonicalPayload,
    work_package_spec: Option<&CanonicalPayload>,
    finding: Option<&CanonicalPayload>,
    evidence: Option<&CanonicalPayload>,
    release: Option<&CanonicalPayload>,
) -> Result<CanonicalPayload, AppError> {
    payload(
        serde_json::json!({"schema_version":5,"planning":planning.value(),"attempt":attempt.value(),
            "work_package_spec":work_package_spec.map(CanonicalPayload::value),
            "finding":finding.map(CanonicalPayload::value),
            "evidence":evidence.map(CanonicalPayload::value),
            "release":release.map(CanonicalPayload::value)}),
    )
}

fn decode_current(current: &CanonicalPayload) -> Result<CurrentCheckpoints, AppError> {
    let wire: WireCurrent =
        serde_json::from_slice(current.as_bytes()).map_err(|_| unavailable())?;
    if wire.schema_version != 5 {
        return Err(unavailable());
    }
    let checkpoints = CurrentCheckpoints {
        planning: payload(wire.planning)?,
        attempt: payload(wire.attempt)?,
        work_package_spec: wire.work_package_spec.map(payload).transpose()?,
        finding: wire.finding.map(payload).transpose()?,
        evidence: wire.evidence.map(payload).transpose()?,
        release: wire.release.map(payload).transpose()?,
    };
    if encode_current(
        &checkpoints.planning,
        &checkpoints.attempt,
        checkpoints.work_package_spec.as_ref(),
        checkpoints.finding.as_ref(),
        checkpoints.evidence.as_ref(),
        checkpoints.release.as_ref(),
    )?
    .as_bytes()
        != current.as_bytes()
    {
        return Err(unavailable());
    }
    Ok(checkpoints)
}

fn planning_key(row: &PlanningRevisionSummary) -> PlanningRevisionKey {
    match row {
        PlanningRevisionSummary::Plan(row) => PlanningRevisionKey::Plan {
            plan_id: row.reference.plan_id.clone(),
            revision: row.reference.revision,
        },
        PlanningRevisionSummary::Survey(row) => PlanningRevisionKey::Survey {
            survey_id: row.reference.survey_id.clone(),
            revision: row.reference.revision,
        },
    }
}

pub(crate) fn restore_planning_generation(
    store: &Store,
    generation: &CurrentGenerationCandidate,
    project: &ProjectId,
) -> Result<PlanningPublicationBasis, AppError> {
    // A normal Planning writer stores its small current checkpoint in its delta.
    // Select the last actual owner event, never the last decodable payload. Every
    // owner action in the bounded journal must belong to the closed action set.
    let mut last = None;
    for (index, delta) in generation.deltas().iter().enumerate() {
        if delta
            .event()
            .action
            .as_str()
            .starts_with("keelume.planning.")
        {
            if !PlanningReplayV1::owns_action(delta.event().action.as_str()) {
                return Err(unavailable());
            }
            last = Some((index, delta));
        }
    }
    let (payload, cut, suffix_start) = match last {
        Some((index, delta)) => (
            delta.delta().clone(),
            PlanningSourceCut {
                sequence: delta.event().sequence,
                event_digest: Some(delta.event().event_digest.clone()),
            },
            index + 1,
        ),
        None => (
            decode_current(generation.checkpoint().current())?.planning,
            PlanningSourceCut {
                sequence: generation.checkpoint().head().sequence(),
                event_digest: generation.checkpoint().head().event_digest().cloned(),
            },
            0,
        ),
    };
    let rows = store.generation_planning_summary_rows(generation, SummaryCut::Latest)?;
    if rows.as_of_sequence() != generation.head().sequence() {
        return Err(unavailable());
    }
    let (plans, surveys) = decode_planning_rows(&rows, cut.sequence)?;
    let timing = RestoreTiming::start(
        "planning.prepare",
        plans.len() + surveys.len(),
        payload.as_bytes().len(),
    );
    let restore = PlanningCurrentRestore::prepare(project, &cut, &payload, &plans, &surveys)?;
    timing.finish();
    match (restore.anchor(), rows.rows().last_event.as_ref()) {
        (None, None) => {}
        (Some(expected), Some(actual))
            if expected.sequence() == actual.sequence
                && expected.event_digest() == &actual.event_digest
                && expected.operation_id() == &actual.operation_id => {}
        _ => return Err(unavailable()),
    }
    if let Some((_, delta)) = last {
        let event = delta.event();
        let Some(anchor) = restore.anchor() else {
            return Err(unavailable());
        };
        if anchor.sequence() != event.sequence
            || anchor.event_digest() != &event.event_digest
            || anchor.operation_id() != &event.operation_id
        {
            return Err(unavailable());
        }
    }
    let event = store.generation_planning_anchor(generation, &rows)?;
    let artifact = event
        .as_ref()
        .map(PlanningReplayV1::event_artifact_reference)
        .transpose()?
        .flatten()
        .map(|reference| store.read_artifact(reference))
        .transpose()?;
    let timing = RestoreTiming::start(
        "planning.finish",
        event.iter().count(),
        event
            .as_ref()
            .map_or(0, |event| event.payload.as_bytes().len()),
    );
    let mut current = restore.finish_publication(event.as_ref(), artifact.as_ref())?;
    timing.finish();
    for delta in &generation.deltas()[suffix_start..] {
        if !current.advance_unrelated(delta.event())? {
            return Err(unavailable());
        }
    }
    if current.source().sequence != generation.head().sequence()
        || current.source().event_digest.as_ref() != generation.head().event_digest()
    {
        return Err(unavailable());
    }
    Ok(current)
}

fn decode_planning_rows(
    rows: &keelume_store::read::PlanningSummaryCandidate,
    sequence: u64,
) -> Result<
    (
        Vec<keelume_engine::planning::draft::PlanRevisionRecord>,
        Vec<keelume_engine::planning::draft::SurveyRevisionRecord>,
    ),
    AppError,
> {
    let mut plans = Vec::new();
    let mut surveys = Vec::new();
    for stored in &rows.rows().revisions {
        let row = PlanningRevisionSummary::decode_payload(&stored.payload)?;
        if stored.event_sequence > sequence
            || planning_key(&row) != stored.key
            || row.artifact() != &stored.artifact
        {
            return Err(unavailable());
        }
        match row {
            PlanningRevisionSummary::Plan(row) => plans.push(row),
            PlanningRevisionSummary::Survey(row) => surveys.push(row),
        }
    }

    Ok((plans, surveys))
}

fn attempt_summary_inputs(
    tips: &keelume_store::read::AttemptSummaryCandidate,
) -> impl Iterator<Item = AttemptSummaryInput<'_>> {
    tips.tips().iter().map(|row| AttemptSummaryInput {
        attempt_id: row.attempt_id(),
        event_sequence: row.event_sequence(),
        event_digest: row.event_digest(),
        payload: row.payload(),
    })
}

struct AttemptGenerationInputs {
    checkpoint: CanonicalPayload,
    cut: AttemptSourceCut,
    tips: keelume_store::read::AttemptSummaryCandidate,
    suffix_start: usize,
    journal_anchor: bool,
}

impl AttemptGenerationInputs {
    fn summaries(&self) -> impl Iterator<Item = AttemptSummaryInput<'_>> {
        attempt_summary_inputs(&self.tips)
    }

    fn check_anchor(&self, anchor: Option<&AttemptEventCoordinate>) -> Result<(), AppError> {
        if self.journal_anchor
            && anchor.is_none_or(|anchor| {
                anchor.sequence() != self.cut.sequence
                    || Some(anchor.event_digest()) != self.cut.event_digest.as_ref()
            })
        {
            return Err(unavailable());
        }
        Ok(())
    }
}

fn attempt_generation_inputs(
    store: &Store,
    generation: &CurrentGenerationCandidate,
) -> Result<AttemptGenerationInputs, AppError> {
    // Latest owner snapshot avoids asking a record-specific reducer to handle
    // every work_package in the journal. It is not a historical policy replay.
    let mut last = None;
    for (index, delta) in generation.deltas().iter().enumerate() {
        if delta
            .event()
            .action
            .as_str()
            .starts_with("keelume.attempt.")
        {
            if !AttemptReplayV1::owns_action(delta.event().action.as_str()) {
                return Err(unavailable());
            }
            last = Some((index, delta));
        }
    }
    let (checkpoint, cut, suffix_start) = match last {
        Some((index, delta)) => (
            delta.delta().clone(),
            AttemptSourceCut {
                sequence: delta.event().sequence,
                event_digest: Some(delta.event().event_digest.clone()),
            },
            index + 1,
        ),
        None => (
            decode_current(generation.checkpoint().current())?.attempt,
            AttemptSourceCut {
                sequence: generation.checkpoint().head().sequence(),
                event_digest: generation.checkpoint().head().event_digest().cloned(),
            },
            0,
        ),
    };
    // No owner event follows the selected cut, so complete head tips also
    // describe that owner cut. Do not request historical buckets just because
    // unrelated events advanced the generation beyond its checkpoint.
    let tips = store.generation_attempt_summary_tips(generation, SummaryCut::Latest)?;
    if tips.as_of_sequence() != generation.head().sequence()
        || tips
            .tips()
            .iter()
            .any(|row| row.event_sequence() > cut.sequence)
    {
        return Err(unavailable());
    }
    Ok(AttemptGenerationInputs {
        checkpoint,
        cut,
        tips,
        suffix_start,
        journal_anchor: last.is_some(),
    })
}

pub(crate) fn restore_attempt_generation(
    store: &Store,
    generation: &CurrentGenerationCandidate,
    project: &ProjectId,
    work_package: Option<&WorkPackageId>,
) -> Result<Option<AttemptRawReadBasis>, AppError> {
    let inputs = attempt_generation_inputs(store, generation)?;
    let timing = RestoreTiming::start(
        "attempt.raw.prepare",
        inputs.tips.tips().len(),
        inputs.checkpoint.as_bytes().len(),
    );
    let restore = AttemptRawReadRestore::prepare(
        project,
        &inputs.cut,
        &inputs.checkpoint,
        inputs.summaries(),
        work_package,
    )?;
    timing.finish();
    inputs.check_anchor(restore.anchor())?;
    let anchor = restore
        .anchor()
        .map(|coordinate| lookup(store, generation, coordinate))
        .transpose()?;
    // Do not read the same potentially large record twice.
    let same = restore.anchor() == restore.requested();
    let requested = if same {
        None
    } else {
        restore
            .requested()
            .map(|coordinate| lookup(store, generation, coordinate))
            .transpose()?
    };
    let timing = RestoreTiming::start(
        "attempt.raw.finish",
        anchor.iter().count() + requested.iter().count(),
        anchor
            .as_ref()
            .map_or(0, |event| event.payload.as_bytes().len())
            + requested
                .as_ref()
                .map_or(0, |event| event.payload.as_bytes().len()),
    );
    let mut current = restore.finish(
        anchor.as_ref(),
        if same {
            anchor.as_ref()
        } else {
            requested.as_ref()
        },
    )?;
    timing.finish();
    for delta in &generation.deltas()[inputs.suffix_start..] {
        let Some(next) = current.advance(delta.event())? else {
            return Ok(None);
        };
        current = next;
    }
    if current.source().sequence != generation.head().sequence()
        || current.source().event_digest.as_ref() != generation.head().event_digest()
    {
        return Err(unavailable());
    }
    Ok(Some(current))
}

fn lookup(
    store: &Store,
    generation: &CurrentGenerationCandidate,
    coordinate: &AttemptEventCoordinate,
) -> Result<keelume_model::event::StoredEvent, AppError> {
    let mut events = store.generation_history_events(
        generation,
        HistoryKey::Subject(&ObjectRef::Attempt {
            attempt_id: coordinate.attempt_id().clone(),
        }),
        coordinate.sequence() - 1,
        1,
    )?;
    if events.len() != 1 {
        return Err(unavailable());
    }
    Ok(events.remove(0))
}
