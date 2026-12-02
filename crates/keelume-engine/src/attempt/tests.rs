//! Pure collection policy witnesses; no approved source or completed Start fixture.
use super::roots;
use keelume_model::{AttemptId, Sha256Digest, WorkPackageId};
#[path = "tests/pure_start_support.rs"]
mod pure_start_support;
#[test]
fn pure_collection_retains_terminal_records_and_reservations() {
    let state = pure_start_support::started_state();
    let current = state.records.values().next().unwrap();
    assert_collection_consequences(current);
}

fn assert_collection_consequences(current: &super::AttemptRecordV1) {
    use keelume_model::AttemptState;
    use std::collections::BTreeMap;
    let mut other = current.clone();
    other.attempt.id = AttemptId::new("OTHER-ACTIVE").unwrap();
    other.attempt.work_package_spec.work_package_id = WorkPackageId::new("OTHER-TASK").unwrap();
    other.record_root = roots::record_root(&other).unwrap();
    let records = BTreeMap::from([
        (current.attempt.id.clone(), current.clone()),
        (other.attempt.id.clone(), other.clone()),
    ]);
    let reservations = BTreeMap::from([
        (
            current.attempt.work_package_spec.work_package_id.clone(),
            current.attempt.id.clone(),
        ),
        (
            other.attempt.work_package_spec.work_package_id.clone(),
            other.attempt.id.clone(),
        ),
    ]);
    let original_roots = records
        .iter()
        .map(|(id, r)| (id.clone(), r.record_root.clone()))
        .collect::<BTreeMap<_, _>>();
    // Independent original canonical preimage, not another call to the helper.
    let canonical_root = |map: &BTreeMap<WorkPackageId, AttemptId>,
                          rows: &BTreeMap<AttemptId, Sha256Digest>| {
        roots::digest(&serde_json::json!({
            "algorithm": "keelume-attempt-state-root-v1",
            "project_id": current.attempt.project_id,
            "current_by_work_package": map,
            "record_roots": rows,
        }))
        .unwrap()
    };
    let prior_root = canonical_root(&reservations, &original_roots);
    for (state, reserved) in [
        (AttemptState::InProgress, true),
        (AttemptState::ReviewPending, true),
        (AttemptState::ChangesRequested, true),
        (AttemptState::Accepted, false),
        (AttemptState::Aborted, false),
    ] {
        let mut next = current.clone();
        next.attempt.state = state;
        next.record_root = roots::record_root(&next).unwrap();
        let (actual_map, actual_root) = super::reducer::replacement_summary(
            &current.attempt.project_id,
            &reservations,
            &prior_root,
            original_roots.iter(),
            current,
            &next,
        )
        .unwrap();
        let mut expected_map = reservations.clone();
        if !reserved {
            expected_map.remove(&current.attempt.work_package_spec.work_package_id);
        }
        let mut expected_records = records.clone();
        expected_records.insert(current.attempt.id.clone(), next.clone());
        let expected_roots = expected_records
            .iter()
            .map(|(id, r)| (id.clone(), r.record_root.clone()))
            .collect();
        assert_eq!(actual_map, expected_map, "{state:?}");
        assert_eq!(actual_root, canonical_root(&expected_map, &expected_roots));
        assert_eq!(expected_records[&other.attempt.id], other);
        assert_eq!(expected_records[&current.attempt.id], next);
        assert_eq!(expected_records.len(), 2, "terminal records are retained");
        assert_eq!(reservations.len(), 2, "prior collection remains immutable");
    }
}

fn digest(value: &str) -> Sha256Digest {
    Sha256Digest::new(value).unwrap()
}
