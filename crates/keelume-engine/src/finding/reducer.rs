use keelume_model::{FindingState, validate_finding_transition};

use super::{FindingErrorCodeV1, FindingErrorV1, FindingObjectKeyV1, FindingRecordV1, roots};

pub(crate) fn transition(
    record: &mut FindingRecordV1,
    next: FindingState,
) -> Result<(), FindingErrorV1> {
    validate_finding_transition(record.state, next).map_err(|_| {
        FindingErrorV1::local(
            FindingErrorCodeV1::IllegalTransition,
            Some(FindingObjectKeyV1::Finding {
                finding_id: Some(record.finding_id.clone()),
            }),
        )
    })?;
    record.state = next;
    record.record_root = roots::record_root(record)?;
    Ok(())
}
