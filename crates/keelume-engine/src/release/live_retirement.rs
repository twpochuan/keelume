//! Required originals for the retained Release current chain. Retirement may
//! remove unrelated content only after the caller protects this exact closure.
//! No Release record pruning or replacement authority is defined here.
use super::{ReleaseErrorV1 as Error, live::invalid, live_wire as wire};
use keelume_model::canonical::ContentRefV1;
use keelume_model::current::OwnerState;
use std::collections::BTreeMap;

pub(super) fn owner_content_references(state: &OwnerState) -> Result<Vec<ContentRefV1>, Error> {
    let base = wire::base(state)?;
    let mut references = BTreeMap::new();
    for record in wire::array(&base["records"])? {
        for reference in wire::record_references(record)? {
            if references
                .insert(reference.digest().clone(), reference.clone())
                .is_some_and(|old| old != reference)
            {
                return Err(invalid(
                    "Release base repeats conflicting content descriptors",
                ));
            }
        }
    }
    Ok(references.into_values().collect())
}
