//! Necessary historical predecessor seeds, distinct from completed operations.
//! Only App's real B plan membership binds these immutable facts to a source cut.
use super::{
    AttemptContentV1, AttemptCurrentV2, AttemptRecordLinkV1, AttemptRecordSeedV1, Error, invalid,
    require_supported_profile, value, wire,
};
use keelume_model::Sha256Digest;
use keelume_model::canonical::{CanonicalPayload, ContentRefV1};
use keelume_model::current::{OwnerState, profile::CurrentProfile};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const PLAN_FIELD: &str = "attempt_reconstruction_seeds_v1";
const BUCKETS: usize = 256;
const PAGE_LIMIT: usize = 4 * 1024 * 1024;
const CONTROL_LIMIT: usize = 1024 * 1024;
const ENCODING: &str = "attempt_retirement_seeds_v1";
const PAGE_ENCODING: &str = "attempt_retirement_seed_page_v1";

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptRetirementSeedEntryV1 {
    link: AttemptRecordLinkV1,
    state: ContentRefV1,
}
impl AttemptRetirementSeedEntryV1 {
    pub fn link(&self) -> &AttemptRecordLinkV1 {
        &self.link
    }
    pub fn state_reference(&self) -> &ContentRefV1 {
        &self.state
    }
    pub fn owner_state(&self, content: &AttemptContentV1) -> Result<OwnerState, Error> {
        if content.reference() != &self.state {
            return Err(invalid("retirement seed state descriptor differs"));
        }
        OwnerState::from_json(content.payload().as_bytes()).map_err(|e| invalid(e.to_string()))
    }
    fn from_value(v: &Value) -> Result<Self, Error> {
        let f = wire::object(v, &["link", "state"])?;
        Ok(Self {
            link: wire::record_link(&f["link"])?
                .ok_or_else(|| invalid("retirement seed link is null"))?,
            state: wire::content_reference(&f["state"])?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptRetirementSeedBucketV1 {
    count: u64,
    first: Option<ContentRefV1>,
}
impl AttemptRetirementSeedBucketV1 {
    pub fn count(&self) -> u64 {
        self.count
    }
    pub fn first(&self) -> Option<&ContentRefV1> {
        self.first.as_ref()
    }
}

/// Fixed descriptor; each bucket's entries live on byte-bounded owner pages.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptRetirementSeedsDescriptorV1 {
    encoding: &'static str,
    count: u64,
    buckets: Vec<AttemptRetirementSeedBucketV1>,
}
impl AttemptRetirementSeedsDescriptorV1 {
    pub fn count(&self) -> u64 {
        self.count
    }
    pub fn bucket(&self, index: usize) -> Option<&AttemptRetirementSeedBucketV1> {
        self.buckets.get(index)
    }
    pub fn bucket_for(link: &AttemptRecordLinkV1) -> Result<usize, Error> {
        let payload =
            CanonicalPayload::from_value(value(link)?).map_err(|e| invalid(e.to_string()))?;
        Ok(Sha256::digest(payload.as_bytes())[0] as usize)
    }
    pub fn from_value(v: &Value) -> Result<Self, Error> {
        let encoded =
            CanonicalPayload::from_value(v.clone()).map_err(|e| invalid(e.to_string()))?;
        if encoded.as_bytes().len() > CONTROL_LIMIT {
            return Err(invalid("retirement seed descriptor exceeds control bound"));
        }
        let f = wire::object(v, &["encoding", "count", "buckets"])?;
        if f["encoding"] != json!(ENCODING) {
            return Err(invalid("unsupported retirement seed descriptor"));
        }
        let count = wire::number(&f["count"])?;
        let raw = wire::array(&f["buckets"])?;
        if raw.len() != BUCKETS {
            return Err(invalid(
                "retirement seed descriptor has another bucket count",
            ));
        }
        let mut buckets = Vec::with_capacity(BUCKETS);
        let mut total = 0u64;
        for raw in raw {
            let b = wire::object(raw, &["count", "first"])?;
            let count = wire::number(&b["count"])?;
            let first = if b["first"].is_null() {
                None
            } else {
                Some(wire::content_reference(&b["first"])?)
            };
            if (count == 0) != first.is_none() {
                return Err(invalid("retirement seed bucket count/first differ"));
            }
            total = total
                .checked_add(count)
                .ok_or_else(|| invalid("retirement seed count overflow"))?;
            buckets.push(AttemptRetirementSeedBucketV1 { count, first });
        }
        if total != count {
            return Err(invalid("retirement seed total differs"));
        }
        Ok(Self {
            encoding: ENCODING,
            count,
            buckets,
        })
    }
}

pub struct AttemptRetirementSeedPageV1 {
    entries: Vec<AttemptRetirementSeedEntryV1>,
    next: Option<ContentRefV1>,
}
impl AttemptRetirementSeedPageV1 {
    pub fn entries(&self) -> &[AttemptRetirementSeedEntryV1] {
        &self.entries
    }
    pub fn next(&self) -> Option<&ContentRefV1> {
        self.next.as_ref()
    }
    pub fn from_content(content: &AttemptContentV1) -> Result<Self, Error> {
        if content.payload().as_bytes().len() > PAGE_LIMIT {
            return Err(invalid("retirement seed page exceeds byte bound"));
        }
        let f = wire::object(
            content.payload().as_value(),
            &["encoding", "entries", "next"],
        )?;
        if f["encoding"] != json!(PAGE_ENCODING) {
            return Err(invalid("unsupported retirement seed page"));
        }
        let entries = wire::array(&f["entries"])?
            .iter()
            .map(AttemptRetirementSeedEntryV1::from_value)
            .collect::<Result<Vec<_>, _>>()?;
        if entries.is_empty() || !entries.windows(2).all(|p| p[0].link < p[1].link) {
            return Err(invalid("retirement seed page is empty or unordered"));
        }
        let next = if f["next"].is_null() {
            None
        } else {
            Some(wire::content_reference(&f["next"])?)
        };
        Ok(Self { entries, next })
    }
}

pub struct PreparedAttemptRetirementSeedsV1 {
    descriptor: AttemptRetirementSeedsDescriptorV1,
    contents: Vec<AttemptContentV1>,
}
impl PreparedAttemptRetirementSeedsV1 {
    pub fn descriptor(&self) -> &AttemptRetirementSeedsDescriptorV1 {
        &self.descriptor
    }
    /// Planned bytes only; neither existence nor publication is asserted.
    pub fn contents(&self) -> &[AttemptContentV1] {
        &self.contents
    }
}

fn insert_content(
    contents: &mut BTreeMap<Sha256Digest, AttemptContentV1>,
    content: AttemptContentV1,
) -> Result<(), Error> {
    if let Some(previous) = contents.get(content.reference().digest()) {
        if previous.reference() != content.reference() {
            return Err(invalid("retirement seed content descriptor conflict"));
        }
    } else {
        contents.insert(content.reference().digest().clone(), content);
    }
    Ok(())
}

impl AttemptCurrentV2 {
    /// Original delivery bases that future legal current-WorkPackage work can still
    /// consume. This is a retention demand, not present eligibility. InProgress
    /// Save/progress and latest Aborted continue_from need the original base;
    /// ReviewPending can take CanonicalOnlyRecovery Abort, then continue_from.
    /// WorkPackage qualification or epoch changes must not erase those continuations.
    /// Pending Save resumes its retained self-contained preparation and adds no
    /// fresh projection demand. Current Accepted may supply an explicit D Start;
    /// superseded records are covered by their current lineage's unchanged base.
    pub fn retirement_delivery_bases_v1(
        &self,
    ) -> std::collections::BTreeSet<keelume_model::GitCommitId> {
        self.current_records()
            .filter(|record| {
                matches!(
                    record.state(),
                    super::AttemptState::InProgress
                        | super::AttemptState::Aborted
                        | super::AttemptState::ReviewPending
                        | super::AttemptState::ChangesRequested
                        | super::AttemptState::Accepted
                )
            })
            .map(|record| record.original_delivery_base().clone())
            .collect()
    }

    /// Encode once per unique uncovered link. Complete B records must not also
    /// become per-record subset states. These facts carry no old event receipt.
    pub fn prepare_retirement_record_seeds_v1(
        &self,
        profile: &CurrentProfile,
        seeds: &[AttemptRecordSeedV1],
    ) -> Result<PreparedAttemptRetirementSeedsV1, Error> {
        require_supported_profile(profile)?;
        let mut unique = BTreeMap::new();
        for seed in seeds {
            let link = seed.link();
            if self.record_seed(&link)?.is_some() {
                return Err(invalid("retirement subset duplicates a complete B record"));
            }
            if unique.insert(link, seed).is_some() {
                return Err(invalid("retirement seed link is duplicated"));
            }
        }
        let count = u64::try_from(unique.len()).map_err(|e| invalid(e.to_string()))?;
        let mut contents = BTreeMap::new();
        let mut entries = vec![Vec::new(); BUCKETS];
        for (link, seed) in unique {
            let (state, inner) = self.record_seed_state(profile, seed)?;
            let state = AttemptContentV1::capture(value(&state)?)?;
            let entry = AttemptRetirementSeedEntryV1 {
                link,
                state: state.reference().clone(),
            };
            let bucket = AttemptRetirementSeedsDescriptorV1::bucket_for(entry.link())?;
            entries[bucket].push(entry);
            insert_content(&mut contents, state)?;
            for content in inner {
                insert_content(&mut contents, content)?;
            }
        }
        let mut buckets = Vec::with_capacity(BUCKETS);
        for entries in entries {
            let count = u64::try_from(entries.len()).map_err(|e| invalid(e.to_string()))?;
            let mut pages: Vec<Vec<AttemptRetirementSeedEntryV1>> = Vec::new();
            let mut page = Vec::new();
            let mut bytes = 0usize;
            for entry in entries {
                let item = CanonicalPayload::from_value(value(&entry)?)
                    .map_err(|e| invalid(e.to_string()))?;
                let size = item
                    .as_bytes()
                    .len()
                    .checked_add(1)
                    .ok_or_else(|| invalid("retirement seed entry length overflow"))?;
                // Fixed wrapper and next ContentRef fit in this reserved space.
                if size > PAGE_LIMIT - 1024 {
                    return Err(invalid("retirement seed entry exceeds page bound"));
                }
                if bytes + size > PAGE_LIMIT - 1024 {
                    pages.push(std::mem::take(&mut page));
                    bytes = 0;
                }
                bytes += size;
                page.push(entry);
            }
            if !page.is_empty() {
                pages.push(page);
            }
            let mut first = None;
            for entries in pages.into_iter().rev() {
                let content = AttemptContentV1::capture(json!({
                    "encoding": PAGE_ENCODING, "entries": entries, "next": first,
                }))?;
                if content.payload().as_bytes().len() > PAGE_LIMIT {
                    return Err(invalid("encoded retirement seed page exceeds byte bound"));
                }
                first = Some(content.reference().clone());
                insert_content(&mut contents, content)?;
            }
            buckets.push(AttemptRetirementSeedBucketV1 { count, first });
        }
        let descriptor = AttemptRetirementSeedsDescriptorV1 {
            encoding: ENCODING,
            count,
            buckets,
        };
        let descriptor = AttemptRetirementSeedsDescriptorV1::from_value(&value(&descriptor)?)?;
        Ok(PreparedAttemptRetirementSeedsV1 {
            descriptor,
            contents: contents.into_values().collect(),
        })
    }
}
