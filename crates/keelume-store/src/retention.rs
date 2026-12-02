//! Immutable, bounded retained-operation originals.
//!
//! This module checks physical representation and content. It neither chooses
//! retained operations nor proves their canonical membership. The caller must
//! bind the descriptor to a committed retirement and retain its current-source
//! guards. Owner seed references and their semantics stay outside this catalog.

use std::collections::{BTreeMap, BTreeSet};

use keelume_model::{
    CanonicalEventCutV1, GenerationId, NG_PROTOCOL, ProjectId, Sha256Digest,
    canonical::{
        CANONICAL_CONTROL_MAX_BYTES, CANONICAL_PAGE_MAX_BYTES, ContentRefV1, parse_json_strict,
    },
    current::{CurrentEventEnvelopeV1, profile::CurrentProfile},
    declaration::DeclarationPayload,
    event::{OperationAddress, StoredEvent},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    Store, StoreError, StoreErrorCode, content::ContentSourceV1, digest::sha256,
    event_codec::canonical_value, lock::WriterLease, segments::checked_event,
};

const BUCKET_COUNT: usize = 256;

/// A caller-supplied cut, checked for shape and Store identity only.
/// Construction is not proof that C is an acquired canonical cut.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct RetainedCatalogBindingV1 {
    protocol: String,
    project_id: ProjectId,
    project_raw_digest: Sha256Digest,
    generation_id: GenerationId,
    profile: CurrentProfile,
    source_cut: CanonicalEventCutV1,
}

impl RetainedCatalogBindingV1 {
    pub(crate) fn from_values(
        project_id: &ProjectId,
        project_raw_digest: &Sha256Digest,
        generation_id: &GenerationId,
        profile: &CurrentProfile,
        source_cut: &CanonicalEventCutV1,
    ) -> Result<Self, StoreError> {
        let value = Self {
            protocol: NG_PROTOCOL.into(),
            project_id: project_id.clone(),
            project_raw_digest: project_raw_digest.clone(),
            generation_id: generation_id.clone(),
            profile: profile.clone(),
            source_cut: source_cut.clone(),
        };
        value.check_shape()?;
        Ok(value)
    }
    fn check_shape(&self) -> Result<(), StoreError> {
        self.profile.validate().map_err(bad)?;
        if self.protocol != NG_PROTOCOL
            || self.source_cut.sequence == 0
            || self.source_cut.sequence == u64::MAX
            || self.source_cut.event_digest.is_none()
            || self.source_cut.encoded_byte_count == 0
        {
            return Err(bad("catalog Project/generation/profile/source C differs"));
        }
        Ok(())
    }

    pub(crate) fn new(
        store: &Store,
        profile: &CurrentProfile,
        source_cut: &CanonicalEventCutV1,
    ) -> Result<Self, StoreError> {
        let DeclarationPayload::Project(project) = &store.project_artifact().payload else {
            return Err(bad("catalog Store declaration is not Project"));
        };
        let binding = Self::from_values(
            &project.id,
            &store.project_artifact().reference.raw_digest,
            store.generation_id(),
            profile,
            source_cut,
        )?;
        binding.check(store)?;
        Ok(binding)
    }

    fn check(&self, store: &Store) -> Result<(), StoreError> {
        store.validate_project_binding()?;
        self.check_shape()?;
        let DeclarationPayload::Project(project) = &store.project_artifact().payload else {
            return Err(bad("catalog Store declaration is not Project"));
        };
        if self.project_id != project.id
            || self.project_raw_digest != store.project_artifact().reference.raw_digest
            || &self.generation_id != store.generation_id()
        {
            return Err(bad("catalog Project/generation/profile/source C differs"));
        }
        Ok(())
    }

    fn digest(&self) -> Result<Sha256Digest, StoreError> {
        Ok(sha256(&canonical_value(self)?))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RetainedOperationEntryV1 {
    pub(crate) address: OperationAddress,
    /// The complete canonical JSONL event, including its terminating LF.
    pub(crate) original_event: ContentRefV1,
}

/// Finite physical observations. These are not a serialized membership store.
#[derive(Clone, Debug, Default)]
pub(crate) struct RetainedCatalogObservationV1 {
    contents: Vec<(ContentRefV1, ContentSourceV1)>,
}

impl RetainedCatalogObservationV1 {
    pub(crate) fn references(&self) -> impl Iterator<Item = &ContentRefV1> {
        self.contents.iter().map(|(reference, _)| reference)
    }

    pub(crate) fn sources(&self) -> impl Iterator<Item = &ContentSourceV1> {
        self.contents.iter().map(|(_, source)| source)
    }

    pub(crate) fn content_observations(
        &self,
    ) -> impl Iterator<Item = (&ContentRefV1, &ContentSourceV1)> {
        self.contents
            .iter()
            .map(|(reference, source)| (reference, source))
    }

    fn push(&mut self, reference: ContentRefV1, source: ContentSourceV1) {
        self.contents.push((reference, source));
    }
}

pub(crate) struct RetainedCatalogPublicationV1 {
    pub(crate) reference: ContentRefV1,
    pub(crate) observation: RetainedCatalogObservationV1,
}

/// A physically decoded descriptor. B/E membership remains a caller obligation.
pub(crate) struct RetainedCatalogV1 {
    pub(crate) reference: ContentRefV1,
    pub(crate) binding: RetainedCatalogBindingV1,
    pub(crate) entry_count: u64,
    buckets: Vec<BucketHead>,
    descriptor_source: ContentSourceV1,
}

/// The original wire event is checked; its logical body is not read here.
/// Consumers must retain/check the lookup's observation while resolving it.
#[derive(Clone, Debug)]
pub(crate) struct RetainedCatalogOriginalV1 {
    pub(crate) entry: RetainedOperationEntryV1,
    pub(crate) event: StoredEvent,
    pub(crate) envelope: CurrentEventEnvelopeV1,
}

pub(crate) struct RetainedCatalogLookupV1 {
    /// Same order and cardinality as the requested addresses.
    pub(crate) originals: Vec<Option<RetainedCatalogOriginalV1>>,
    pub(crate) observation: RetainedCatalogObservationV1,
}

/// Exact unpublished layout. Only small entry/page descriptors and the bounded
/// control document survive preview; raw page bytes are never accumulated.
pub(crate) struct RetainedCatalogLayoutV1 {
    binding: RetainedCatalogBindingV1,
    ranked: Vec<(u8, RetainedOperationEntryV1)>,
    page_limit: u64,
    pages: Vec<ContentRefV1>,
    descriptor: Vec<u8>,
    reference: ContentRefV1,
}

impl RetainedCatalogLayoutV1 {
    pub(crate) fn reference(&self) -> &ContentRefV1 {
        &self.reference
    }

    pub(crate) fn entries(&self) -> impl Iterator<Item = &RetainedOperationEntryV1> {
        self.ranked.iter().map(|(_, entry)| entry)
    }

    pub(crate) fn content_references(&self) -> impl Iterator<Item = &ContentRefV1> {
        self.entries()
            .map(|entry| &entry.original_event)
            .chain(self.pages.iter())
            .chain(std::iter::once(&self.reference))
    }

    pub(crate) fn page_count(&self) -> usize {
        self.pages.len()
    }

    pub(crate) fn largest_page_bytes(&self) -> u64 {
        self.pages
            .iter()
            .map(ContentRefV1::byte_length)
            .max()
            .unwrap_or(0)
    }
}

/// One owner-local deterministic page producer, shared by preview/publication.
/// At most one page's wire entries and encoded bytes are live per next_page.
struct CatalogPageProducerV1<'a> {
    ranked: &'a [(u8, RetainedOperationEntryV1)],
    binding_digest: Sha256Digest,
    page_limit: u64,
    cursor: usize,
    heads: Vec<BucketHead>,
}

impl<'a> CatalogPageProducerV1<'a> {
    fn new(
        binding: &RetainedCatalogBindingV1,
        ranked: &'a [(u8, RetainedOperationEntryV1)],
        page_limit: u64,
    ) -> Result<Self, StoreError> {
        Ok(Self {
            ranked,
            binding_digest: binding.digest()?,
            page_limit,
            cursor: 0,
            heads: vec![BucketHead::empty(); BUCKET_COUNT],
        })
    }

    fn next_page(&mut self) -> Result<Option<(ContentRefV1, Vec<u8>)>, StoreError> {
        let Some((bucket_id, _)) = self.ranked.get(self.cursor) else {
            return Ok(None);
        };
        let bucket_id = *bucket_id;
        let head = &mut self.heads[bucket_id as usize];
        let mut page = PageWire::empty(&self.binding_digest, bucket_id, head)?;
        let mut length = canonical_value(&page)?.len() as u64;
        while let Some((rank, entry)) = self.ranked.get(self.cursor) {
            if *rank != bucket_id {
                break;
            }
            let wire = EntryWire::from_entry(entry)?;
            let added = (canonical_value(&wire)?.len() as u64)
                .checked_add(u64::from(!page.entries.is_empty()))
                .ok_or_else(|| bad("catalog page length overflow"))?;
            let next = length.checked_add(added);
            if next.is_none_or(|value| value > self.page_limit) {
                if page.entries.is_empty() {
                    return Err(bad("catalog header and entry exceed page bound"));
                }
                break;
            }
            length = next.expect("bounded sum");
            page.entries.push(wire);
            self.cursor += 1;
        }
        let bytes = canonical_value(&page)?;
        if page.entries.is_empty() || bytes.len() as u64 != length || length > self.page_limit {
            return Err(bad("catalog page differs from its exact encoded bound"));
        }
        let reference = ContentRefV1::new(sha256(&bytes), length).map_err(bad)?;
        head.page_count = head
            .page_count
            .checked_add(1)
            .ok_or_else(|| bad("page count overflow"))?;
        head.entry_count = head
            .entry_count
            .checked_add(u64::try_from(page.entries.len()).map_err(bad)?)
            .ok_or_else(|| bad("entry count overflow"))?;
        head.last_page = Some(reference.clone());
        Ok(Some((reference, bytes)))
    }

    fn descriptor(&self, binding: &RetainedCatalogBindingV1) -> Result<Vec<u8>, StoreError> {
        if self.cursor != self.ranked.len() {
            return Err(bad("catalog descriptor requested before all pages"));
        }
        let bytes = canonical_value(&CatalogWire {
            schema_version: 1,
            binding: BindingWire::from_binding(binding)?,
            entry_count: u64::try_from(self.ranked.len()).map_err(bad)?,
            buckets: self
                .heads
                .iter()
                .map(HeadWire::from_head)
                .collect::<Result<_, _>>()?,
        })?;
        if bytes.len() as u64 > CANONICAL_CONTROL_MAX_BYTES {
            return Err(bad("catalog descriptor exceeds control bound"));
        }
        Ok(bytes)
    }
}

#[derive(Clone, Debug)]
struct BucketHead {
    page_count: u64,
    entry_count: u64,
    last_page: Option<ContentRefV1>,
}

impl BucketHead {
    fn empty() -> Self {
        Self {
            page_count: 0,
            entry_count: 0,
            last_page: None,
        }
    }
}

#[derive(Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct CutWire {
    sequence: u64,
    event_digest: Option<String>,
    encoded_byte_count: u64,
}

#[derive(Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct BindingWire {
    protocol: String,
    project_id: String,
    project_raw_digest: String,
    generation_id: String,
    profile: Value,
    source_cut: CutWire,
}

impl BindingWire {
    fn from_binding(binding: &RetainedCatalogBindingV1) -> Result<Self, StoreError> {
        Ok(Self {
            protocol: binding.protocol.clone(),
            project_id: binding.project_id.as_str().into(),
            project_raw_digest: binding.project_raw_digest.as_str().into(),
            generation_id: binding.generation_id.as_str().into(),
            profile: serde_json::to_value(&binding.profile).map_err(bad)?,
            source_cut: CutWire {
                sequence: binding.source_cut.sequence,
                event_digest: binding
                    .source_cut
                    .event_digest
                    .as_ref()
                    .map(|digest| digest.as_str().into()),
                encoded_byte_count: binding.source_cut.encoded_byte_count,
            },
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HeadWire {
    page_count: u64,
    entry_count: u64,
    last_page: Option<Value>,
}

impl HeadWire {
    fn from_head(head: &BucketHead) -> Result<Self, StoreError> {
        Ok(Self {
            page_count: head.page_count,
            entry_count: head.entry_count,
            last_page: head
                .last_page
                .as_ref()
                .map(serde_json::to_value)
                .transpose()
                .map_err(bad)?,
        })
    }

    fn checked(self) -> Result<BucketHead, StoreError> {
        let last_page = self
            .last_page
            .map(ContentRefV1::from_value)
            .transpose()
            .map_err(bad)?;
        if (self.page_count == 0) != (self.entry_count == 0)
            || (self.page_count == 0) != last_page.is_none()
            || self.page_count > self.entry_count
        {
            return Err(bad("catalog bucket count/head is inconsistent"));
        }
        if let Some(reference) = &last_page {
            bounded_reference(reference, CANONICAL_PAGE_MAX_BYTES)?;
        }
        Ok(BucketHead {
            page_count: self.page_count,
            entry_count: self.entry_count,
            last_page,
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CatalogWire {
    schema_version: u64,
    binding: BindingWire,
    entry_count: u64,
    buckets: Vec<HeadWire>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct EntryWire {
    address: Value,
    original_event: Value,
}

impl EntryWire {
    fn from_entry(entry: &RetainedOperationEntryV1) -> Result<Self, StoreError> {
        Ok(Self {
            address: serde_json::to_value(&entry.address).map_err(bad)?,
            original_event: serde_json::to_value(&entry.original_event).map_err(bad)?,
        })
    }

    fn checked(
        self,
        binding: &RetainedCatalogBindingV1,
    ) -> Result<RetainedOperationEntryV1, StoreError> {
        let entry = RetainedOperationEntryV1 {
            address: OperationAddress::from_value(self.address).map_err(bad)?,
            original_event: ContentRefV1::from_value(self.original_event).map_err(bad)?,
        };
        check_entry(binding, &entry)?;
        Ok(entry)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PageWire {
    schema_version: u64,
    binding_digest: String,
    bucket: u8,
    ordinal: u64,
    previous: Option<Value>,
    entries: Vec<EntryWire>,
}

impl PageWire {
    fn empty(
        binding_digest: &Sha256Digest,
        bucket: u8,
        head: &BucketHead,
    ) -> Result<Self, StoreError> {
        Ok(Self {
            schema_version: 1,
            binding_digest: binding_digest.as_str().into(),
            bucket,
            ordinal: head.page_count,
            previous: head
                .last_page
                .as_ref()
                .map(serde_json::to_value)
                .transpose()
                .map_err(bad)?,
            entries: Vec::new(),
        })
    }
}

impl Store {
    /// Checks the Store binding, then computes an unpublished pure layout.
    pub(crate) fn preview_retained_catalog_v1(
        &self,
        binding: &RetainedCatalogBindingV1,
        entries: Vec<RetainedOperationEntryV1>,
    ) -> Result<RetainedCatalogLayoutV1, StoreError> {
        binding.check(self)?;
        layout_catalog(binding, entries, CANONICAL_PAGE_MAX_BYTES)
    }

    /// Revalidates selected physical originals, then re-encodes one page at a
    /// time and checks each preview reference before publication. No B/E commit.
    pub(crate) fn publish_retained_catalog_layout_v1(
        &self,
        lease: &WriterLease,
        layout: &RetainedCatalogLayoutV1,
    ) -> Result<RetainedCatalogPublicationV1, StoreError> {
        publish_layout(self, lease, layout)
    }

    pub(crate) fn read_retained_catalog_v1(
        &self,
        reference: &ContentRefV1,
        expected: &RetainedCatalogBindingV1,
    ) -> Result<RetainedCatalogV1, StoreError> {
        expected.check(self)?;
        let (bytes, descriptor_source) =
            read_bounded(self, reference, CANONICAL_CONTROL_MAX_BYTES)?;
        let (buckets, count) = decode_catalog_descriptor(expected, &bytes)?;
        self.check_content_source_v1(&descriptor_source)?;
        Ok(RetainedCatalogV1 {
            reference: reference.clone(),
            binding: expected.clone(),
            entry_count: count,
            buckets,
            descriptor_source,
        })
    }

    /// Verify every page of each requested bucket before reporting absence.
    /// Missing/corrupt pages and original contents remain errors, never None.
    pub(crate) fn lookup_retained_catalog_v1(
        &self,
        catalog: &RetainedCatalogV1,
        addresses: &[OperationAddress],
    ) -> Result<RetainedCatalogLookupV1, StoreError> {
        let wanted: BTreeSet<_> = addresses.iter().cloned().collect();
        for address in &wanted {
            if address.operation().generation_id != catalog.binding.generation_id {
                return Err(bad("catalog lookup address belongs to another generation"));
            }
        }
        let buckets = wanted
            .iter()
            .map(bucket)
            .collect::<Result<BTreeSet<_>, _>>()?;
        let (entries, mut observation) = scan_buckets(self, catalog, &buckets, Some(&wanted))?;
        let mut originals = BTreeMap::new();
        for entry in entries {
            let (original, source) = read_original(self, &catalog.binding, &entry)?;
            observation.push(entry.original_event.clone(), source);
            if originals.insert(entry.address, original).is_some() {
                return Err(bad("catalog contains duplicate operation addresses"));
            }
        }
        self.check_retained_catalog_observation_v1(&observation)?;
        Ok(RetainedCatalogLookupV1 {
            originals: addresses
                .iter()
                .map(|address| originals.get(address).cloned())
                .collect(),
            observation,
        })
    }

    /// Enumerate only small entry refs, after all page/count/ordering checks.
    /// Original event bytes are checked separately when selected for use or
    /// publication. No history event/body array is materialized here.
    pub(crate) fn read_retained_catalog_entries_v1(
        &self,
        catalog: &RetainedCatalogV1,
    ) -> Result<(Vec<RetainedOperationEntryV1>, RetainedCatalogObservationV1), StoreError> {
        let buckets = (0..BUCKET_COUNT).map(|value| value as u8).collect();
        scan_buckets(self, catalog, &buckets, None)
    }

    /// Physical original reads from a caller-qualified finite catalog slice.
    /// No page scan or locator lookup occurs here; the caller retains the
    /// original complete catalog observation through final consumption.
    pub(crate) fn read_retained_catalog_original_page_v1(
        &self,
        binding: &RetainedCatalogBindingV1,
        entries: &[RetainedOperationEntryV1],
    ) -> Result<(Vec<RetainedCatalogOriginalV1>, RetainedCatalogObservationV1), StoreError> {
        binding.check(self)?;
        let mut originals = Vec::with_capacity(entries.len());
        let mut observation = RetainedCatalogObservationV1::default();
        for entry in entries {
            let (original, source) = read_original(self, binding, entry)?;
            observation.push(entry.original_event.clone(), source);
            originals.push(original);
        }
        self.check_retained_catalog_observation_v1(&observation)?;
        Ok((originals, observation))
    }

    pub(crate) fn check_retained_catalog_observation_v1(
        &self,
        observation: &RetainedCatalogObservationV1,
    ) -> Result<(), StoreError> {
        self.check_content_sources_v1(observation.contents.iter().map(|(_, source)| source))
    }
}

/// Pure encoding: no Store, path, reader, writer or source observation.
fn layout_catalog(
    binding: &RetainedCatalogBindingV1,
    entries: Vec<RetainedOperationEntryV1>,
    page_limit: u64,
) -> Result<RetainedCatalogLayoutV1, StoreError> {
    if page_limit == 0 || page_limit > CANONICAL_PAGE_MAX_BYTES {
        return Err(bad("invalid catalog page bound"));
    }
    let mut ranked = entries
        .into_iter()
        .map(|entry| {
            check_entry(binding, &entry)?;
            Ok((bucket(&entry.address)?, entry))
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    ranked.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.address.cmp(&right.1.address))
    });
    if ranked
        .windows(2)
        .any(|pair| pair[0].1.address == pair[1].1.address)
    {
        return Err(bad("duplicate retained operation address"));
    }
    let mut producer = CatalogPageProducerV1::new(binding, &ranked, page_limit)?;
    let mut pages = Vec::new();
    while let Some((reference, _bytes)) = producer.next_page()? {
        pages.push(reference);
    }
    let descriptor = producer.descriptor(binding)?;
    drop(producer);
    let reference = ContentRefV1::new(sha256(&descriptor), descriptor.len() as u64).map_err(bad)?;
    Ok(RetainedCatalogLayoutV1 {
        binding: binding.clone(),
        ranked,
        page_limit,
        pages,
        descriptor,
        reference,
    })
}

/// The second encoding pass trades CPU for bounded raw-page memory.
/// Original/source observations remain O(selected originals + pages).
fn publish_layout(
    store: &Store,
    lease: &WriterLease,
    layout: &RetainedCatalogLayoutV1,
) -> Result<RetainedCatalogPublicationV1, StoreError> {
    store.validate_writer_lease(lease)?;
    layout.binding.check(store)?;
    let mut observation = RetainedCatalogObservationV1::default();
    for entry in layout.entries() {
        let (_, source) = read_original(store, &layout.binding, entry)?;
        observation.push(entry.original_event.clone(), source);
    }
    store.check_retained_catalog_observation_v1(&observation)?;
    let mut producer =
        CatalogPageProducerV1::new(&layout.binding, &layout.ranked, layout.page_limit)?;
    for expected in &layout.pages {
        let (reference, bytes) = producer
            .next_page()?
            .ok_or_else(|| bad("catalog publication produced fewer pages than preview"))?;
        if &reference != expected {
            return Err(bad("catalog page differs from its preview"));
        }
        let published = publish_bytes(store, lease, &bytes, &mut observation)?;
        if published != reference {
            return Err(bad("catalog page publication differs from its preview"));
        }
    }
    if producer.next_page()?.is_some() || producer.descriptor(&layout.binding)? != layout.descriptor
    {
        return Err(bad(
            "catalog descriptor/page count differs from its preview",
        ));
    }
    store.check_retained_catalog_observation_v1(&observation)?;
    let reference = publish_bytes(store, lease, &layout.descriptor, &mut observation)?;
    if reference != layout.reference {
        return Err(bad(
            "catalog descriptor publication differs from its preview",
        ));
    }
    store.check_retained_catalog_observation_v1(&observation)?;
    Ok(RetainedCatalogPublicationV1 {
        reference,
        observation,
    })
}

/// Supplied descriptor/page decoding only, without source observations.
pub(crate) struct RetainedCatalogCursorV1 {
    binding: RetainedCatalogBindingV1,
    binding_digest: Sha256Digest,
    heads: Vec<BucketHead>,
    bucket: usize,
    current: CatalogBucketCursorV1,
}

impl RetainedCatalogCursorV1 {
    pub(crate) fn from_bytes(
        binding: RetainedCatalogBindingV1,
        reference: &ContentRefV1,
        bytes: &[u8],
    ) -> Result<Self, StoreError> {
        check_supplied_catalog_content(reference, bytes, CANONICAL_CONTROL_MAX_BYTES)?;
        let (heads, _) = decode_catalog_descriptor(&binding, bytes)?;
        let current = CatalogBucketCursorV1::new(&heads[0]);
        let mut value = Self {
            binding_digest: binding.digest()?,
            binding,
            heads,
            bucket: 0,
            current,
        };
        value.advance_buckets()?;
        Ok(value)
    }
    fn advance_buckets(&mut self) -> Result<(), StoreError> {
        while self.bucket < BUCKET_COUNT && self.current.next.is_none() {
            self.current.finish()?;
            self.bucket += 1;
            if self.bucket < BUCKET_COUNT {
                self.current = CatalogBucketCursorV1::new(&self.heads[self.bucket]);
            }
        }
        Ok(())
    }
    pub(crate) fn next_reference(&self) -> Option<&ContentRefV1> {
        (self.bucket < BUCKET_COUNT)
            .then_some(self.current.next.as_ref())
            .flatten()
    }
    pub(crate) fn decode_next(
        &mut self,
        bytes: &[u8],
    ) -> Result<Vec<RetainedOperationEntryV1>, StoreError> {
        let reference = self
            .next_reference()
            .ok_or_else(|| bad("catalog chain is already complete"))?;
        check_supplied_catalog_content(reference, bytes, CANONICAL_PAGE_MAX_BYTES)?;
        let entries = self.current.decode_next_verified(
            &self.binding,
            &self.binding_digest,
            self.bucket as u8,
            bytes,
        )?;
        self.advance_buckets()?;
        Ok(entries)
    }
    pub(crate) fn finish(&self) -> Result<(), StoreError> {
        if self.bucket != BUCKET_COUNT {
            return Err(bad("catalog full page chain is incomplete"));
        }
        Ok(())
    }
    pub(crate) fn decode_original(
        &self,
        entry: &RetainedOperationEntryV1,
        bytes: &[u8],
    ) -> Result<RetainedCatalogOriginalV1, StoreError> {
        check_supplied_catalog_content(&entry.original_event, bytes, CANONICAL_CONTROL_MAX_BYTES)?;
        decode_catalog_original(&self.binding, entry, bytes)
    }
}

// Both live selected-bucket lookup and supplied full enumeration use this one
// chain policy. No raw pages or original bodies survive decode_next_verified.
struct CatalogBucketCursorV1 {
    next: Option<ContentRefV1>,
    remaining: u64,
    expected_count: u64,
    count: u64,
    upper: Option<OperationAddress>,
}

impl CatalogBucketCursorV1 {
    fn new(head: &BucketHead) -> Self {
        Self {
            next: head.last_page.clone(),
            remaining: head.page_count,
            expected_count: head.entry_count,
            count: 0,
            upper: None,
        }
    }
    fn decode_next_verified(
        &mut self,
        binding: &RetainedCatalogBindingV1,
        binding_digest: &Sha256Digest,
        bucket_id: u8,
        bytes: &[u8],
    ) -> Result<Vec<RetainedOperationEntryV1>, StoreError> {
        let reference = self
            .next
            .as_ref()
            .ok_or_else(|| bad("catalog bucket is already complete"))?;
        bounded_reference(reference, CANONICAL_PAGE_MAX_BYTES)?;
        if self.remaining == 0 || bytes.len() as u64 != reference.byte_length() {
            return Err(bad("catalog page chain exceeds its head count or length"));
        }
        let page: PageWire = decode(bytes)?;
        if page.schema_version != 1
            || page.binding_digest != binding_digest.as_str()
            || page.bucket != bucket_id
            || page.ordinal != self.remaining - 1
            || page.entries.is_empty()
            || (page.ordinal == 0) != page.previous.is_none()
        {
            return Err(bad(
                "catalog page version/binding/bucket/ordinal/chain differs",
            ));
        }
        let entries = page
            .entries
            .into_iter()
            .map(|entry| entry.checked(binding))
            .collect::<Result<Vec<_>, _>>()?;
        if !entries
            .windows(2)
            .all(|pair| pair[0].address < pair[1].address)
            || self
                .upper
                .as_ref()
                .is_some_and(|upper| &entries.last().expect("nonempty page").address >= upper)
        {
            return Err(bad(
                "catalog addresses are duplicated or unordered across pages",
            ));
        }
        for entry in &entries {
            if bucket(&entry.address)? != bucket_id {
                return Err(bad("catalog entry belongs to another bucket"));
            }
        }
        let count = self
            .count
            .checked_add(u64::try_from(entries.len()).map_err(bad)?)
            .filter(|count| *count <= self.expected_count)
            .ok_or_else(|| bad("catalog entry count exceeds its head"))?;
        let next = page
            .previous
            .map(ContentRefV1::from_value)
            .transpose()
            .map_err(bad)?;
        if let Some(reference) = &next {
            bounded_reference(reference, CANONICAL_PAGE_MAX_BYTES)?;
        }
        if self.remaining == 1 && count != self.expected_count {
            return Err(bad("catalog page chain does not reach its declared count"));
        }
        self.upper = Some(entries[0].address.clone());
        self.count = count;
        self.next = next;
        self.remaining -= 1;
        Ok(entries)
    }
    fn finish(&self) -> Result<(), StoreError> {
        if self.next.is_some() || self.remaining != 0 || self.count != self.expected_count {
            return Err(bad("catalog page chain does not reach its declared count"));
        }
        Ok(())
    }
}

fn decode_catalog_descriptor(
    binding: &RetainedCatalogBindingV1,
    bytes: &[u8],
) -> Result<(Vec<BucketHead>, u64), StoreError> {
    binding.check_shape()?;
    let raw: CatalogWire = decode(bytes)?;
    if raw.schema_version != 1
        || raw.binding != BindingWire::from_binding(binding)?
        || raw.buckets.len() != BUCKET_COUNT
    {
        return Err(bad(
            "catalog descriptor version/binding/bucket count differs",
        ));
    }
    let buckets = raw
        .buckets
        .into_iter()
        .map(HeadWire::checked)
        .collect::<Result<Vec<_>, _>>()?;
    let count = buckets.iter().try_fold(0_u64, |count, head| {
        count
            .checked_add(head.entry_count)
            .ok_or_else(|| bad("catalog count overflow"))
    })?;
    if count != raw.entry_count {
        return Err(bad("catalog total differs from bucket counts"));
    }
    Ok((buckets, count))
}

fn check_supplied_catalog_content(
    reference: &ContentRefV1,
    bytes: &[u8],
    limit: u64,
) -> Result<(), StoreError> {
    bounded_reference(reference, limit)?;
    if bytes.len() as u64 != reference.byte_length() || sha256(bytes) != *reference.digest() {
        return Err(bad("catalog supplied content differs"));
    }
    Ok(())
}

fn scan_buckets(
    store: &Store,
    catalog: &RetainedCatalogV1,
    buckets: &BTreeSet<u8>,
    wanted: Option<&BTreeSet<OperationAddress>>,
) -> Result<(Vec<RetainedOperationEntryV1>, RetainedCatalogObservationV1), StoreError> {
    catalog.binding.check(store)?;
    store.check_content_source_v1(&catalog.descriptor_source)?;
    let binding_digest = catalog.binding.digest()?;
    let mut observation = RetainedCatalogObservationV1::default();
    observation.push(catalog.reference.clone(), catalog.descriptor_source.clone());
    let mut result = Vec::new();
    for bucket_id in buckets {
        let mut cursor = CatalogBucketCursorV1::new(&catalog.buckets[*bucket_id as usize]);
        while let Some(reference) = cursor.next.clone() {
            let (bytes, source) = read_bounded(store, &reference, CANONICAL_PAGE_MAX_BYTES)?;
            let entries = cursor.decode_next_verified(
                &catalog.binding,
                &binding_digest,
                *bucket_id,
                &bytes,
            )?;
            result.extend(
                entries
                    .into_iter()
                    .filter(|entry| wanted.is_none_or(|wanted| wanted.contains(&entry.address))),
            );
            observation.push(reference, source);
        }
        cursor.finish()?;
    }
    store.check_retained_catalog_observation_v1(&observation)?;
    Ok((result, observation))
}

fn check_entry(
    binding: &RetainedCatalogBindingV1,
    entry: &RetainedOperationEntryV1,
) -> Result<(), StoreError> {
    if entry.address.operation().generation_id != binding.generation_id {
        return Err(bad("retained address belongs to another generation"));
    }
    bounded_reference(&entry.original_event, CANONICAL_CONTROL_MAX_BYTES)
}

fn read_original(
    store: &Store,
    binding: &RetainedCatalogBindingV1,
    entry: &RetainedOperationEntryV1,
) -> Result<(RetainedCatalogOriginalV1, ContentSourceV1), StoreError> {
    check_entry(binding, entry)?;
    let (bytes, source) = read_bounded(store, &entry.original_event, CANONICAL_CONTROL_MAX_BYTES)?;
    Ok((decode_catalog_original(binding, entry, &bytes)?, source))
}

fn decode_catalog_original(
    binding: &RetainedCatalogBindingV1,
    entry: &RetainedOperationEntryV1,
    bytes: &[u8],
) -> Result<RetainedCatalogOriginalV1, StoreError> {
    check_entry(binding, entry)?;
    let line = bytes
        .strip_suffix(b"\n")
        .ok_or_else(|| bad("retained original lacks LF"))?;
    let event = checked_event(line)?;
    let envelope = CurrentEventEnvelopeV1::from_payload(&event.payload).map_err(bad)?;
    envelope.validate_event_identity(&event).map_err(bad)?;
    if event.protocol != binding.protocol
        || event.generation_id != binding.generation_id
        || envelope.profile != binding.profile
        || envelope.operation_address != entry.address
        || event.sequence == 0
        || event.sequence > binding.source_cut.sequence
        || bytes.len() as u64 > binding.source_cut.encoded_byte_count
        || (event.sequence == binding.source_cut.sequence
            && Some(&event.event_digest) != binding.source_cut.event_digest.as_ref())
    {
        return Err(bad(
            "retained original address/generation/profile/source C differs",
        ));
    }
    Ok(RetainedCatalogOriginalV1 {
        entry: entry.clone(),
        event,
        envelope,
    })
}

fn bucket(address: &OperationAddress) -> Result<u8, StoreError> {
    Ok(Sha256::digest(canonical_value(address)?)[0])
}

fn bounded_reference(reference: &ContentRefV1, limit: u64) -> Result<(), StoreError> {
    if reference.byte_length() == 0 || reference.byte_length() > limit {
        return Err(bad(
            "catalog content reference is empty or exceeds its format bound",
        ));
    }
    Ok(())
}

fn read_bounded(
    store: &Store,
    reference: &ContentRefV1,
    limit: u64,
) -> Result<(Vec<u8>, ContentSourceV1), StoreError> {
    bounded_reference(reference, limit)?;
    let mut reader = store.read_content_v1(reference)?;
    let mut bytes = Vec::with_capacity(usize::try_from(reference.byte_length()).map_err(bad)?);
    while let Some(chunk) = reader.next_chunk()? {
        if (bytes.len() as u64)
            .checked_add(chunk.unverified_bytes().len() as u64)
            .is_none_or(|length| length > reference.byte_length())
        {
            return Err(bad("catalog content exceeds its descriptor"));
        }
        bytes.extend_from_slice(chunk.unverified_bytes());
    }
    let source = reader.finish()?.into_source();
    if bytes.len() as u64 != reference.byte_length() {
        return Err(bad("catalog content ended before its descriptor length"));
    }
    Ok((bytes, source))
}

fn publish_bytes(
    store: &Store,
    lease: &WriterLease,
    bytes: &[u8],
    observation: &mut RetainedCatalogObservationV1,
) -> Result<ContentRefV1, StoreError> {
    let reference = ContentRefV1::new(sha256(bytes), bytes.len() as u64).map_err(bad)?;
    let mut input = bytes;
    let publication = store.publish_content_v1(lease, &reference, &mut input).map_err(
        |failure| {
            let effects = failure.effects_may_exist();
            let completed = failure.completed_chunks();
            let cleanup = failure.cleanup_error().map(ToString::to_string);
            let mut error = failure.into_error();
            error.detail = format!(
                "catalog content publication (effects_may_exist={effects}, completed_chunks={completed}, cleanup={cleanup:?}): {}",
                error.detail
            );
            error
        },
    )?;
    observation.push(reference.clone(), publication.into_source());
    Ok(reference)
}

fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, StoreError> {
    let value = parse_json_strict(bytes).map_err(bad)?;
    if canonical_value(&value)? != bytes {
        return Err(bad("catalog is not complete canonical JSON"));
    }
    let decoded: T = serde_json::from_value(value.clone()).map_err(bad)?;
    // Required nullable fields must be present; serde Option alone permits
    // omission. Equality also prevents an ignored/defaulted wire field.
    if serde_json::to_value(&decoded).map_err(bad)? != value {
        return Err(bad("catalog omits required fields"));
    }
    Ok(decoded)
}

/// Physical cleanup binding only. Owner epoch policy and membership are checked
/// by the caller against the actual committed B/E, never inferred here.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct RetirementCleanupBindingV1 {
    pub(crate) generation_id: GenerationId,
    pub(crate) profile: CurrentProfile,
    pub(crate) source: CanonicalEventCutV1,
    pub(crate) history_before: CanonicalEventCutV1,
    pub(crate) history_start: keelume_model::CanonicalSegmentPositionV1,
}
impl RetirementCleanupBindingV1 {
    fn check_shape(&self) -> Result<(), StoreError> {
        self.profile.validate().map_err(bad)?;
        let c = &self.source;
        let h = &self.history_before;
        if c.sequence == 0
            || c.sequence == u64::MAX
            || c.event_digest.is_none()
            || c.encoded_byte_count == 0
            || h.sequence > c.sequence
            || h.encoded_byte_count > c.encoded_byte_count
            || (h.sequence == c.sequence && h != c)
            || self.history_start.byte_boundary != 0
            || (h.sequence == 0
                && (h.event_digest.is_some()
                    || h.encoded_byte_count != 0
                    || self.history_start.ordinal != 0))
            || (h.sequence != 0
                && (h.event_digest.is_none()
                    || h.encoded_byte_count == 0
                    || self.history_start.ordinal == 0))
        {
            return Err(bad("cleanup generation/source/history binding differs"));
        }
        Ok(())
    }
    fn check(&self, store: &Store) -> Result<(), StoreError> {
        store.validate_project_binding()?;
        self.check_shape()?;
        if &self.generation_id != store.generation_id() {
            return Err(bad("cleanup generation/source/history binding differs"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RetirementCleanupEntryV1 {
    pub(crate) path: String,
    pub(crate) role: String,
    pub(crate) raw_digest: Sha256Digest,
    pub(crate) byte_length: u64,
    pub(crate) after_rotation: bool,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CleanupEntryWireV1 {
    path: String,
    role: String,
    raw_digest: String,
    byte_length: u64,
    availability: String,
}
impl CleanupEntryWireV1 {
    fn from_entry(entry: &RetirementCleanupEntryV1) -> Self {
        Self {
            path: entry.path.clone(),
            role: entry.role.clone(),
            raw_digest: entry.raw_digest.as_str().into(),
            byte_length: entry.byte_length,
            availability: if entry.after_rotation {
                "after_rotation"
            } else {
                "existing"
            }
            .into(),
        }
    }
    fn checked(self) -> Result<RetirementCleanupEntryV1, StoreError> {
        let after_rotation = match self.availability.as_str() {
            "existing" => false,
            "after_rotation" => true,
            _ => return Err(bad("unknown cleanup availability")),
        };
        if self.path.is_empty() || self.role.is_empty() {
            return Err(bad("empty cleanup path or role"));
        }
        Ok(RetirementCleanupEntryV1 {
            path: self.path,
            role: self.role,
            raw_digest: Sha256Digest::new(self.raw_digest).map_err(bad)?,
            byte_length: self.byte_length,
            after_rotation,
        })
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CleanupDescriptorWireV1 {
    encoding: String,
    schema_version: u64,
    binding: Value,
    entry_count: u64,
    first_page: Option<Value>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CleanupPageWireV1 {
    encoding: String,
    schema_version: u64,
    binding_digest: String,
    entries: Vec<CleanupEntryWireV1>,
    next: Option<Value>,
}

pub(crate) struct RetirementCleanupLayoutV1 {
    binding: RetirementCleanupBindingV1,
    entries: Vec<RetirementCleanupEntryV1>,
    pages: Vec<ContentRefV1>,
    descriptor: Vec<u8>,
    reference: ContentRefV1,
}
impl RetirementCleanupLayoutV1 {
    pub(crate) fn binding(&self) -> &RetirementCleanupBindingV1 {
        &self.binding
    }
    pub(crate) fn reference(&self) -> &ContentRefV1 {
        &self.reference
    }
    pub(crate) fn entries(&self) -> &[RetirementCleanupEntryV1] {
        &self.entries
    }
    pub(crate) fn content_references(&self) -> impl Iterator<Item = &ContentRefV1> {
        self.pages.iter().chain(std::iter::once(&self.reference))
    }
}

/// One bounded page producer is shared by exact preview and publication.
struct CleanupPageProducerV1<'a> {
    entries: &'a [RetirementCleanupEntryV1],
    remaining: usize,
    binding_digest: Sha256Digest,
    next: Option<ContentRefV1>,
}
impl<'a> CleanupPageProducerV1<'a> {
    fn new(
        binding: &RetirementCleanupBindingV1,
        entries: &'a [RetirementCleanupEntryV1],
    ) -> Result<Self, StoreError> {
        Ok(Self {
            entries,
            remaining: entries.len(),
            binding_digest: sha256(&canonical_value(binding)?),
            next: None,
        })
    }
    fn next_page(&mut self) -> Result<Option<(ContentRefV1, Vec<u8>)>, StoreError> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let mut page = CleanupPageWireV1 {
            encoding: "current_retirement_cleanup_page_v1".into(),
            schema_version: 1,
            binding_digest: self.binding_digest.as_str().into(),
            entries: Vec::new(),
            next: self
                .next
                .as_ref()
                .map(serde_json::to_value)
                .transpose()
                .map_err(bad)?,
        };
        let mut length = canonical_value(&page)?.len() as u64;
        while self.remaining > 0 {
            let entry = CleanupEntryWireV1::from_entry(&self.entries[self.remaining - 1]);
            let added = (canonical_value(&entry)?.len() as u64)
                .checked_add(u64::from(!page.entries.is_empty()))
                .ok_or_else(|| bad("cleanup page length overflow"))?;
            let next = length.checked_add(added);
            if next.is_none_or(|length| length > CANONICAL_PAGE_MAX_BYTES) {
                if page.entries.is_empty() {
                    return Err(bad("cleanup entry exceeds page bound"));
                }
                break;
            }
            length = next.expect("bounded sum");
            page.entries.push(entry);
            self.remaining -= 1;
        }
        page.entries.reverse();
        let bytes = canonical_value(&page)?;
        if bytes.len() as u64 != length || length > CANONICAL_PAGE_MAX_BYTES {
            return Err(bad("cleanup page differs from exact encoded bound"));
        }
        let reference = ContentRefV1::new(sha256(&bytes), length).map_err(bad)?;
        self.next = Some(reference.clone());
        Ok(Some((reference, bytes)))
    }
    fn descriptor(&self, binding: &RetirementCleanupBindingV1) -> Result<Vec<u8>, StoreError> {
        if self.remaining != 0 {
            return Err(bad("cleanup descriptor requested before pages"));
        }
        let bytes = canonical_value(&CleanupDescriptorWireV1 {
            encoding: "current_retirement_cleanup_v1".into(),
            schema_version: 1,
            binding: serde_json::to_value(binding).map_err(bad)?,
            entry_count: u64::try_from(self.entries.len()).map_err(bad)?,
            first_page: self
                .next
                .as_ref()
                .map(serde_json::to_value)
                .transpose()
                .map_err(bad)?,
        })?;
        if bytes.len() as u64 > CANONICAL_CONTROL_MAX_BYTES {
            return Err(bad("cleanup descriptor exceeds control bound"));
        }
        Ok(bytes)
    }
}

pub(crate) struct RetirementCleanupCursorV1 {
    binding: RetirementCleanupBindingV1,
    binding_digest: Sha256Digest,
    entry_count: u64,
    count: u64,
    next: Option<ContentRefV1>,
    last_path: Option<String>,
    seen: BTreeSet<Sha256Digest>,
}
impl RetirementCleanupCursorV1 {
    pub(crate) fn from_bytes(
        binding: RetirementCleanupBindingV1,
        reference: &ContentRefV1,
        bytes: &[u8],
    ) -> Result<Self, StoreError> {
        check_supplied_catalog_content(reference, bytes, CANONICAL_CONTROL_MAX_BYTES)?;
        Self::from_verified_bytes(binding, bytes)
    }
    fn from_verified_bytes(
        binding: RetirementCleanupBindingV1,
        bytes: &[u8],
    ) -> Result<Self, StoreError> {
        binding.check_shape()?;
        let descriptor: CleanupDescriptorWireV1 = decode(bytes)?;
        if descriptor.encoding != "current_retirement_cleanup_v1"
            || descriptor.schema_version != 1
            || descriptor.binding != serde_json::to_value(&binding).map_err(bad)?
            || (descriptor.entry_count == 0) != descriptor.first_page.is_none()
        {
            return Err(bad("cleanup descriptor encoding/binding/count differs"));
        }
        let next = descriptor
            .first_page
            .map(ContentRefV1::from_value)
            .transpose()
            .map_err(bad)?;
        if let Some(next) = &next {
            bounded_reference(next, CANONICAL_PAGE_MAX_BYTES)?;
        }
        Ok(Self {
            binding_digest: sha256(&canonical_value(&binding)?),
            binding,
            entry_count: descriptor.entry_count,
            count: 0,
            next,
            last_path: None,
            seen: BTreeSet::new(),
        })
    }
    pub(crate) fn next_reference(&self) -> Option<&ContentRefV1> {
        self.next.as_ref()
    }
    pub(crate) fn decode_next(
        &mut self,
        bytes: &[u8],
    ) -> Result<Vec<RetirementCleanupEntryV1>, StoreError> {
        let reference = self
            .next
            .as_ref()
            .ok_or_else(|| bad("cleanup chain is already complete"))?;
        check_supplied_catalog_content(reference, bytes, CANONICAL_PAGE_MAX_BYTES)?;
        self.decode_next_verified(bytes)
    }
    fn decode_next_verified(
        &mut self,
        bytes: &[u8],
    ) -> Result<Vec<RetirementCleanupEntryV1>, StoreError> {
        let reference = self
            .next
            .as_ref()
            .ok_or_else(|| bad("cleanup chain is already complete"))?;
        if self.count >= self.entry_count || self.seen.contains(reference.digest()) {
            return Err(bad("cleanup page chain exceeds committed count or cycles"));
        }
        let page: CleanupPageWireV1 = decode(bytes)?;
        if page.encoding != "current_retirement_cleanup_page_v1"
            || page.schema_version != 1
            || page.binding_digest != self.binding_digest.as_str()
            || page.entries.is_empty()
        {
            return Err(bad("cleanup page encoding/binding differs"));
        }
        let count = self
            .count
            .checked_add(page.entries.len() as u64)
            .filter(|count| *count <= self.entry_count)
            .ok_or_else(|| bad("cleanup entries exceed committed count"))?;
        let entries = page
            .entries
            .into_iter()
            .map(CleanupEntryWireV1::checked)
            .collect::<Result<Vec<_>, _>>()?;
        let mut last = self.last_path.as_deref();
        for entry in &entries {
            check_cleanup_entry_v1(entry, &self.binding)?;
            if last.is_some_and(|last| last >= entry.path.as_str()) {
                return Err(bad("cleanup paths are not strictly sorted and unique"));
            }
            last = Some(&entry.path);
        }
        let next = page
            .next
            .map(ContentRefV1::from_value)
            .transpose()
            .map_err(bad)?;
        if (count == self.entry_count) != next.is_none() {
            return Err(bad("cleanup entry count differs"));
        }
        if let Some(next) = &next {
            bounded_reference(next, CANONICAL_PAGE_MAX_BYTES)?;
            if next.digest() == reference.digest() || self.seen.contains(next.digest()) {
                return Err(bad("cleanup page chain exceeds committed count or cycles"));
            }
        }
        self.last_path = last.map(str::to_owned);
        self.seen.insert(reference.digest().clone());
        self.count = count;
        self.next = next;
        Ok(entries)
    }
    pub(crate) fn finish(&self) -> Result<(), StoreError> {
        if self.next.is_some() || self.count != self.entry_count {
            return Err(bad("cleanup entry count differs"));
        }
        Ok(())
    }
}

pub(crate) fn check_cleanup_entry_v1(
    entry: &RetirementCleanupEntryV1,
    binding: &RetirementCleanupBindingV1,
) -> Result<(), StoreError> {
    use keelume_model::current::RetiredGitVersionRoleV1 as Role;
    let role = match entry.role.as_str() {
        "content_chunk" => Role::ContentChunk,
        "artifact" => Role::Artifact,
        "ordinary_base" => Role::OrdinaryBase,
        "retirement_base" => Role::RetirementBase,
        "retirement_anchor" => Role::RetirementAnchor,
        "segment_data" => Role::SegmentData,
        "segment_seal" => Role::SegmentSeal,
        _ => return Err(bad("unknown or protected cleanup file role")),
    };
    check_retirement_file_path(
        &entry.path,
        role,
        &entry.raw_digest,
        binding.source.sequence,
        binding.history_start.ordinal,
    )?;
    if entry.after_rotation && role != Role::SegmentSeal {
        return Err(bad("cleanup path/role/history/availability differs"));
    }
    Ok(())
}

pub(crate) struct RetirementCleanupReadV1 {
    pub(crate) entries: Vec<RetirementCleanupEntryV1>,
    // Exact decoded wire-page boundaries, never a persisted progress cursor.
    pub(crate) page_ranges: Vec<std::ops::Range<usize>>,
    pub(crate) observation: RetainedCatalogObservationV1,
}

impl Store {
    pub(crate) fn preview_retirement_cleanup_layout_v1(
        &self,
        binding: RetirementCleanupBindingV1,
        entries: Vec<RetirementCleanupEntryV1>,
    ) -> Result<RetirementCleanupLayoutV1, StoreError> {
        binding.check(self)?;
        if entries.windows(2).any(|pair| pair[0].path >= pair[1].path) {
            return Err(bad("cleanup paths are not strictly sorted and unique"));
        }
        let mut producer = CleanupPageProducerV1::new(&binding, &entries)?;
        let mut pages = Vec::new();
        while let Some((reference, _)) = producer.next_page()? {
            pages.push(reference);
        }
        let descriptor = producer.descriptor(&binding)?;
        let reference =
            ContentRefV1::new(sha256(&descriptor), descriptor.len() as u64).map_err(bad)?;
        Ok(RetirementCleanupLayoutV1 {
            binding,
            entries,
            pages,
            descriptor,
            reference,
        })
    }

    pub(crate) fn publish_retirement_cleanup_layout_v1(
        &self,
        lease: &WriterLease,
        layout: &RetirementCleanupLayoutV1,
    ) -> Result<RetainedCatalogObservationV1, StoreError> {
        self.validate_writer_lease(lease)?;
        layout.binding.check(self)?;
        let mut observation = RetainedCatalogObservationV1::default();
        let mut producer = CleanupPageProducerV1::new(&layout.binding, &layout.entries)?;
        for expected in &layout.pages {
            let (reference, bytes) = producer
                .next_page()?
                .ok_or_else(|| bad("cleanup publication has fewer pages than preview"))?;
            if &reference != expected {
                return Err(bad("cleanup page differs from preview"));
            }
            let published = publish_bytes(self, lease, &bytes, &mut observation)?;
            if published != reference {
                return Err(bad("cleanup page publication differs"));
            }
        }
        if producer.next_page()?.is_some()
            || producer.descriptor(&layout.binding)? != layout.descriptor
        {
            return Err(bad("cleanup descriptor differs from preview"));
        }
        let reference = publish_bytes(self, lease, &layout.descriptor, &mut observation)?;
        if reference != layout.reference {
            return Err(bad("cleanup publication differs from preview"));
        }
        self.check_retained_catalog_observation_v1(&observation)?;
        Ok(observation)
    }

    pub(crate) fn read_retirement_cleanup_v1(
        &self,
        binding: &RetirementCleanupBindingV1,
        reference: &ContentRefV1,
    ) -> Result<RetirementCleanupReadV1, StoreError> {
        binding.check(self)?;
        let (bytes, source) = read_bounded(self, reference, CANONICAL_CONTROL_MAX_BYTES)?;
        let mut cursor = RetirementCleanupCursorV1::from_verified_bytes(binding.clone(), &bytes)?;
        let mut observation = RetainedCatalogObservationV1::default();
        observation.push(reference.clone(), source);
        let mut entries = Vec::new();
        let mut page_ranges = Vec::new();
        while let Some(reference) = cursor.next_reference().cloned() {
            let (bytes, source) = read_bounded(self, &reference, CANONICAL_PAGE_MAX_BYTES)?;
            let page_start = entries.len();
            entries.extend(cursor.decode_next_verified(&bytes)?);
            page_ranges.push(page_start..entries.len());
            observation.push(reference, source);
        }
        cursor.finish()?;
        self.check_retained_catalog_observation_v1(&observation)?;
        Ok(RetirementCleanupReadV1 {
            entries,
            page_ranges,
            observation,
        })
    }

    pub(crate) fn read_retirement_plan_content_v1(
        &self,
        reference: &ContentRefV1,
    ) -> Result<
        (
            keelume_model::current::CurrentRetirementPlan,
            ContentSourceV1,
        ),
        StoreError,
    > {
        let (bytes, source) = read_bounded(self, reference, CANONICAL_CONTROL_MAX_BYTES)?;
        let plan = keelume_model::current::CurrentRetirementPlan::from_json(&bytes).map_err(bad)?;
        self.check_content_source_v1(&source)?;
        Ok((plan, source))
    }
}

fn bad(detail: impl ToString) -> StoreError {
    StoreError::new(StoreErrorCode::RecoveryRequired, detail.to_string())
}

// Exact Git-version evidence is deliberately separate from cleanup. A decoded
// row neither grants unlink nor proves that a cleanup effect has completed.
use keelume_model::current::{
    RetiredGitFileV1, RetiredGitSegmentPrefixV1, RetiredGitVersionKeyV1, RetiredGitVersionRoleV1,
    RetiredGitVersionV1, RetiredGitVersionsBindingV1,
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RetiredVersionsDescriptorWireV1 {
    encoding: String,
    schema_version: u64,
    binding: Value,
    entry_count: u64,
    first_page: Option<Value>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RetiredVersionsPageWireV1 {
    encoding: String,
    schema_version: u64,
    binding_digest: String,
    entries: Vec<RetiredVersionWireV1>,
    next: Option<Value>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RetiredVersionWireV1 {
    key: RetiredVersionKeyWireV1,
    role: RetiredGitVersionRoleV1,
    retired_file: RetiredFileWireV1,
    segment_prefix: Option<RetiredPrefixWireV1>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RetiredVersionKeyWireV1 {
    path: String,
    mode: u32,
    byte_length: u64,
    raw_digest: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RetiredFileWireV1 {
    byte_length: u64,
    raw_digest: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RetiredPrefixWireV1 {
    start: RetiredStartWireV1,
    through: RetiredCutWireV1,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RetiredStartWireV1 {
    ordinal: u64,
    before: RetiredCutWireV1,
    previous_seal_digest: Option<String>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RetiredCutWireV1 {
    sequence: u64,
    event_digest: Option<String>,
    encoded_byte_count: u64,
}
impl RetiredCutWireV1 {
    fn checked(self) -> Result<CanonicalEventCutV1, StoreError> {
        let cut = CanonicalEventCutV1 {
            sequence: self.sequence,
            event_digest: self
                .event_digest
                .map(Sha256Digest::new)
                .transpose()
                .map_err(bad)?,
            encoded_byte_count: self.encoded_byte_count,
        };
        check_retired_cut(&cut)?;
        Ok(cut)
    }
}

fn check_retired_cut(cut: &CanonicalEventCutV1) -> Result<(), StoreError> {
    if cut.sequence == u64::MAX
        || (cut.sequence == 0) != cut.event_digest.is_none()
        || (cut.sequence == 0) != (cut.encoded_byte_count == 0)
    {
        return Err(bad("retired-version cut shape differs"));
    }
    Ok(())
}

pub(crate) fn check_retired_versions_binding(
    binding: &RetiredGitVersionsBindingV1,
) -> Result<(), StoreError> {
    binding.profile.validate().map_err(bad)?;
    check_retired_cut(&binding.source)?;
    check_retired_cut(&binding.history_before)?;
    let c = &binding.source;
    let h = &binding.history_before;
    if c.sequence == 0
        || h.sequence > c.sequence
        || h.encoded_byte_count > c.encoded_byte_count
        || (h.sequence == c.sequence && h != c)
        || binding.history_start.byte_boundary != 0
        || (h.sequence == 0) != (binding.history_start.ordinal == 0)
    {
        return Err(bad("retired-version C/H binding differs"));
    }
    Ok(())
}

/// Shared physical namespace rule for cleanup rows and retired-version rows.
/// Callers still check their own source binding and effect-specific conditions.
pub(crate) fn check_retirement_file_path(
    path: &str,
    role: RetiredGitVersionRoleV1,
    digest: &Sha256Digest,
    source_sequence: u64,
    history_ordinal: u64,
) -> Result<(), StoreError> {
    use RetiredGitVersionRoleV1 as R;
    keelume_model::RepoRelativePath::new(path).map_err(bad)?;
    let number = |value: &str| value.parse::<u64>().ok().filter(|n| n.to_string() == value);
    let control = |prefix: &str, suffix: &str, raw_name_digest: bool| {
        path.strip_prefix(prefix)
            .and_then(|s| s.strip_suffix(suffix))
            .and_then(|s| s.split_once('-'))
            .is_some_and(|(sequence, name_digest)| {
                number(sequence).is_some_and(|n| n <= source_sequence)
                    && Sha256Digest::new(format!("sha256:{name_digest}")).is_ok()
                    && (!raw_name_digest || name_digest == &digest.as_str()[7..])
            })
    };
    let valid = match role {
        R::ContentChunk => path
            .strip_prefix(".keelume/content-v1/")
            .and_then(|s| s.split_once('/'))
            .is_some_and(|(digest, chunk)| {
                Sha256Digest::new(format!("sha256:{digest}")).is_ok()
                    && chunk.strip_suffix(".raw").is_some_and(|n| {
                        n.parse::<u64>()
                            .is_ok_and(|n| chunk == format!("{n:020}.raw"))
                    })
            }),
        R::Artifact => crate::identity::OPTIONAL_ARTIFACT_ROOTS
            .iter()
            .any(|root| path.starts_with(&format!(".keelume/{root}/"))),
        R::OrdinaryBase => control(".keelume/current-v3/base-", ".json", true),
        R::RetirementBase => control(".keelume/current-v3/retirement-", ".json", true),
        R::RetirementAnchor => control(".keelume/current-v3/retirement-anchor-", ".jsonl", false),
        R::SegmentData => {
            crate::segments::parse_data_path(path).is_some_and(|n| n < history_ordinal)
        }
        R::SegmentSeal => {
            crate::segments::parse_seal_path(path).is_some_and(|n| n < history_ordinal)
        }
    };
    if !valid {
        return Err(bad("retired-version path/role/history differs"));
    }
    Ok(())
}

pub(crate) fn check_retired_version(
    binding: &RetiredGitVersionsBindingV1,
    row: &RetiredGitVersionV1,
) -> Result<(), StoreError> {
    check_retirement_file_path(
        row.key.path.as_str(),
        row.role,
        &row.retired_file.raw_digest,
        binding.source.sequence,
        binding.history_start.ordinal,
    )?;
    if row.key.mode != 0o100644 {
        return Err(bad("retired-version mode is not regular"));
    }
    if row.role == RetiredGitVersionRoleV1::SegmentData {
        let prefix = row
            .segment_prefix
            .as_ref()
            .ok_or_else(|| bad("segment retired-version lacks prefix"))?;
        check_retired_cut(&prefix.start.before)?;
        check_retired_cut(&prefix.through)?;
        if crate::segments::parse_data_path(row.key.path.as_str()) != Some(prefix.start.ordinal)
            || (prefix.start.ordinal == 0) != (prefix.start.before.sequence == 0)
            || (prefix.start.ordinal == 0) != prefix.start.previous_seal_digest.is_none()
            || prefix.through.sequence < prefix.start.before.sequence
            || prefix
                .start
                .before
                .encoded_byte_count
                .checked_add(row.key.byte_length)
                != Some(prefix.through.encoded_byte_count)
            || (row.key.byte_length == 0 && prefix.through != prefix.start.before)
            || (row.key.byte_length != 0 && prefix.through.sequence == prefix.start.before.sequence)
            || prefix.through.sequence > binding.history_before.sequence
            || prefix.through.encoded_byte_count > binding.history_before.encoded_byte_count
            || (prefix.through.sequence == binding.history_before.sequence
                && prefix.through != binding.history_before)
            || row.key.byte_length > row.retired_file.byte_length
            || (row.key.byte_length == row.retired_file.byte_length
                && row.key.raw_digest != row.retired_file.raw_digest)
        {
            return Err(bad("retired-version segment prefix differs"));
        }
    } else if row.segment_prefix.is_some()
        || row.key.byte_length != row.retired_file.byte_length
        || row.key.raw_digest != row.retired_file.raw_digest
    {
        return Err(bad("nonsegment retired-version is not exact"));
    }
    Ok(())
}

impl RetiredVersionWireV1 {
    fn from_row(row: &RetiredGitVersionV1) -> Result<Self, StoreError> {
        serde_json::from_value(serde_json::to_value(row).map_err(bad)?).map_err(bad)
    }
    fn checked(
        self,
        binding: &RetiredGitVersionsBindingV1,
    ) -> Result<RetiredGitVersionV1, StoreError> {
        let row = RetiredGitVersionV1 {
            key: RetiredGitVersionKeyV1 {
                path: keelume_model::RepoRelativePath::new(self.key.path).map_err(bad)?,
                mode: self.key.mode,
                byte_length: self.key.byte_length,
                raw_digest: Sha256Digest::new(self.key.raw_digest).map_err(bad)?,
            },
            role: self.role,
            retired_file: RetiredGitFileV1 {
                byte_length: self.retired_file.byte_length,
                raw_digest: Sha256Digest::new(self.retired_file.raw_digest).map_err(bad)?,
            },
            segment_prefix: self
                .segment_prefix
                .map(|p| {
                    Ok::<_, StoreError>(RetiredGitSegmentPrefixV1 {
                        start: keelume_model::CanonicalSegmentStartV1 {
                            ordinal: p.start.ordinal,
                            before: p.start.before.checked()?,
                            previous_seal_digest: p
                                .start
                                .previous_seal_digest
                                .map(Sha256Digest::new)
                                .transpose()
                                .map_err(bad)?,
                        },
                        through: p.through.checked()?,
                    })
                })
                .transpose()?,
        };
        check_retired_version(binding, &row)?;
        Ok(row)
    }
}

pub(crate) struct RetiredVersionsCursorV1 {
    binding: RetiredGitVersionsBindingV1,
    binding_digest: Sha256Digest,
    entry_count: u64,
    read_count: u64,
    next: Option<ContentRefV1>,
    last: Option<RetiredGitVersionKeyV1>,
    seen: BTreeSet<Sha256Digest>,
}
impl RetiredVersionsCursorV1 {
    pub(crate) fn from_bytes(
        binding: &RetiredGitVersionsBindingV1,
        reference: &ContentRefV1,
        bytes: &[u8],
    ) -> Result<Self, StoreError> {
        check_supplied_retired_content(reference, bytes, CANONICAL_CONTROL_MAX_BYTES)?;
        Self::from_verified_bytes(binding, bytes)
    }
    fn from_verified_bytes(
        binding: &RetiredGitVersionsBindingV1,
        bytes: &[u8],
    ) -> Result<Self, StoreError> {
        check_retired_versions_binding(binding)?;
        let descriptor: RetiredVersionsDescriptorWireV1 = decode(bytes)?;
        if descriptor.encoding != "current_retirement_versions_v1"
            || descriptor.schema_version != 1
            || descriptor.binding != serde_json::to_value(binding).map_err(bad)?
            || (descriptor.entry_count == 0) != descriptor.first_page.is_none()
        {
            return Err(bad("retired-version descriptor binding/count differs"));
        }
        let next = descriptor
            .first_page
            .map(ContentRefV1::from_value)
            .transpose()
            .map_err(bad)?;
        if let Some(next) = &next {
            bounded_reference(next, CANONICAL_PAGE_MAX_BYTES)?;
        }
        Ok(Self {
            binding: binding.clone(),
            binding_digest: sha256(&canonical_value(binding)?),
            entry_count: descriptor.entry_count,
            read_count: 0,
            next,
            last: None,
            seen: BTreeSet::new(),
        })
    }
    pub(crate) fn next_reference(&self) -> Option<&ContentRefV1> {
        self.next.as_ref()
    }
    pub(crate) fn decode_next(
        &mut self,
        bytes: &[u8],
    ) -> Result<Vec<RetiredGitVersionV1>, StoreError> {
        let reference = self
            .next
            .as_ref()
            .ok_or_else(|| bad("retired-version chain already ended"))?;
        check_supplied_retired_content(reference, bytes, CANONICAL_PAGE_MAX_BYTES)?;
        self.decode_next_verified(bytes)
    }
    fn decode_next_verified(
        &mut self,
        bytes: &[u8],
    ) -> Result<Vec<RetiredGitVersionV1>, StoreError> {
        let reference = self
            .next
            .as_ref()
            .ok_or_else(|| bad("retired-version chain already ended"))?;
        if self.read_count >= self.entry_count || self.seen.contains(reference.digest()) {
            return Err(bad("retired-version chain exceeds count or cycles"));
        }
        let page: RetiredVersionsPageWireV1 = decode(bytes)?;
        if page.encoding != "current_retirement_versions_page_v1"
            || page.schema_version != 1
            || page.binding_digest != self.binding_digest.as_str()
            || page.entries.is_empty()
        {
            return Err(bad("retired-version page binding differs"));
        }
        let count = self
            .read_count
            .checked_add(page.entries.len() as u64)
            .ok_or_else(|| bad("retired-version count overflow"))?;
        let next = page
            .next
            .map(ContentRefV1::from_value)
            .transpose()
            .map_err(bad)?;
        if count > self.entry_count || (count == self.entry_count) != next.is_none() {
            return Err(bad("retired-version chain length differs"));
        }
        if let Some(next) = &next {
            bounded_reference(next, CANONICAL_PAGE_MAX_BYTES)?;
            if next == reference || self.seen.contains(next.digest()) {
                return Err(bad("retired-version chain cycles"));
            }
        }
        let rows = page
            .entries
            .into_iter()
            .map(|row| row.checked(&self.binding))
            .collect::<Result<Vec<_>, _>>()?;
        let mut last = self.last.as_ref();
        for row in &rows {
            if last.is_some_and(|last| last >= &row.key) {
                return Err(bad("retired-version keys are not strictly sorted"));
            }
            last = Some(&row.key);
        }
        self.last = last.cloned();
        self.seen.insert(reference.digest().clone());
        self.read_count = count;
        self.next = next;
        Ok(rows)
    }
    pub(crate) fn finish(self) -> Result<(), StoreError> {
        if self.next.is_some() || self.read_count != self.entry_count {
            return Err(bad("retired-version chain incomplete"));
        }
        Ok(())
    }
}

fn check_supplied_retired_content(
    reference: &ContentRefV1,
    bytes: &[u8],
    limit: u64,
) -> Result<(), StoreError> {
    bounded_reference(reference, limit)?;
    if bytes.len() as u64 != reference.byte_length() || sha256(bytes) != *reference.digest() {
        return Err(bad("retired-version supplied content differs"));
    }
    Ok(())
}

pub(crate) struct RetiredVersionsLayoutV1 {
    binding: RetiredGitVersionsBindingV1,
    rows: Vec<RetiredGitVersionV1>,
    pages: Vec<ContentRefV1>,
    descriptor: Vec<u8>,
    reference: ContentRefV1,
}
impl RetiredVersionsLayoutV1 {
    pub(crate) fn rows(&self) -> &[RetiredGitVersionV1] {
        &self.rows
    }
    pub(crate) fn reference(&self) -> &ContentRefV1 {
        &self.reference
    }
    pub(crate) fn content_references(&self) -> impl Iterator<Item = &ContentRefV1> {
        self.pages.iter().chain(std::iter::once(&self.reference))
    }
    pub(crate) fn new(
        binding: RetiredGitVersionsBindingV1,
        rows: Vec<RetiredGitVersionV1>,
    ) -> Result<Self, StoreError> {
        check_retired_versions_binding(&binding)?;
        if rows.windows(2).any(|pair| pair[0].key >= pair[1].key) {
            return Err(bad("retired-version keys are not strictly sorted"));
        }
        for row in &rows {
            check_retired_version(&binding, row)?;
        }
        let mut producer = RetiredVersionsPageProducerV1::new(&binding, &rows)?;
        let mut pages = Vec::new();
        while let Some((reference, _)) = producer.next_page()? {
            pages.push(reference);
        }
        let descriptor = producer.descriptor(&binding)?;
        let reference =
            ContentRefV1::new(sha256(&descriptor), descriptor.len() as u64).map_err(bad)?;
        Ok(Self {
            binding,
            rows,
            pages,
            descriptor,
            reference,
        })
    }
}

struct RetiredVersionsPageProducerV1<'a> {
    rows: &'a [RetiredGitVersionV1],
    remaining: usize,
    binding_digest: Sha256Digest,
    next: Option<ContentRefV1>,
    page_limit: u64,
}
impl<'a> RetiredVersionsPageProducerV1<'a> {
    fn new(
        binding: &RetiredGitVersionsBindingV1,
        rows: &'a [RetiredGitVersionV1],
    ) -> Result<Self, StoreError> {
        Ok(Self {
            rows,
            remaining: rows.len(),
            binding_digest: sha256(&canonical_value(binding)?),
            next: None,
            page_limit: CANONICAL_PAGE_MAX_BYTES,
        })
    }
    fn next_page(&mut self) -> Result<Option<(ContentRefV1, Vec<u8>)>, StoreError> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let mut page = RetiredVersionsPageWireV1 {
            encoding: "current_retirement_versions_page_v1".into(),
            schema_version: 1,
            binding_digest: self.binding_digest.as_str().into(),
            entries: Vec::new(),
            next: self
                .next
                .as_ref()
                .map(serde_json::to_value)
                .transpose()
                .map_err(bad)?,
        };
        let mut length = canonical_value(&page)?.len() as u64;
        while self.remaining > 0 {
            let row = RetiredVersionWireV1::from_row(&self.rows[self.remaining - 1])?;
            let added = (canonical_value(&row)?.len() as u64)
                .checked_add(u64::from(!page.entries.is_empty()))
                .ok_or_else(|| bad("retired-version length overflow"))?;
            let next = length.checked_add(added);
            if next.is_none_or(|n| n > self.page_limit) {
                if page.entries.is_empty() {
                    return Err(bad("retired-version row exceeds page bound"));
                }
                break;
            }
            length = next.expect("bounded length");
            page.entries.push(row);
            self.remaining -= 1;
        }
        page.entries.reverse();
        let bytes = canonical_value(&page)?;
        if bytes.len() as u64 != length || length > self.page_limit {
            return Err(bad("retired-version page encoded bound differs"));
        }
        let reference = ContentRefV1::new(sha256(&bytes), length).map_err(bad)?;
        self.next = Some(reference.clone());
        Ok(Some((reference, bytes)))
    }
    fn descriptor(&self, binding: &RetiredGitVersionsBindingV1) -> Result<Vec<u8>, StoreError> {
        if self.remaining != 0 {
            return Err(bad("retired-version descriptor before pages"));
        }
        let bytes = canonical_value(&RetiredVersionsDescriptorWireV1 {
            encoding: "current_retirement_versions_v1".into(),
            schema_version: 1,
            binding: serde_json::to_value(binding).map_err(bad)?,
            entry_count: self.rows.len() as u64,
            first_page: self
                .next
                .as_ref()
                .map(serde_json::to_value)
                .transpose()
                .map_err(bad)?,
        })?;
        if bytes.len() as u64 > CANONICAL_CONTROL_MAX_BYTES {
            return Err(bad("retired-version descriptor exceeds control bound"));
        }
        Ok(bytes)
    }
}

impl Store {
    pub(crate) fn publish_retired_versions_layout_v1(
        &self,
        lease: &WriterLease,
        layout: &RetiredVersionsLayoutV1,
    ) -> Result<RetainedCatalogObservationV1, StoreError> {
        self.validate_writer_lease(lease)?;
        self.validate_project_binding()?;
        let DeclarationPayload::Project(project) = &self.project_artifact().payload else {
            return Err(bad("retired-version project absent"));
        };
        if &layout.binding.generation_id != self.generation_id()
            || layout.binding.project_id != project.id
        {
            return Err(bad("retired-version publication binding differs"));
        }
        let mut observation = RetainedCatalogObservationV1::default();
        let mut producer = RetiredVersionsPageProducerV1::new(&layout.binding, &layout.rows)?;
        for expected in &layout.pages {
            let (reference, bytes) = producer
                .next_page()?
                .ok_or_else(|| bad("retired-version publication missing page"))?;
            if &reference != expected
                || publish_bytes(self, lease, &bytes, &mut observation)? != reference
            {
                return Err(bad("retired-version page publication differs"));
            }
        }
        if producer.next_page()?.is_some()
            || producer.descriptor(&layout.binding)? != layout.descriptor
        {
            return Err(bad("retired-version descriptor publication differs"));
        }
        if publish_bytes(self, lease, &layout.descriptor, &mut observation)? != layout.reference {
            return Err(bad("retired-version reference differs"));
        }
        self.check_retained_catalog_observation_v1(&observation)?;
        Ok(observation)
    }
    pub(crate) fn read_retired_versions_v1(
        &self,
        binding: &RetiredGitVersionsBindingV1,
        reference: &ContentRefV1,
        demanded: &BTreeSet<RetiredGitVersionKeyV1>,
    ) -> Result<(Vec<RetiredGitVersionV1>, RetainedCatalogObservationV1), StoreError> {
        let (bytes, source) = read_bounded(self, reference, CANONICAL_CONTROL_MAX_BYTES)?;
        let mut cursor = RetiredVersionsCursorV1::from_verified_bytes(binding, &bytes)?;
        let mut observation = RetainedCatalogObservationV1::default();
        observation.push(reference.clone(), source);
        let mut rows = Vec::new();
        while let Some(reference) = cursor.next_reference().cloned() {
            let (bytes, source) = read_bounded(self, &reference, CANONICAL_PAGE_MAX_BYTES)?;
            rows.extend(
                cursor
                    .decode_next_verified(&bytes)?
                    .into_iter()
                    .filter(|row| demanded.contains(&row.key)),
            );
            observation.push(reference, source);
        }
        cursor.finish()?;
        self.check_retained_catalog_observation_v1(&observation)?;
        Ok((rows, observation))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        StoreRoot,
        artifact::ArtifactDraft,
        event_codec::{draft_preimage, stored_preimage},
    };
    use keelume_model::{
        DeclaredRef, ModelSchemaVersion, OperationEpoch, Project, ValidatedText,
        artifact::ProjectInitBinding,
        canonical::{CanonicalJson, CanonicalPayload},
        current::{BeforeRoots, CurrentEventPayload, OwnerDelta, OwnerRoot, profile::CurrentOwner},
        event::OperationKey,
    };
    use serde_json::json;
    use std::fs;

    fn fixture() -> (tempfile::TempDir, Store, WriterLease) {
        let directory = tempfile::tempdir().unwrap();
        let initial = ArtifactDraft {
            protocol: NG_PROTOCOL.into(),
            generation_id: GenerationId::new(sha256(b"retained physical fixture").as_str())
                .unwrap(),
            plan_candidate_publication: None,
            work_package_candidate_publication: None,
            project_init: Some(ProjectInitBinding {
                operation_id: sha256(b"retained init"),
                actor_reference: DeclaredRef::new("physical-fixture").unwrap(),
                provenance: vec![],
            }),
            payload: DeclarationPayload::Project(Project {
                schema_version: ModelSchemaVersion::V1,
                id: ProjectId::new("P").unwrap(),
                name: ValidatedText::new("Retained physical fixture").unwrap(),
            }),
            semantic_json: CanonicalJson::new(b"{}".to_vec()).unwrap(),
            markdown_body: "# Physical catalog fixture\n".into(),
        };
        let (store, lease) =
            Store::initialize(StoreRoot::new(directory.path().to_owned()), initial).unwrap();
        (directory, store, lease)
    }

    fn address(store: &Store, number: u64) -> OperationAddress {
        OperationAddress::Public(OperationKey {
            generation_id: store.generation_id().clone(),
            operation_epoch: OperationEpoch::INITIAL,
            operation_id: sha256(format!("catalog-operation-{number}").as_bytes()),
        })
    }

    // Synthetic well-encoded physical originals only. No current acquisition,
    // B/E membership, owner admission or public retirement is established.
    fn originals(
        store: &Store,
        lease: &WriterLease,
        addresses: &[OperationAddress],
    ) -> (RetainedCatalogBindingV1, Vec<RetainedOperationEntryV1>) {
        let profile = CurrentProfile::bootstrap();
        let roots = vec![OwnerRoot {
            owner: CurrentOwner::Bootstrap,
            root: sha256(b"owner"),
        }];
        let mut previous = None;
        let mut total = 0_u64;
        let mut entries = Vec::new();
        for (index, address) in addresses.iter().enumerate() {
            let payload = CurrentEventPayload {
                payload_version: 3,
                profile: profile.clone(),
                operation_address: address.clone(),
                route: ValidatedText::new("catalog_fixture").unwrap(),
                request_fingerprint: sha256(format!("request-{index}").as_bytes()),
                before_roots: BeforeRoots::Initialized(roots.clone()),
                after_roots: roots.clone(),
                deltas: vec![OwnerDelta {
                    owner: CurrentOwner::Bootstrap,
                    delta_version: 3,
                    payload: CanonicalPayload::from_value(json!({"physical":true})).unwrap(),
                }],
                first_result: CanonicalPayload::from_value(json!({"physical":true})).unwrap(),
            };
            let body = payload.to_body_payload().unwrap();
            let mut observation = RetainedCatalogObservationV1::default();
            let body_ref = publish_bytes(store, lease, body.as_bytes(), &mut observation).unwrap();
            let envelope = CurrentEventEnvelopeV1::new(&payload, body_ref).unwrap();
            let mut event = StoredEvent {
                schema_version: 1,
                protocol: NG_PROTOCOL.into(),
                generation_id: store.generation_id().clone(),
                sequence: index as u64 + 1,
                previous_digest: previous.clone(),
                operation_id: address.operation().operation_id.clone(),
                draft_digest: sha256(b"placeholder"),
                actor: DeclaredRef::new("physical-fixture").unwrap(),
                action: ValidatedText::new("catalog_fixture").unwrap(),
                subjects: vec![],
                artifacts: vec![],
                payload: envelope.to_payload().unwrap(),
                event_digest: sha256(b"placeholder"),
            };
            event.draft_digest = sha256(
                &draft_preimage(
                    &event.protocol,
                    &event.generation_id,
                    &event.actor,
                    &event.action,
                    &event.subjects,
                    &event.artifacts,
                    &event.payload,
                )
                .unwrap(),
            );
            event.event_digest = sha256(&stored_preimage(&event).unwrap());
            previous = Some(event.event_digest.clone());
            let mut bytes = canonical_value(&event).unwrap();
            bytes.push(b'\n');
            total += bytes.len() as u64;
            let original_event = publish_bytes(store, lease, &bytes, &mut observation).unwrap();
            entries.push(RetainedOperationEntryV1 {
                address: address.clone(),
                original_event,
            });
        }
        let binding = RetainedCatalogBindingV1::new(
            store,
            &profile,
            &CanonicalEventCutV1 {
                sequence: addresses.len() as u64,
                event_digest: previous,
                encoded_byte_count: total,
            },
        )
        .unwrap();
        (binding, entries)
    }

    #[test]
    fn retired_versions_pages_preserve_exact_keys_and_reject_missing_content() {
        let (_directory, store, lease) = fixture();
        let binding = RetiredGitVersionsBindingV1 {
            generation_id: store.generation_id().clone(),
            project_id: ProjectId::new("P").unwrap(),
            profile: CurrentProfile::bootstrap(),
            source: CanonicalEventCutV1 {
                sequence: 5,
                event_digest: Some(sha256(b"C")),
                encoded_byte_count: 500,
            },
            history_before: CanonicalEventCutV1 {
                sequence: 3,
                event_digest: Some(sha256(b"H")),
                encoded_byte_count: 300,
            },
            history_start: keelume_model::CanonicalSegmentPositionV1 {
                ordinal: 2,
                byte_boundary: 0,
            },
        };
        // Synthetic physical facts only; this does not establish membership
        // or prove a real prefix join. Two versions of one path stay distinct.
        let rows = [100, 200]
            .into_iter()
            .map(|length| RetiredGitVersionV1 {
                key: RetiredGitVersionKeyV1 {
                    path: keelume_model::RepoRelativePath::new(crate::segments::data_relative(0))
                        .unwrap(),
                    mode: 0o100644,
                    byte_length: length,
                    raw_digest: sha256(format!("prefix-{length}").as_bytes()),
                },
                role: RetiredGitVersionRoleV1::SegmentData,
                retired_file: RetiredGitFileV1 {
                    byte_length: 250,
                    raw_digest: sha256(b"retired-file"),
                },
                segment_prefix: Some(RetiredGitSegmentPrefixV1 {
                    start: keelume_model::CanonicalSegmentStartV1 {
                        ordinal: 0,
                        before: CanonicalEventCutV1 {
                            sequence: 0,
                            event_digest: None,
                            encoded_byte_count: 0,
                        },
                        previous_seal_digest: None,
                    },
                    through: CanonicalEventCutV1 {
                        sequence: length / 100,
                        event_digest: Some(sha256(format!("through-{length}").as_bytes())),
                        encoded_byte_count: length,
                    },
                }),
            })
            .collect::<Vec<_>>();
        let demanded = rows
            .iter()
            .map(|row| row.key.clone())
            .collect::<BTreeSet<_>>();
        let layout = RetiredVersionsLayoutV1::new(binding.clone(), rows.clone()).unwrap();
        assert!(
            RetiredVersionsCursorV1::from_bytes(&binding, layout.reference(), &layout.descriptor)
                .unwrap()
                .finish()
                .is_err()
        );
        store
            .publish_retired_versions_layout_v1(&lease, &layout)
            .unwrap();
        let (decoded, _) = store
            .read_retired_versions_v1(&binding, layout.reference(), &demanded)
            .unwrap();
        assert_eq!(decoded, rows);
        let mut absent = rows[0].key.clone();
        absent.raw_digest = sha256(b"not a retained Git version");
        let subset = BTreeSet::from([rows[1].key.clone(), absent]);
        let (selected, _) = store
            .read_retired_versions_v1(&binding, layout.reference(), &subset)
            .unwrap();
        assert_eq!(selected, rows[1..]);
        let mut producer = RetiredVersionsPageProducerV1::new(&binding, &rows).unwrap();
        producer.page_limit = 1100;
        let mut pages = BTreeMap::new();
        while let Some((reference, bytes)) = producer.next_page().unwrap() {
            pages.insert(reference.digest().clone(), bytes);
        }
        assert_eq!(pages.len(), 2);
        let descriptor = producer.descriptor(&binding).unwrap();
        let reference = ContentRefV1::new(sha256(&descriptor), descriptor.len() as u64).unwrap();
        let mut cursor =
            RetiredVersionsCursorV1::from_bytes(&binding, &reference, &descriptor).unwrap();
        let first = cursor.next_reference().unwrap().clone();
        assert!(cursor.decode_next(b"{}").is_err());
        assert_eq!(cursor.next_reference(), Some(&first));
        let mut actual = Vec::new();
        while let Some(next) = cursor.next_reference().cloned() {
            actual.extend(cursor.decode_next(&pages[next.digest()]).unwrap());
        }
        cursor.finish().unwrap();
        assert_eq!(actual, rows);
        let mut changed = binding.clone();
        changed.project_id = ProjectId::new("Q").unwrap();
        assert!(RetiredVersionsCursorV1::from_bytes(&changed, &reference, &descriptor).is_err());
        let mut omitted: Value = serde_json::from_slice(&descriptor).unwrap();
        omitted.as_object_mut().unwrap().remove("first_page");
        let omitted = canonical_value(&omitted).unwrap();
        assert!(
            RetiredVersionsCursorV1::from_bytes(
                &binding,
                &ContentRefV1::new(sha256(&omitted), omitted.len() as u64).unwrap(),
                &omitted
            )
            .is_err()
        );
        let mut duplicate = rows.clone();
        duplicate.push(rows[1].clone());
        assert!(RetiredVersionsLayoutV1::new(binding.clone(), duplicate).is_err());
        let mut protected = rows[0].clone();
        protected.key.path = keelume_model::RepoRelativePath::new(".keelume/project.md").unwrap();
        assert!(RetiredVersionsLayoutV1::new(binding.clone(), vec![protected]).is_err());
        let missing = layout.pages.first().unwrap();
        std::fs::remove_file(store.content_chunk_path_v1(missing, 0).unwrap()).unwrap();
        assert!(
            store
                .read_retired_versions_v1(&binding, layout.reference(), &demanded)
                .is_err()
        );
        let empty = RetiredVersionsLayoutV1::new(binding.clone(), vec![]).unwrap();
        RetiredVersionsCursorV1::from_bytes(&binding, empty.reference(), &empty.descriptor)
            .unwrap()
            .finish()
            .unwrap();
    }

    #[test]
    fn pure_catalog_preview_needs_no_store_or_existing_contents() {
        let generation_id = GenerationId::new(sha256(b"unpublished generation").as_str()).unwrap();
        let binding = RetainedCatalogBindingV1 {
            protocol: NG_PROTOCOL.into(),
            project_id: ProjectId::new("P").unwrap(),
            project_raw_digest: sha256(b"unpublished project"),
            generation_id: generation_id.clone(),
            profile: CurrentProfile::bootstrap(),
            source_cut: CanonicalEventCutV1 {
                sequence: 2,
                event_digest: Some(sha256(b"source event")),
                encoded_byte_count: 10_000,
            },
        };
        let entries = (1..=2)
            .map(|number| RetainedOperationEntryV1 {
                address: OperationAddress::Public(OperationKey {
                    generation_id: generation_id.clone(),
                    operation_epoch: OperationEpoch::INITIAL,
                    operation_id: sha256(format!("pure-{number}").as_bytes()),
                }),
                original_event: ContentRefV1::new(
                    sha256(format!("unpublished original-{number}").as_bytes()),
                    100,
                )
                .unwrap(),
            })
            .collect();
        // Probe setup is thread-local only; the path is never opened/created.
        let probe = crate::fsops::StoreIoProbe::start(std::path::Path::new(
            "/keelume-pure-retention-preview/.runtime",
        ))
        .unwrap();
        let layout = layout_catalog(&binding, entries, 1024).unwrap();
        assert_eq!(layout.entries().count(), 2);
        assert!(layout.page_count() > 0);
        assert!(layout.largest_page_bytes() <= 1024);
        assert_eq!(
            layout.reference(),
            &ContentRefV1::new(sha256(&layout.descriptor), layout.descriptor.len() as u64).unwrap(),
        );
        let mut replay =
            CatalogPageProducerV1::new(&layout.binding, &layout.ranked, layout.page_limit).unwrap();
        for expected in &layout.pages {
            let (actual, bytes) = replay.next_page().unwrap().unwrap();
            assert_eq!(&actual, expected);
            assert_eq!(actual.digest(), &sha256(&bytes));
        }
        assert!(replay.next_page().unwrap().is_none());
        assert_eq!(replay.descriptor(&binding).unwrap(), layout.descriptor);
        let work = probe.snapshot();
        assert_eq!(work.metadata_calls, 0);
        assert_eq!(work.directory_reads, 0);
        assert_eq!(work.completed_reads, 0);
        assert_eq!(work.failed_reads, 0);
        assert_eq!(work.write_chunks, 0);
        assert_eq!(work.sync_attempts, 0);
    }

    #[test]
    fn bounded_catalog_roundtrip_and_missing_page_never_becomes_absence() {
        let (_directory, store, lease) = fixture();
        let selected_bucket = bucket(&address(&store, 0)).unwrap();
        let addresses = (0..100_000)
            .map(|number| address(&store, number))
            .filter(|address| bucket(address).unwrap() == selected_bucket)
            .take(4)
            .collect::<Vec<_>>();
        assert_eq!(addresses.len(), 4);
        let (binding, entries) = originals(&store, &lease, &addresses);
        let layout = layout_catalog(&binding, entries, 1024).unwrap();
        let expected = layout.reference().clone();
        let publication = publish_layout(&store, &lease, &layout).unwrap();
        assert_eq!(publication.reference, expected);
        for reference in layout.content_references() {
            assert!(
                publication
                    .observation
                    .references()
                    .any(|actual| actual == reference)
            );
        }
        store
            .check_retained_catalog_observation_v1(&publication.observation)
            .unwrap();
        let catalog = store
            .read_retained_catalog_v1(&publication.reference, &binding)
            .unwrap();
        assert_eq!(catalog.entry_count, 4);
        assert!(catalog.buckets[selected_bucket as usize].page_count > 1);
        let missing = (100_000..200_000)
            .map(|number| address(&store, number))
            .find(|address| bucket(address).unwrap() == selected_bucket)
            .unwrap();
        let requested = vec![addresses[2].clone(), missing.clone(), addresses[2].clone()];
        let lookup = store
            .lookup_retained_catalog_v1(&catalog, &requested)
            .unwrap();
        assert_eq!(
            lookup.originals[0].as_ref().unwrap().entry.address,
            addresses[2]
        );
        assert!(lookup.originals[1].is_none());
        assert_eq!(
            lookup.originals[0].as_ref().unwrap().event,
            lookup.originals[2].as_ref().unwrap().event
        );
        let (all, observation) = store.read_retained_catalog_entries_v1(&catalog).unwrap();
        let (descriptor_bytes, _) =
            read_bounded(&store, &catalog.reference, CANONICAL_CONTROL_MAX_BYTES).unwrap();
        let mut supplied = RetainedCatalogCursorV1::from_bytes(
            binding.clone(),
            &catalog.reference,
            &descriptor_bytes,
        )
        .unwrap();
        assert!(supplied.finish().is_err());
        let mut supplied_entries = Vec::new();
        while let Some(reference) = supplied.next_reference().cloned() {
            let (bytes, _) = read_bounded(&store, &reference, CANONICAL_PAGE_MAX_BYTES).unwrap();
            supplied_entries.extend(supplied.decode_next(&bytes).unwrap());
        }
        supplied.finish().unwrap();
        assert_eq!(supplied_entries, all);
        for entry in &supplied_entries {
            let (bytes, _) =
                read_bounded(&store, &entry.original_event, CANONICAL_CONTROL_MAX_BYTES).unwrap();
            let decoded = supplied.decode_original(entry, &bytes).unwrap();
            let (live, _) = read_original(&store, &binding, entry).unwrap();
            assert_eq!(decoded.event, live.event);
            assert_eq!(decoded.envelope, live.envelope);
        }
        let mut wrong_entry = supplied_entries[0].clone();
        wrong_entry.address = address(&store, 999_999);
        let (bytes, _) = read_bounded(
            &store,
            &wrong_entry.original_event,
            CANONICAL_CONTROL_MAX_BYTES,
        )
        .unwrap();
        assert!(supplied.decode_original(&wrong_entry, &bytes).is_err());
        assert_eq!(all.len(), 4);
        store
            .check_retained_catalog_observation_v1(&observation)
            .unwrap();
        let last = catalog.buckets[selected_bucket as usize]
            .last_page
            .as_ref()
            .unwrap();
        let (bytes, _) = read_bounded(&store, last, CANONICAL_PAGE_MAX_BYTES).unwrap();
        let page: PageWire = decode(&bytes).unwrap();
        let earlier = ContentRefV1::from_value(page.previous.unwrap()).unwrap();
        fs::remove_file(store.content_chunk_path_v1(&earlier, 0).unwrap()).unwrap();
        assert!(
            store
                .check_retained_catalog_observation_v1(&observation)
                .is_err()
        );
        assert!(store.read_retained_catalog_entries_v1(&catalog).is_err());
        assert!(
            store
                .lookup_retained_catalog_v1(&catalog, &[missing])
                .is_err()
        );
        assert!(
            store
                .lookup_retained_catalog_v1(&catalog, &addresses[..1])
                .is_err()
        );
    }

    #[test]
    fn duplicates_wrong_original_binding_and_changed_sources_are_rejected() {
        let (_directory, store, lease) = fixture();
        let addresses = vec![address(&store, 1), address(&store, 2)];
        let (binding, entries) = originals(&store, &lease, &addresses);
        assert!(
            store
                .preview_retained_catalog_v1(&binding, vec![entries[0].clone(), entries[0].clone()])
                .is_err()
        );
        let mut wrong = entries[0].clone();
        wrong.address = address(&store, 999_999);
        let wrong_layout = store
            .preview_retained_catalog_v1(&binding, vec![wrong])
            .unwrap();
        assert!(
            store
                .publish_retained_catalog_layout_v1(&lease, &wrong_layout)
                .is_err()
        );
        let layout = store
            .preview_retained_catalog_v1(&binding, entries.clone())
            .unwrap();
        let publication = store
            .publish_retained_catalog_layout_v1(&lease, &layout)
            .unwrap();
        let mut wrong_cut = binding.clone();
        wrong_cut.source_cut.event_digest = Some(sha256(b"other C"));
        assert!(
            store
                .read_retained_catalog_v1(&publication.reference, &wrong_cut)
                .is_err()
        );
        let catalog = store
            .read_retained_catalog_v1(&publication.reference, &binding)
            .unwrap();
        let lookup = store
            .lookup_retained_catalog_v1(&catalog, &addresses[..1])
            .unwrap();
        let path = store
            .content_chunk_path_v1(&entries[0].original_event, 0)
            .unwrap();
        fs::write(path, b"replaced").unwrap();
        assert!(
            store
                .check_retained_catalog_observation_v1(&lookup.observation)
                .is_err()
        );
        assert!(
            store
                .lookup_retained_catalog_v1(&catalog, &addresses[..1])
                .is_err()
        );
    }

    #[test]
    fn strict_catalog_codec_requires_nullable_fields_and_rejects_duplicates() {
        assert!(decode::<HeadWire>(br#"{"entry_count":0,"page_count":0}"#).is_err());
        assert!(
            decode::<HeadWire>(
                br#"{"entry_count":0,"entry_count":0,"last_page":null,"page_count":0}"#
            )
            .is_err()
        );
        assert!(
            decode::<HeadWire>(br#"{"entry_count":0,"extra":0,"last_page":null,"page_count":0}"#)
                .is_err()
        );
        let head: HeadWire =
            decode(br#"{"entry_count":0,"last_page":null,"page_count":0}"#).unwrap();
        assert!(head.checked().is_ok());
    }
}
