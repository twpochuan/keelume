//! Current Attempt content acquisition and publication at one checked source cut.
//! Receives qualified owner facts; it does not open legacy Planning services.
use crate::error::AppError;
use keelume_engine::attempt::live::retirement::{
    AttemptRetirementSeedEntryV1, AttemptRetirementSeedPageV1, AttemptRetirementSeedsDescriptorV1,
};
use keelume_engine::attempt::live::{AttemptContentV1, AttemptRecordLinkV1, AttemptRecordSeedV1};
use keelume_store::Store;
use std::collections::BTreeMap;

/// Originals acquired for one current view or one explicitly requested history
/// page. Ordinary event contents are released after reduction. B and requested
/// historical-seed contents share this loader's acquisition lifetime. Historical
/// records share the latest reconstructed prefix per Attempt within this read;
/// the complete B owner is shared without encoding per-current-record subsets.
#[derive(Default)]
pub(crate) struct AttemptOriginalsV1 {
    reads: Vec<keelume_store::content::ContentReadV1>,
    publications: Vec<keelume_store::content::ContentPublicationV1>,
    events: Vec<keelume_store::current_state::CurrentResolvedEventObservationV1>,
    historical: std::collections::BTreeMap<
        keelume_model::AttemptId,
        keelume_engine::attempt::live::AttemptHistoricalRecordV1,
    >,
    retirement_boundary: Option<std::sync::Arc<AttemptRetirementBoundaryV1>>,
    retirement_seed_buckets:
        BTreeMap<usize, BTreeMap<AttemptRecordLinkV1, AttemptRetirementSeedEntryV1>>,
    retirement_seeds: BTreeMap<AttemptRecordLinkV1, AttemptRecordSeedV1>,
    retirement_contents: BTreeMap<keelume_model::Sha256Digest, AttemptContentV1>,
}

/// Prepared by the upper App acquisition layer. Current and Boundary seeds
/// still require complete target-original validation by the consumer.
pub(crate) enum AttemptReconstructionBasisV1 {
    Current(keelume_engine::attempt::live::AttemptRecordSeedV1),
    Boundary(std::sync::Arc<AttemptRetirementBoundaryV1>),
    Originals,
}

/// One complete B owner and its same-cut physical observations. This is not
/// a new owner encoding, a historical operation table, or a cross-cut cache.
pub(crate) struct AttemptRetirementBoundaryV1 {
    source: keelume_store::current_state::CurrentAcquisitionV2,
    owner_reference: keelume_model::canonical::ContentRefV1,
    plan_reference: keelume_model::canonical::ContentRefV1,
    seeds: AttemptRetirementSeedsDescriptorV1,
    owner: keelume_engine::attempt::live::AttemptCurrentV2,
    work_package: keelume_engine::work_package_spec::live::WorkPackageCurrentV2,
    artifacts: Vec<keelume_store::current_state::CurrentArtifactInspectionV2>,
}

impl AttemptRetirementBoundaryV1 {
    fn check_source(
        &self,
        source: &keelume_store::current_state::CurrentAcquisitionV2,
    ) -> Result<(), AppError> {
        if !self.source.shares_observation_with(source) {
            return Err(AppError::cli(
                "read_source_changed",
                "Attempt retirement boundary belongs to another acquisition",
            ));
        }
        let membership = source.retirement_membership_v1().ok_or_else(|| {
            AppError::cli(
                "read_source_changed",
                "Attempt retirement boundary lost its B/E membership",
            )
        })?;
        let states = membership.boundary_owner_states();
        let references = membership.boundary_owner_references();
        if states.len() != references.len() {
            return Err(AppError::cli(
                "recovery_required",
                "retirement owner states and content references differ",
            ));
        }
        let mut attempts = states.iter().zip(references).filter(|(state, _)| {
            state.owner == keelume_model::current::profile::CurrentOwner::Attempt
        });
        let Some((state, reference)) = attempts.next() else {
            return Err(AppError::cli(
                "recovery_required",
                "retirement boundary lacks its Attempt owner",
            ));
        };
        if attempts.next().is_some()
            || reference != &self.owner_reference
            || membership.plan() != &self.plan_reference
            || self.owner.root() != &state.root
            || self.owner.generation_id() != &source.cut().generation_id
        {
            return Err(AppError::cli(
                "recovery_required",
                "restored Attempt boundary differs from its exact B owner",
            ));
        }
        let work_package_state = states
            .iter()
            .find(|state| state.owner == keelume_model::current::profile::CurrentOwner::WorkPackage)
            .ok_or_else(|| {
                AppError::cli(
                    "recovery_required",
                    "Attempt boundary lacks its WorkPackage owner",
                )
            })?;
        if self.work_package.root() != &work_package_state.root
            || self.work_package.generation_id() != &source.cut().generation_id
        {
            return Err(AppError::cli(
                "recovery_required",
                "Attempt boundary WorkPackage differs from its B cut",
            ));
        }
        Ok(())
    }
}

impl AttemptOriginalsV1 {
    /// The acquisition coordinator may reuse only this loader's same-source
    /// result. It cannot promote an opaque content reference into membership.
    pub(crate) fn retirement_boundary_v1(
        &self,
        source: &keelume_store::current_state::CurrentAcquisitionV2,
    ) -> Result<Option<std::sync::Arc<AttemptRetirementBoundaryV1>>, AppError> {
        self.retirement_boundary
            .as_ref()
            .map(|boundary| {
                boundary.check_source(source)?;
                Ok(std::sync::Arc::clone(boundary))
            })
            .transpose()
    }

    /// Store the complete owner produced by the existing App restoration
    /// path, including pending Save validation and its artifact observations.
    pub(crate) fn retain_retirement_boundary_v1(
        &mut self,
        source: &keelume_store::current_state::CurrentAcquisitionV2,
        owner_reference: keelume_model::canonical::ContentRefV1,
        owner: keelume_engine::attempt::live::AttemptCurrentV2,
        work_package: keelume_engine::work_package_spec::live::WorkPackageCurrentV2,
        artifacts: Vec<keelume_store::current_state::CurrentArtifactInspectionV2>,
        seeds: AttemptRetirementSeedsDescriptorV1,
    ) -> Result<std::sync::Arc<AttemptRetirementBoundaryV1>, AppError> {
        if self.retirement_boundary.is_some() {
            return Err(AppError::cli(
                "recovery_required",
                "Attempt retirement boundary was already restored for this loader",
            ));
        }
        let membership = source.retirement_membership_v1().ok_or_else(|| {
            AppError::cli(
                "recovery_required",
                "Attempt seeds lack real B/E membership",
            )
        })?;
        if seeds.count() > membership.source_cut().sequence {
            return Err(AppError::cli(
                "recovery_required",
                "Attempt seed count exceeds its source cut",
            ));
        }
        let boundary = std::sync::Arc::new(AttemptRetirementBoundaryV1 {
            source: source.clone(),
            owner_reference,
            plan_reference: membership.plan().clone(),
            seeds,
            owner,
            work_package,
            artifacts,
        });
        boundary.check_source(source)?;
        self.retirement_boundary = Some(std::sync::Arc::clone(&boundary));
        Ok(boundary)
    }

    fn retirement_content_v1(
        &mut self,
        store: &Store,
        reference: &keelume_model::canonical::ContentRefV1,
    ) -> Result<AttemptContentV1, AppError> {
        if let Some(content) = self.retirement_contents.get(reference.digest()) {
            if content.reference() != reference {
                return Err(AppError::cli(
                    "recovery_required",
                    "Attempt retirement content descriptor changed",
                ));
            }
            return Ok(content.clone());
        }
        let content = self.content(store, reference)?;
        self.retirement_contents
            .insert(reference.digest().clone(), content.clone());
        Ok(content)
    }

    /// B and explicitly requested subset contents share one acquisition pool.
    /// Ordinary event request bytes keep their existing, shorter lifetime.
    pub(crate) fn retirement_contents_v1(
        &mut self,
        store: &Store,
        references: &[keelume_model::canonical::ContentRefV1],
    ) -> Result<Vec<AttemptContentV1>, AppError> {
        let mut unique = BTreeMap::new();
        for reference in references {
            let content = self.retirement_content_v1(store, reference)?;
            unique.insert(reference.digest().clone(), content);
        }
        Ok(unique.into_values().collect())
    }

    pub(crate) fn retirement_record_seed_v1(
        &mut self,
        store: &Store,
        source: &keelume_store::current_state::CurrentAcquisitionV2,
        link: &AttemptRecordLinkV1,
    ) -> Result<Option<AttemptRecordSeedV1>, AppError> {
        let Some(boundary) = self.retirement_boundary_v1(source)? else {
            return Ok(None);
        };
        if let Some(seed) = boundary.owner.record_seed(link)? {
            return Ok(Some(seed));
        }
        if let Some(seed) = self.retirement_seeds.get(link) {
            return Ok(Some(seed.clone()));
        }
        let membership = source.retirement_membership_v1().ok_or_else(|| {
            AppError::cli("recovery_required", "Attempt seed lost B/E membership")
        })?;
        let cut = membership.source_cut().sequence;
        if link.coordinate().sequence() > cut {
            return Ok(None);
        }
        let bucket_id = AttemptRetirementSeedsDescriptorV1::bucket_for(link)?;
        if !self.retirement_seed_buckets.contains_key(&bucket_id) {
            let bucket = boundary.seeds.bucket(bucket_id).ok_or_else(|| {
                AppError::cli("recovery_required", "Attempt seed bucket is absent")
            })?;
            let mut next = bucket.first().cloned();
            let mut seen = std::collections::BTreeSet::new();
            let mut entries = BTreeMap::<AttemptRecordLinkV1, AttemptRetirementSeedEntryV1>::new();
            while let Some(reference) = next {
                if reference.byte_length() > 4 * 1024 * 1024
                    || !seen.insert(reference.digest().clone())
                {
                    return Err(AppError::cli(
                        "recovery_required",
                        "Attempt seed page is oversized or cyclic",
                    ));
                }
                let content = self.content(store, &reference)?;
                let page = AttemptRetirementSeedPageV1::from_content(&content)?;
                for entry in page.entries() {
                    if entry.link().coordinate().sequence() > cut
                        || AttemptRetirementSeedsDescriptorV1::bucket_for(entry.link())?
                            != bucket_id
                        || entries.len() as u64 >= bucket.count()
                        || entries
                            .last_key_value()
                            .is_some_and(|(previous, _)| previous >= entry.link())
                    {
                        return Err(AppError::cli(
                            "recovery_required",
                            "Attempt seed bucket identity/order/count differs",
                        ));
                    }
                    entries.insert(entry.link().clone(), entry.clone());
                }
                next = page.next().cloned();
            }
            if entries.len() as u64 != bucket.count() {
                return Err(AppError::cli(
                    "recovery_required",
                    "Attempt seed bucket is incomplete",
                ));
            }
            self.retirement_seed_buckets.insert(bucket_id, entries);
        }
        let Some(entry) = self.retirement_seed_buckets[&bucket_id].get(link).cloned() else {
            return Ok(None);
        };
        // State bytes are released after decoding; only requested records and
        // shared inner payloads remain until this acquisition is discarded.
        let state_content = self.content(store, entry.state_reference())?;
        let state = entry.owner_state(&state_content)?;
        let references =
            keelume_engine::attempt::live::AttemptCurrentV2::owner_content_references(&state)?;
        let contents = self.retirement_contents_v1(store, &references)?;
        let seed = keelume_engine::attempt::live::AttemptCurrentV2::restore_record_seed(
            source.profile(),
            boundary.owner.project(),
            boundary.owner.generation_id(),
            cut,
            link,
            &state,
            &contents,
            keelume_engine::attempt::live::AttemptHistoryFactsV1::new(&boundary.work_package),
        )?;
        self.retirement_seeds.insert(link.clone(), seed.clone());
        Ok(Some(seed))
    }

    pub(crate) fn content(
        &mut self,
        store: &Store,
        reference: &keelume_model::canonical::ContentRefV1,
    ) -> Result<keelume_engine::attempt::live::AttemptContentV1, AppError> {
        let mut reader = store.read_content_v1(reference)?;
        let mut bytes = Vec::new();
        while let Some(chunk) = reader.next_chunk()? {
            bytes
                .try_reserve(chunk.unverified_bytes().len())
                .map_err(|_| {
                    AppError::cli("input_allocation", "Attempt content allocation failed")
                })?;
            bytes.extend_from_slice(chunk.unverified_bytes());
        }
        let read = reader.finish()?;
        let payload = keelume_model::canonical::CanonicalPayload::new(bytes)?;
        let content =
            keelume_engine::attempt::live::AttemptContentV1::new(reference.clone(), payload)?;
        self.reads.push(read);
        Ok(content)
    }

    pub(crate) fn contents(
        &mut self,
        store: &Store,
        references: &[keelume_model::canonical::ContentRefV1],
    ) -> Result<Vec<keelume_engine::attempt::live::AttemptContentV1>, AppError> {
        let mut loaded = std::collections::BTreeMap::new();
        for reference in references {
            if let Some(previous) = loaded.get(reference.digest()) {
                let previous: &keelume_engine::attempt::live::AttemptContentV1 = previous;
                if previous.reference() != reference {
                    return Err(AppError::cli(
                        "recovery_required",
                        "one Attempt content digest has different descriptors",
                    ));
                }
            } else {
                let content = self.content(store, reference)?;
                loaded.insert(reference.digest().clone(), content);
            }
        }
        Ok(loaded.into_values().collect())
    }

    pub(crate) fn event(
        &mut self,
        store: &Store,
        profile: &keelume_model::current::profile::CurrentProfile,
        payload: &keelume_model::current::CurrentEventPayload,
    ) -> Result<keelume_engine::attempt::live::ResolvedAttemptEventV1, AppError> {
        use keelume_engine::attempt::live::AttemptEventReadV1;
        let demand = AttemptEventReadV1::from_payload(profile, payload)?;
        let mut contents = self.contents(store, &demand.content_references())?;
        let request = contents
            .iter()
            .find(|content| content.reference() == demand.request_reference())
            .ok_or_else(|| {
                AppError::cli("recovery_required", "Attempt request content is absent")
            })?;
        let references = demand.request_content_references(request.payload())?;
        for reference in references {
            if let Some(existing) = contents
                .iter()
                .find(|content| content.reference().digest() == reference.digest())
            {
                if existing.reference() != &reference {
                    return Err(AppError::cli(
                        "recovery_required",
                        "Attempt request content descriptor changed",
                    ));
                }
            } else {
                contents.push(self.content(store, &reference)?);
            }
        }
        Ok(demand.resolve(&contents)?)
    }

    pub(crate) fn reconstruct(
        &mut self,
        store: &Store,
        source: &keelume_store::current_state::CurrentAcquisitionV2,
        owner: &keelume_engine::attempt::live::AttemptCurrentV2,
        target: &keelume_store::current_state::ResolvedCurrentEventV1,
        basis: &AttemptReconstructionBasisV1,
        work_package: &keelume_engine::work_package_spec::live::WorkPackageCurrentV2,
    ) -> Result<
        (
            keelume_engine::attempt::live::ResolvedAttemptEventV1,
            keelume_engine::attempt::live::AttemptHistoricalRecordV1,
        ),
        AppError,
    > {
        use keelume_engine::attempt::live::AttemptEventReadV1;
        if let Some(cached) = &self.retirement_boundary {
            cached.check_source(source)?;
        }
        let boundary = match basis {
            AttemptReconstructionBasisV1::Boundary(boundary) => {
                let retained = self.retirement_boundary.as_ref().ok_or_else(|| {
                    AppError::cli(
                        "recovery_required",
                        "Attempt boundary lacks this loader's retained source guards",
                    )
                })?;
                if !std::sync::Arc::ptr_eq(retained, boundary) {
                    return Err(AppError::cli(
                        "recovery_required",
                        "Attempt boundary belongs to another loader",
                    ));
                }
                boundary.check_source(source)?;
                Some(std::sync::Arc::clone(boundary))
            }
            _ => None,
        };
        let boundary_seed = if boundary.is_some() {
            let link =
                owner.event_record_link(source.profile(), target.event(), target.payload())?;
            self.retirement_record_seed_v1(store, source, &link)?
        } else {
            None
        };
        let seed = match basis {
            AttemptReconstructionBasisV1::Current(seed) => Some(seed),
            _ => boundary_seed.as_ref(),
        };
        if let Some(seed) = seed {
            let originals = self.event(store, source.profile(), target.payload())?;
            let record = owner.bind_record_seed(
                source.profile(),
                target.event(),
                target.payload(),
                &originals,
                seed,
            )?;
            self.historical
                .insert(record.record().id().clone(), record.clone());
            self.events
                .push(store.observe_resolved_current_event_v1(source, target)?);
            return Ok((originals, record));
        }
        let mut stack = vec![target.clone()];
        let mut seen = std::collections::BTreeSet::new();
        let mut previous = loop {
            let current = stack.last().expect("target or predecessor on stack");
            if !seen.insert(current.event().sequence) {
                return Err(AppError::cli(
                    "recovery_required",
                    "Attempt predecessor cycle",
                ));
            }
            let demand = AttemptEventReadV1::from_payload(source.profile(), current.payload())?;
            let Some(link) = demand.predecessor() else {
                break None;
            };
            if link.coordinate().sequence() >= current.event().sequence {
                return Err(AppError::cli(
                    "recovery_required",
                    "Attempt predecessor does not precede its event",
                ));
            }
            if let Some(cached) = self.historical.get(link.attempt_id()) {
                if cached.coordinate() == link.coordinate()
                    && cached.record().root() == link.record_root()
                {
                    break Some(cached.seed().clone());
                }
            }
            if let Some(seed) = owner.record_seed(link)? {
                break Some(seed);
            }
            if boundary.is_some()
                && let Some(seed) = self.retirement_record_seed_v1(store, source, link)?
            {
                break Some(seed);
            }
            // A different coordinate is not a boundary seed. Continue through
            // the original catalog/segment lookup and the existing reducer;
            // unavailable predecessor originals remain an error.
            let address = keelume_model::event::OperationAddress::Public(
                keelume_model::event::OperationKey {
                    generation_id: owner.generation_id().clone(),
                    operation_epoch: link.coordinate().operation_epoch(),
                    operation_id: link.coordinate().operation_id().clone(),
                },
            );
            let predecessor = store
                .lookup_current_operation_v2(source, &address)?
                .ok_or_else(|| {
                    AppError::cli(
                        "recovery_required",
                        "retained Attempt predecessor original is absent",
                    )
                })?;
            if predecessor.event().sequence != link.coordinate().sequence() {
                return Err(AppError::cli(
                    "recovery_required",
                    "Attempt predecessor coordinate differs from its original",
                ));
            }
            stack.push(predecessor);
        };
        // Walking backwards retains only small wire/body references. Load and
        // drop each full request during this forward reduction, including Save.
        let history = keelume_engine::attempt::live::AttemptHistoryFactsV1::new(work_package);
        let mut target_result = None;
        while let Some(event) = stack.pop() {
            let originals = self.event(store, source.profile(), event.payload())?;
            let record = owner.reconstruct_event(
                source.profile(),
                event.event(),
                event.payload(),
                &originals,
                previous.as_ref(),
                history,
            )?;
            self.historical
                .insert(record.record().id().clone(), record.clone());
            self.events
                .push(store.observe_resolved_current_event_v1(source, &event)?);
            previous = Some(record.seed().clone());
            if stack.is_empty() {
                target_result = Some((originals, record));
            }
        }
        target_result.ok_or_else(|| {
            AppError::cli(
                "recovery_required",
                "Attempt historical reduction produced no result",
            )
        })
    }

    /// Only immutable content source observations cross a confirmed append.
    /// Historical event guards remain bound to their original acquisition.
    pub(crate) fn after_append(
        mut self,
        publications: Vec<keelume_store::content::ContentPublicationV1>,
    ) -> Self {
        self.events.clear();
        self.historical.clear();
        self.retirement_boundary = None;
        self.retirement_seed_buckets.clear();
        self.retirement_seeds.clear();
        self.retirement_contents.clear();
        self.publications.extend(publications);
        self
    }

    pub(crate) fn check(
        &self,
        store: &Store,
        source: &keelume_store::current_state::CurrentAcquisitionV2,
    ) -> Result<(), AppError> {
        store.check_content_reads_v1(&self.reads)?;
        store.check_content_publications_v1(&self.publications)?;
        if let Some(boundary) = &self.retirement_boundary {
            boundary.check_source(source)?;
            store.check_current_observations_v2(
                source,
                std::iter::empty(),
                std::iter::empty(),
                &boundary.artifacts,
            )?;
        }
        if !self.events.is_empty() {
            store.check_resolved_current_event_observations_v1(source, &self.events)?;
        }
        Ok(())
    }
}

/// Publish the owner's explicitly prepared immutable originals before its
/// canonical references. The caller holds the normal writer and source guards;
/// these physical receipts neither admit an operation nor grant write authority.
pub(crate) fn publish_contents(
    store: &Store,
    lease: &keelume_store::lock::WriterLease,
    contents: &[keelume_engine::attempt::live::AttemptContentV1],
) -> Result<Vec<keelume_store::content::ContentPublicationV1>, AppError> {
    let mut publications = Vec::with_capacity(contents.len());
    for content in contents {
        let mut bytes = content.payload().as_bytes();
        let publication = store
            .publish_content_v1(lease, content.reference(), &mut bytes)
            .map_err(|error| {
                let facts = serde_json::json!({
                    "canonical_append_started":false,
                    "content_effects_may_exist":error.effects_may_exist(),
                    "completed_chunks":error.completed_chunks(),
                    "staging_directory":error.staging_directory(),
                    "cleanup_error":error.cleanup_error().map(ToString::to_string),
                });
                let cause = AppError::from(error.into_error());
                AppError::new(
                    cause.source_kind(),
                    cause.code().to_owned(),
                    facts,
                    cause.detail().to_owned(),
                )
                .with_stage("attempt_content_publication")
                .with_write_observation(crate::error::WriteObservation::NotStarted)
                .with_cause(cause)
            })?;
        publications.push(publication);
    }
    Ok(publications)
}
