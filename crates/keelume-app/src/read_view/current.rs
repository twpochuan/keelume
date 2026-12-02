//! Named current-family preparation. Full checked owners here are transient;
//! completed read views must project their demanded outputs and drop this value.

use crate::{error::AppError, planning::service as planning};

impl super::CurrentExecutionReadingV1 {
    pub fn context_digest(&self) -> &keelume_model::Sha256Digest {
        self.context.context_digest()
    }

    pub fn capsule_output(&self) -> serde_json::Value {
        self.context.capsule_output()
    }

    pub fn handoff_output(&self) -> serde_json::Value {
        let mut output = self.context.handoff_output();
        output["finding_navigation"] = self.finding_navigation();
        output["issue_navigation"] = self.issue_navigation();
        output
    }

    // Supplemental App navigation, separate from the unchanged Engine handoff,
    // context digest and existing execution sections. Following it acquires a
    // new project Finding reading; it does not extend the Attempt applicable set.
    fn finding_navigation(&self) -> serde_json::Value {
        serde_json::json!({
            "command":"finding query","scope":"project_retained_findings",
            "reading":"fresh_on_follow","reference_base":"separate_finding_read",
            "included_in_execution_context":false,
            "request":{
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"finding_read",
                "project_id":self.selector.project,"generation_id":self.selector.generation,
                "selection":{"mode":"list","limit":64,"continuation":null}
            }
        })
    }

    // Issue facts are acquired through their existing owner reading when the
    // link is followed. This navigation is not part of execution authority.
    fn issue_navigation(&self) -> serde_json::Value {
        serde_json::json!({
            "command":"issue list","scope":"project_issues",
            "reading":"fresh_on_follow","reference_base":"separate_issue_read",
            "included_in_execution_context":false,
            "read_request":{
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"issue_read",
                "project_id":self.selector.project,"generation_id":self.selector.generation,
                "expected_planning_root":null,
                "selection":{"mode":"list","limit":64,"after":null}
            }
        })
    }

    pub fn sections_output(
        &self,
        expected_context_digest: &keelume_model::Sha256Digest,
        selectors: &[String],
    ) -> Result<serde_json::Value, keelume_engine::capsule::current::CurrentExecutionSectionErrorV1>
    {
        self.context
            .sections_output(expected_context_digest, selectors)
    }

    pub fn overview_output(&self) -> serde_json::Value {
        use serde_json::json;
        let mut output = self.context.overview_output();
        let selector = if self.finding_originals.is_empty() {
            "/records"
        } else {
            "/records/0"
        };
        let mut finding_index = json!({
            "reference_base":"execution_finding_originals",
            "records":null,
            "sections_request":{
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                "generation_id":self.selector.generation,"project_id":self.selector.project,
                "actor_reference":self.selector.actor,"attempt_id":self.selector.attempt,
                "mode":"active","role":"implementer","projection":"finding_sections",
                "expected_context_digest":self.context_digest(),"selectors":[selector]
            }
        });
        finding_index["records"] = self.finding_originals.index_records();
        output["finding_index"] = finding_index;
        output["finding_navigation"] = self.finding_navigation();
        output["issue_navigation"] = self.issue_navigation();
        output
    }

    /// Exact originals from the retained owner frame; no live source is consulted.
    /// Batch-local materialization is discarded after projection, never cached.
    pub fn finding_sections_output(
        &self,
        expected_context_digest: &keelume_model::Sha256Digest,
        selectors: &[String],
    ) -> Result<serde_json::Value, keelume_engine::capsule::current::CurrentExecutionSectionErrorV1>
    {
        use keelume_engine::capsule::current::CurrentExecutionSectionErrorV1 as Error;
        use serde_json::{Value, json};
        use std::collections::{BTreeMap, BTreeSet};
        if expected_context_digest != self.context_digest() {
            return Err(Error::ContextStale);
        }
        if selectors.is_empty() {
            return Err(Error::InvalidSelector);
        }
        let mut all = false;
        let mut indices = BTreeSet::new();
        for pointer in selectors {
            if !keelume_model::JsonPointer::is_valid(pointer) {
                return Err(Error::InvalidSelector);
            }
            if pointer.is_empty() || pointer == "/records" {
                all = true;
            } else {
                let (index, _) =
                    execution_finding_pointer(pointer).ok_or(Error::InvalidSelector)?;
                if index >= self.finding_originals.len() {
                    return Err(Error::InvalidSelector);
                }
                indices.insert(index);
            }
        }
        if all {
            indices.extend(0..self.finding_originals.len());
        }
        let mut originals = indices
            .into_iter()
            .map(|index| {
                self.finding_originals
                    .original(index)
                    .map(|value| (index, value))
                    .ok_or(Error::InvalidSelector)
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        // Moving complete originals into the root avoids another full JSON copy.
        let whole = all.then(|| {
            let records = std::mem::take(&mut originals)
                .into_values()
                .collect::<Vec<_>>();
            let mut root = serde_json::Map::new();
            root.insert("records".to_owned(), Value::Array(records));
            Value::Object(root)
        });
        let sections = selectors
            .iter()
            .map(|pointer| {
                let value: Option<&Value> = if let Some(whole) = &whole {
                    whole.pointer(pointer)
                } else {
                    let (index, suffix) =
                        execution_finding_pointer(pointer).ok_or(Error::InvalidSelector)?;
                    originals
                        .get(&index)
                        .and_then(|value| value.pointer(suffix))
                };
                value
                    .map(|value| json!({"pointer":pointer,"value":value}))
                    .ok_or(Error::InvalidSelector)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut output = json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "kind":"execution_finding_sections","context_digest":self.context_digest(),
            "reference_base":"execution_finding_originals","sections":null,
            "write_authorized":false,"publication":"not_attempted"
        });
        output["sections"] = Value::Array(sections);
        Ok(output)
    }
}

fn execution_finding_pointer(pointer: &str) -> Option<(usize, &str)> {
    let tail = pointer.strip_prefix("/records/")?;
    let split = tail.find('/').unwrap_or(tail.len());
    let (index, suffix) = tail.split_at(split);
    if index.is_empty()
        || (index.len() > 1 && index.starts_with('0'))
        || !index.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some((index.parse().ok()?, suffix))
}

impl super::ReviewReadView {
    pub fn acquire(
        roots: crate::OpenRequest,
        demand: super::ReviewReadDemand,
    ) -> Result<Self, AppError> {
        let batch = super::BatchReadView::acquire(
            roots,
            super::BatchReadDemand {
                review: demand,
                ..Default::default()
            },
        )?;
        Ok(Self {
            version: batch.version,
            results: batch.review,
        })
    }
}

impl super::BatchReadView {
    fn acquire_current_controlled_evidence(
        roots: crate::OpenRequest,
        previous: Option<&super::ReadVersion>,
        demand: &super::BatchReadDemand,
    ) -> Result<Self, AppError> {
        demand.validate_postreview_family()?;
        let requested = demand
            .controlled_evidence
            .as_ref()
            .expect("controlled Evidence demand");
        if !requested.current && requested.verification_plan.is_none() {
            return Err(AppError::cli(
                "invalid_request",
                "controlled Evidence demand is empty",
            ));
        }
        let selector = requested
            .verification_plan
            .as_ref()
            .map(|input| input.selection())
            .transpose()?;
        // Application versions retain their existing workspace observation.
        // The standalone fresh current route remains canonical-only.
        let mut source = planning::CurrentPlanSourceV2::acquire_for_read(&roots)?;
        let result = (|| {
            source.view.require_settled()?;
            if let Some(previous) = previous {
                previous.check_current_successor(&source.store, &source.view, &source.authority)?;
            }
            let verification_plan = requested
                .verification_plan
                .as_ref()
                .zip(selector.as_ref())
                .map(|(input, selector)| {
                    super::evidence::prepare_from_source(&mut source, input, selector)
                })
                .transpose()?;
            let current = requested
                .current
                .then(|| super::evidence::current_output(&source.view))
                .transpose()?;
            let version = super::ReadVersion::from_current(&source.authority, &source.view.source)?;
            let owners = source.view.initialized()?.clone();
            let active = if demand.current.is_some() {
                Some(serde_json::json!({
                    "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"kind":"active","version":version,
                    "profile":source.view.source.profile(),"owner_roots":owners.roots(),
                    "issues":planning::issue_summary_reading(&owners),
                    "selected_plan":owners.planning.selection().map(|row|row.selected_plan()),
                    "work_package_applicability":owners.work_package.current_applicability(&owners.planning)?,
                    "attempts":crate::attempt::current::observe_active(
                        &source.store, &mut source.view, &source.authority,
                    )?,"write_authorized":false,"publication":"not_attempted"
                }))
            } else {
                None
            };
            Ok(Self::from_current(super::ReadView {
                version: version.clone(),

                summary: serde_json::json!({"protocol":keelume_model::NG_PROTOCOL,"version":version,
                    "selected_plan":owners.planning.selection().map(|row|row.selected_plan()),"owner_roots":owners.roots(),"issues":planning::issue_summary_reading(&owners)}),
                frontier: serde_json::json!({"protocol":keelume_model::NG_PROTOCOL,"version":version,
                    "frontier":owners.work_package.selected_frontier(),"write_authorized":false}),
                active,
                execution_context: None,
                execution_selector: None,
                postreview_context: None,
                postreview_selector: None,
                current_release: None,
                current_release_demand: None,
                controlled_evidence: Some(super::ControlledEvidenceReadResultV1 {
                    current,
                    verification_plan,
                }),
                controlled_evidence_demand: demand.controlled_evidence.clone(),
            }))
        })();
        source.finish_read(result)
    }

    fn acquire_current_postreview(
        roots: crate::OpenRequest,
        previous: Option<&super::ReadVersion>,
        demand: &super::BatchReadDemand,
    ) -> Result<Self, AppError> {
        demand.validate_postreview_family()?;
        let mut cut = planning::CurrentPlanSourceV2::acquire_for_read(&roots)?;
        let result = (|| {
            cut.view.require_settled()?;
            if let Some(previous) = previous {
                previous.check_current_successor(&cut.store, &cut.view, &cut.authority)?;
            }
            let selector = match &demand.capsule {
                Some(super::CapsuleReadDemand::CurrentPostreview(selector)) => {
                    Some(selector.clone())
                }
                _ => None,
            }
            .map(|mut selector| {
                if previous.is_some() {
                    selector.expected_read_prefix = None;
                }
                selector
            });
            if let Some(selector) = &selector {
                cut.check_identity(&selector.generation, &selector.project)?;
                if selector
                    .expected_read_prefix
                    .as_ref()
                    .is_some_and(|prefix| prefix != &serde_json::json!(cut.view.source.cut()))
                {
                    return Err(AppError::cli(
                        "read_source_changed",
                        "postreview source prefix differs",
                    ));
                }
            }
            let owners = cut.view.initialized()?.clone();
            let reading = super::release::current_reading(
                &cut.store,
                &mut cut.view,
                &cut.authority,
                selector.as_ref(),
                demand.controlled_evidence.as_ref(),
                crate::mutation::current_admission_time()?,
            )?;
            let version = super::ReadVersion::from_current(&cut.authority, &cut.view.source)?;
            let release = demand.release.map(|d| match d {
                super::ReleaseReadDemand::Snapshot => {
                    super::CurrentReleaseReadResult::Snapshot(Box::new(reading.snapshot))
                }
                super::ReleaseReadDemand::Current => {
                    super::CurrentReleaseReadResult::Current(reading.release)
                }
            });
            let active = if demand.current.is_some() {
                Some(
                    serde_json::json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
                    "kind":"active","version":version,"profile":cut.view.source.profile(),
                    "owner_roots":owners.roots(),
                    "finding_read_request":{
                        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"finding_read",
                        "project_id":owners.finding.project().id,"generation_id":owners.finding.generation_id(),
                        "selection":{"mode":"list","limit":64,"continuation":null}
                    },
                    "selected_plan":owners.planning.selection().map(|row|row.selected_plan()),
                    "work_package_applicability":owners.work_package.current_applicability(&owners.planning)?,
                    "issues":planning::issue_summary_reading(&owners),
                    "attempts":crate::attempt::current::observe_active(&cut.store,&mut cut.view,&cut.authority)?,
                    "write_authorized":false,"publication":"not_attempted"}),
                )
            } else {
                None
            };
            Ok(Self {
                raw_current: Some(super::ReadView {
                    version: version.clone(),

                    summary: serde_json::json!({"protocol":keelume_model::NG_PROTOCOL,"version":version,
                        "selected_plan":owners.planning.selection().map(|row|row.selected_plan()),"owner_roots":owners.roots(),"issues":planning::issue_summary_reading(&owners)}),
                    frontier: serde_json::json!({"protocol":keelume_model::NG_PROTOCOL,"version":version,
                        "frontier":owners.work_package.selected_frontier(),"write_authorized":false}),
                    active,
                    execution_context: None,
                    execution_selector: None,
                    postreview_context: reading.postreview,
                    postreview_selector: selector,
                    current_release: release,
                    current_release_demand: demand.release,
                    controlled_evidence: reading.controlled_evidence,
                    controlled_evidence_demand: demand.controlled_evidence.clone(),
                }),
                version,
                work_package_preparation: None,

                effective: None,
                capsule: None,
                evidence_current: None,
                evidence_query: None,

                release: None,
                review: super::ReviewReadResults::default(),
                attempt: super::AttemptReadResults::default(),
                finding: super::FindingReadResults::default(),
            })
        })();
        cut.finish_read(result)
    }

    fn acquire_current_active(
        roots: crate::OpenRequest,
        previous: Option<&super::ReadVersion>,
    ) -> Result<Self, AppError> {
        Self::acquire_current_execution(roots, previous, true, None)
    }

    fn acquire_current_execution(
        roots: crate::OpenRequest,
        previous: Option<&super::ReadVersion>,
        active: bool,
        selector: Option<&super::CurrentExecutionReadSelectorV1>,
    ) -> Result<Self, AppError> {
        let mut cut = planning::CurrentPlanSourceV2::acquire_for_read(&roots)?;
        let result = (|| {
            cut.view.require_settled()?;
            if let Some(previous) = previous {
                previous.check_current_successor(&cut.store, &cut.view, &cut.authority)?;
            }
            let owners = cut.view.initialized()?.clone();
            // Initial bound reads must match exactly. Explicit refresh is a new
            // observation of this same selector after checking the old cut's exact
            // anchor above; it must not keep asserting the old reading's digest.
            let selector = selector.cloned().map(|mut selector| {
                if previous.is_some() {
                    selector.expected_context_digest = None;
                }
                selector
            });
            let context = selector
                .as_ref()
                .map(|selector| {
                    cut.check_identity(&selector.generation, &selector.project)?;
                    let (context, finding_originals) = crate::attempt::current::active_context(
                        &cut.store,
                        &mut cut.view,
                        &cut.authority,
                        &selector.attempt,
                        &selector.actor,
                    )?;
                    let context = super::CurrentExecutionReadingV1 {
                        context,
                        finding_originals,
                        selector: selector.clone(),
                    };
                    if selector
                        .expected_context_digest
                        .as_ref()
                        .is_some_and(|expected| expected != context.context_digest())
                    {
                        return Err(AppError::cli(
                            "execution_context_stale",
                            "reacquire the execution context before following its bound handoff or sections",
                        ));
                    }
                    Ok::<_, AppError>(context)
                })
                .transpose()?;
            let version = super::ReadVersion::from_current(&cut.authority, &cut.view.source)?;
            let output = if active {
                let attempts = crate::attempt::current::observe_active(
                    &cut.store,
                    &mut cut.view,
                    &cut.authority,
                )?;
                let applicability = owners
                    .work_package
                    .current_applicability(&owners.planning)?;
                Some(
                    serde_json::json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
                    "kind":"active","version":version,"profile":cut.view.source.profile(),
                    "owner_roots":owners.roots(),
                    "finding_read_request":{
                        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"finding_read",
                        "project_id":owners.finding.project().id,"generation_id":owners.finding.generation_id(),
                        "selection":{"mode":"list","limit":64,"continuation":null}
                    },
                    "selected_plan":owners.planning.selection().map(|row| row.selected_plan()),
                    "work_package_applicability":applicability,
                    "issues":planning::issue_summary_reading(&owners),
                    "attempts":attempts,"write_authorized":false,"publication":"not_attempted"}),
                )
            } else {
                None
            };
            Ok(Self {
                raw_current: Some(super::ReadView {
                    version: version.clone(),

                    summary: serde_json::json!({"protocol":keelume_model::NG_PROTOCOL,"version":version,
                        "selected_plan":owners.planning.selection().map(|row| row.selected_plan()),"owner_roots":owners.roots(),"issues":planning::issue_summary_reading(&owners)}),
                    frontier: serde_json::json!({"protocol":keelume_model::NG_PROTOCOL,"version":version,
                        "selected_plan":owners.planning.selection().map(|row| row.selected_plan()),
                        "frontier":owners.work_package.selected_frontier(),"write_authorized":false}),
                    active: output,
                    execution_context: context,
                    execution_selector: selector,
                    postreview_context: None,
                    postreview_selector: None,
                    current_release: None,
                    current_release_demand: None,
                    controlled_evidence: None,
                    controlled_evidence_demand: None,
                }),
                version,
                work_package_preparation: None,

                effective: None,
                capsule: None,
                evidence_current: None,
                evidence_query: None,

                release: None,
                review: super::ReviewReadResults::default(),
                attempt: super::AttemptReadResults::default(),
                finding: super::FindingReadResults::default(),
            })
        })();
        cut.finish_read(result)
    }

    pub fn acquire(
        roots: crate::OpenRequest,
        demand: super::BatchReadDemand,
    ) -> Result<Self, AppError> {
        if demand.postreview_family() {
            return Self::acquire_current_postreview(roots, None, &demand);
        }
        if demand.controlled_evidence.is_some() {
            return Self::acquire_current_controlled_evidence(roots, None, &demand);
        }

        if let Some(selector) = demand.execution_only() {
            return Self::acquire_current_execution(
                roots,
                None,
                demand.current.is_some(),
                Some(selector),
            );
        }
        if matches!(
            demand.capsule,
            Some(super::CapsuleReadDemand::CurrentExecution(_))
        ) {
            return Err(AppError::not_yet_migrated(
                "NG-004",
                "mixed execution context family",
            ));
        }
        if demand.current_only() == Some(super::CurrentReadDemand::Active) {
            return Self::acquire_current_active(roots, None);
        }
        Err(crate::compile::aggregate_profile_error())
    }

    /// Refresh all named outputs on the same acquired frame. Prefix/Git
    /// continuity is checked before publication, never by reopening each owner.
    pub(crate) fn refresh_containing(
        &self,
        roots: crate::OpenRequest,
        demand: super::BatchReadDemand,
    ) -> Result<Self, AppError> {
        if demand.postreview_family() {
            return Self::acquire_current_postreview(roots, Some(self.version()), &demand);
        }
        if demand.controlled_evidence.is_some() {
            return Self::acquire_current_controlled_evidence(roots, Some(self.version()), &demand);
        }
        if let Some(selector) = demand.execution_only() {
            return Self::acquire_current_execution(
                roots,
                Some(self.version()),
                demand.current.is_some(),
                Some(selector),
            );
        }
        if matches!(self.version.prefix, super::ReadSource::Current(_))
            && demand.current_only() == Some(super::CurrentReadDemand::Active)
        {
            return Self::acquire_current_active(roots, Some(self.version()));
        }
        Err(crate::compile::aggregate_profile_error())
    }

    fn from_current(view: super::ReadView) -> Self {
        Self {
            work_package_preparation: None,
            version: view.version().clone(),

            raw_current: Some(view),
            effective: None,
            capsule: None,
            evidence_current: None,
            evidence_query: None,

            release: None,
            review: super::ReviewReadResults::default(),
            attempt: super::AttemptReadResults::default(),
            finding: super::FindingReadResults::default(),
        }
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FindingReadCursor {
    schema_version: u64,
    algorithm_version: u32,
    family: String,
    plan_ref: serde_json::Value,
    version: serde_json::Value,
    state_root: String,
    work_package_id: Option<String>,
    eligibility_root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    basis: Option<String>,
    next_offset: u64,
}

impl super::EffectiveReadView {
    pub fn acquire(_roots: crate::OpenRequest) -> Result<Self, AppError> {
        Err(crate::compile::aggregate_profile_error())
    }

    pub fn refresh(&self) -> Result<Self, AppError> {
        Err(crate::compile::aggregate_profile_error())
    }
}

impl super::ReadView {
    pub fn acquire(
        roots: crate::OpenRequest,
        demand: super::CurrentReadDemand,
    ) -> Result<Self, AppError> {
        if demand == super::CurrentReadDemand::Active {
            return Ok(super::BatchReadView::acquire_current_active(roots, None)?
                .raw_current
                .expect("active producer materializes current"));
        }
        Err(crate::compile::aggregate_profile_error())
    }

    /// Acquire a new immutable view with the same demanded current outputs.
    /// The original view is never updated or upgraded into write authority.
    pub fn refresh(&self) -> Result<Self, AppError> {
        if self.postreview_selector.is_some()
            || self.current_release_demand.is_some()
            || self.controlled_evidence_demand.is_some()
        {
            let demand = super::BatchReadDemand {
                current: self
                    .active
                    .as_ref()
                    .map(|_| super::CurrentReadDemand::Active),
                capsule: self
                    .postreview_selector
                    .clone()
                    .map(super::CapsuleReadDemand::CurrentPostreview),
                release: self.current_release_demand,
                controlled_evidence: self.controlled_evidence_demand.clone(),
                ..Default::default()
            };
            let batch = if demand.postreview_family() {
                super::BatchReadView::acquire_current_postreview(
                    self.version.roots(),
                    Some(self.version()),
                    &demand,
                )?
            } else {
                super::BatchReadView::acquire_current_controlled_evidence(
                    self.version.roots(),
                    Some(self.version()),
                    &demand,
                )?
            };
            return Ok(batch.raw_current.expect("requested current producer"));
        }
        if matches!(self.version.prefix, super::ReadSource::Current(_)) {
            return Ok(super::BatchReadView::acquire_current_execution(
                self.version.roots(),
                Some(self.version()),
                self.active.is_some(),
                self.execution_selector.as_ref(),
            )?
            .raw_current
            .expect("active producer materializes current"));
        }
        Err(crate::compile::aggregate_profile_error())
    }
}
