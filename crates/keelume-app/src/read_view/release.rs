//! Release and postreview reads over the current owner cut.
use crate::error::AppError;
use keelume_git::RevalidationMode;

/// One closed current reading shared by Release and postreview. The returned
/// values own projections only; all qualifications and I/O handles die here.
pub(crate) struct CurrentReadingV1 {
    pub(crate) snapshot: keelume_engine::release::live::ReleaseCurrentSnapshotV1,
    pub(crate) release: serde_json::Value,
    pub(crate) postreview: Option<super::postreview::CurrentPostreviewContextV2>,
    pub(crate) controlled_evidence: Option<super::ControlledEvidenceReadResultV1>,
    pub(crate) implementation_review: Option<serde_json::Value>,
}

pub(crate) fn current_reading(
    store: &keelume_store::Store,
    view: &mut super::acquisition::CurrentReadV2,
    authority: &keelume_git::WorkspaceAuthority,
    selector: Option<&super::CurrentPostreviewReadSelectorV2>,
    evidence_demand: Option<&super::ControlledEvidenceReadDemandV1>,
    evaluation_time_ms: u64,
) -> Result<CurrentReadingV1, AppError> {
    current_reading_with_review(
        store,
        view,
        authority,
        selector,
        evidence_demand,
        evaluation_time_ms,
        None,
    )
}

pub(crate) fn current_reading_with_review(
    store: &keelume_store::Store,
    view: &mut super::acquisition::CurrentReadV2,
    authority: &keelume_git::WorkspaceAuthority,
    selector: Option<&super::CurrentPostreviewReadSelectorV2>,
    evidence_demand: Option<&super::ControlledEvidenceReadDemandV1>,
    evaluation_time_ms: u64,
    review_input: Option<&super::ImplementationReviewReadV1>,
) -> Result<CurrentReadingV1, AppError> {
    use keelume_engine::release::live::ReleaseWorkPackageAssessmentV1;
    if let Some(input) = review_input {
        let same_selector = selector.is_some_and(|selected| {
            selected.generation == input.selector.generation
                && selected.project == input.selector.project
                && selected.attempt == input.selector.attempt
                && selected.actor == input.selector.actor
                && selected.expected_read_prefix.is_none()
        });
        if !same_selector || evidence_demand.is_some() {
            return Err(AppError::cli(
                "invalid_request",
                "implementation review requires its own complete fresh selector",
            ));
        }
    }
    let owners = view.initialized()?.clone();
    let cut = super::evidence::current_cut(view, &owners)?;
    let preparation = evidence_demand.and_then(|demand| demand.verification_plan.as_ref());
    let preparation_selector = preparation.map(|input| input.selection()).transpose()?;
    // Preserve the existing preparation dependency/Finding/frontier checks,
    // before sharing its exact WorkPackage original with other requested consumers.
    let preparation_facts = preparation_selector
        .as_ref()
        .map(|selection| super::evidence::preparation_facts(store, view, &owners, selection))
        .transpose()?;
    let preparation_obligations = preparation_facts
        .as_ref()
        .map(|(_, facts)| facts.qualified.evidence_obligations(&facts.original))
        .transpose()?;
    let preparation_manifest = preparation_facts
        .as_ref()
        .zip(preparation_selector.as_ref())
        .map(|((record, _), selection)| {
            crate::evidence::originals::acquire_fixed_manifest(
                authority,
                record
                    .fixed_candidate()
                    .expect("preparation has Submit")
                    .commit(),
                &selection.manifest_path,
                None,
            )
        })
        .transpose()?;
    let preparation_qualification =
        |q: &keelume_engine::work_package_spec::live::WorkPackageQualifiedApprovalV1| {
            preparation_facts.as_ref().is_some_and(|(_, facts)| {
                q.approved_ref() == facts.qualified.approved_ref()
                    && q.qualification_root() == facts.qualified.qualification_root()
            })
        };
    let read = owners.release.snapshot_read(
        view.source.profile(),
        cut.sequence,
        cut.event_digest.clone(),
        &owners.roots(),
        &owners.planning,
        &owners.work_package,
        &owners.attempt,
    )?;
    let postrecord = selector
        .map(|selector| {
            if selector.generation != *store.generation_id()
                || selector.project != owners.bootstrap.project().id
            {
                return Err(AppError::cli(
                    "generation_mismatch",
                    "postreview identity differs from source",
                ));
            }
            owners
                .attempt
                .record(&selector.attempt)
                .ok_or_else(|| AppError::cli("unknown_attempt", "postreview Attempt is absent"))
        })
        .transpose()?;
    // Required historical originals remain readable without ordinary writable
    // eligibility. Current qualifications come only from WorkPackage's owner policy.
    let postqualified = postrecord
        .map(|record| {
            owners
                .work_package
                .qualified_approval(&owners.planning, record.work_package_id())
        })
        .transpose()?
        .flatten();
    let owned_originals = read
        .work_packages()
        .iter()
        .map(|row| {
            row.qualified()
                .filter(|q| !preparation_qualification(q))
                .map(|q| view.acquire_qualified_work_package_approval_original(store, q))
                .transpose()
        })
        .collect::<Result<Vec<_>, _>>()?;
    let originals = read
        .work_packages()
        .iter()
        .zip(&owned_originals)
        .map(|(row, original)| {
            if row.qualified().is_some_and(preparation_qualification) {
                preparation_facts.as_ref().map(|(_, facts)| &facts.original)
            } else {
                original.as_ref()
            }
        })
        .collect::<Vec<_>>();
    let post_index = postrecord.and_then(|record| {
        read.work_packages()
            .iter()
            .enumerate()
            .find_map(|(i, row)| {
                row.qualified()
                    .filter(|q| owners.attempt.require_same_approval(record, q).is_ok())
                    .map(|_| i)
            })
    });
    let post_original_index = post_index.filter(|i| {
        let locator = postrecord
            .expect("postreview record")
            .effective_work_package_approval_original();
        originals[*i].is_some_and(|original| {
            original.provenance() == locator.provenance()
                && original.record().coordinate() == locator.approval_coordinate()
        })
    });
    let historical_postoriginal = match (postrecord, post_original_index) {
        (Some(record), None) => {
            let locator = record.effective_work_package_approval_original();
            Some(view.acquire_historical_work_package_approval_original(
                store,
                locator.provenance(),
                locator.approval_coordinate(),
                locator.source_cut(),
            )?)
        }
        _ => None,
    };
    let postoriginal = post_original_index
        .and_then(|i| originals[i])
        .or(historical_postoriginal.as_ref());
    let owned_obligations = read
        .work_packages()
        .iter()
        .zip(&originals)
        .map(|(row, original)| {
            row.qualified()
                .filter(|q| !preparation_qualification(q))
                .zip(*original)
                .map(|(q, o)| q.evidence_read_obligations(o))
                .transpose()
        })
        .collect::<Result<Vec<_>, _>>()?;
    let obligations = read
        .work_packages()
        .iter()
        .zip(&owned_obligations)
        .map(|(row, obligations)| {
            if row.qualified().is_some_and(preparation_qualification) {
                preparation_obligations.as_ref()
            } else {
                obligations.as_ref()
            }
        })
        .collect::<Vec<_>>();
    // Release's complete selected WorkPackage inventory already contains every
    // same-approval current qualification and its checked original.
    let postobligations = post_index.and_then(|i| obligations[i]);
    // A legacy PASS intent or bound reading selects a fixed manifest path.
    // Acquire it once and share its same-cut evaluation with the handoff.
    let review_manifest = match (
        review_input.and_then(|input| input.manifest_path()),
        postrecord,
        postobligations,
    ) {
        (Some(path), Some(record), Some(_)) => {
            let candidate = record.fixed_candidate().ok_or_else(|| {
                AppError::cli(
                    "data_missing",
                    "review reading lacks its submitted candidate",
                )
            })?;
            Some(crate::evidence::originals::acquire_fixed_manifest(
                authority,
                candidate.commit(),
                path,
                None,
            )?)
        }
        _ => None,
    };
    // Manifest source is explicit: preparation also works before any run.
    // Each key carries its own WorkPackage obligations, never another Attempt's fallback.
    enum ManifestSource<'a> {
        Retained(keelume_engine::evidence::live::EvidenceCurrentReadSelectionV1<'a>),
        Requested(&'a keelume_engine::evidence::live_wire::VerificationManifestV1),
    }
    impl ManifestSource<'_> {
        fn manifest(&self) -> &keelume_engine::evidence::live_wire::VerificationManifestV1 {
            match self {
                Self::Retained(selection) => selection.manifest(),
                Self::Requested(manifest) => manifest,
            }
        }
    }
    let mut demands = std::collections::BTreeMap::new();
    for (i, row) in read.work_packages().iter().enumerate() {
        let Some(required) = obligations[i] else {
            continue;
        };
        if let (Some(id), Some(pass)) = (row.accepted_attempt_id(), row.evidence_selector()) {
            let record = owners.attempt.record(id).ok_or_else(|| {
                AppError::cli("data_missing", "Release Accepted Attempt is absent")
            })?;
            let candidate = row.candidate_commit().ok_or_else(|| {
                AppError::cli("data_missing", "Release Accepted candidate is absent")
            })?;
            let same_locator = preparation_facts
                .as_ref()
                .zip(preparation_selector.as_ref())
                .is_some_and(|((requested, _), selection)| {
                    requested
                        .fixed_candidate()
                        .is_some_and(|c| c.commit() == candidate)
                        && &selection.manifest_path == pass.manifest_path()
                });
            if same_locator {
                if preparation_manifest
                    .as_ref()
                    .expect("requested manifest")
                    .digest()
                    != pass.manifest_digest()
                {
                    return Err(AppError::cli(
                        "evidence_manifest_mismatch",
                        "fixed manifest original differs from the Accepted selector",
                    ));
                }
            } else {
                // A different path must be checked even when bytes/digest match.
                crate::evidence::originals::acquire_fixed_manifest(
                    authority,
                    candidate,
                    pass.manifest_path(),
                    Some(pass.manifest_digest()),
                )?;
            }
            let selection = owners
                .evidence
                .current_read_selections(record)?
                .into_iter()
                .find(|selection| selection.manifest().digest() == pass.manifest_digest())
                .ok_or_else(|| {
                    AppError::cli(
                        "data_missing",
                        "Accepted PASS lacks its retained original manifest",
                    )
                })?;
            demands.insert(
                (id.clone(), selection.manifest().digest().clone()),
                (required, ManifestSource::Retained(selection)),
            );
        }
    }
    if let (Some(record), Some(required)) = (postrecord, postobligations) {
        for selection in owners.evidence.current_read_selections(record)? {
            demands
                .entry((record.id().clone(), selection.manifest().digest().clone()))
                .or_insert((required, ManifestSource::Retained(selection)));
        }
    }
    if let (Some(selection), Some(required), Some(manifest)) = (
        preparation_selector.as_ref(),
        preparation_obligations.as_ref(),
        preparation_manifest.as_ref(),
    ) {
        demands
            .entry((selection.attempt_id.clone(), manifest.digest().clone()))
            .or_insert((required, ManifestSource::Requested(manifest)));
    }
    if let (Some(record), Some(required), Some(manifest)) =
        (postrecord, postobligations, review_manifest.as_ref())
    {
        demands
            .entry((record.id().clone(), manifest.digest().clone()))
            .or_insert((required, ManifestSource::Requested(manifest)));
    }
    let paths = demands.values().flat_map(|(_, source)| {
        source
            .manifest()
            .read_set()
            .iter()
            .map(|row| row.path.as_str())
    });
    let observed = crate::evidence::originals::observe_input_paths(authority, paths);
    let evaluations = demands
        .iter()
        .map(|((id, digest), (required, source))| {
            let manifest = source.manifest();
            let mut input = manifest
                .read_set()
                .iter()
                .map(|row| observed[row.path.as_str()].clone())
                .collect::<Vec<_>>();
            input.sort_unstable_by(|a, b| a.path.cmp(&b.path));
            let evaluation = owners.evidence.evaluate(
                view.source.profile(),
                &cut,
                required,
                &owners.attempt,
                id,
                manifest,
                &input,
                evaluation_time_ms,
            )?;
            Ok(((id.clone(), digest.clone()), evaluation))
        })
        .collect::<Result<std::collections::BTreeMap<_, _>, AppError>>()?;
    let assessments = read
        .work_packages()
        .iter()
        .enumerate()
        .map(|(i, row)| {
            let evidence = row
                .accepted_attempt_id()
                .zip(row.evidence_selector())
                .and_then(|(id, selector)| {
                    evaluations.get(&(id.clone(), selector.manifest_digest().clone()))
                });
            ReleaseWorkPackageAssessmentV1 {
                work_package_id: row.work_package_id(),
                obligations: obligations[i],
                evidence,
            }
        })
        .collect::<Vec<_>>();
    let work_package_originals = read
        .work_packages()
        .iter()
        .zip(&originals)
        .filter_map(|(row, o)| row.qualified().zip(*o))
        .collect::<Vec<_>>();
    let finding_facts = owners.finding.release_facts(
        view.source.profile(),
        &owners.planning,
        &owners.work_package,
        &work_package_originals,
        &owners.attempt,
    )?;
    let issue_target = keelume_engine::planning::draft::IssueGateTargetV1::Release {
        plan: read.plan_ref().clone(),
        work_packages: work_package_originals
            .iter()
            .map(|(qualified, _)| qualified.approved_ref().clone())
            .collect(),
    };
    let issue_commitments = obligations
        .iter()
        .flatten()
        .map(|obligations| {
            owners
                .work_package
                .issue_commitment_facts(&owners.planning, obligations)
                .map_err(AppError::from)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let issue_gate =
        crate::planning::service::issue_gate(store, view, &issue_target, issue_commitments)?;
    let snapshot = owners.release.snapshot(
        &read,
        &assessments,
        &finding_facts,
        &issue_gate,
        evaluation_time_ms,
    )?;
    let attempt_issue_gate = match (postrecord, postobligations) {
        (Some(record), Some(obligations))
            if owners
                .attempt
                .require_same_approval(record, obligations.qualified())
                .is_ok() =>
        {
            let qualified = obligations.qualified();
            let facts = owners
                .work_package
                .issue_commitment_facts(&owners.planning, obligations)?;
            let target = keelume_engine::planning::draft::IssueGateTargetV1::AttemptPass {
                work_package: qualified.approved_ref().clone(),
                plan: qualified.selected_plan_ref().clone(),
            };
            Some(crate::planning::service::issue_gate(
                store,
                view,
                &target,
                vec![facts],
            )?)
        }
        _ => None,
    };
    let mut implementation_review = None;
    let postreview = match (selector, postrecord, postoriginal) {
        (Some(selector), Some(record), Some(original)) => {
            let findings = postqualified
                .as_ref()
                .filter(|q| owners.attempt.require_same_approval(record, q).is_ok())
                .zip(postobligations)
                .map(|(q, obligations)| {
                    owners.finding.attempt_facts(
                        view.source.profile(),
                        &owners.planning,
                        q,
                        obligations.original(),
                        &owners.attempt,
                        Some(record.id()),
                    )
                })
                .transpose()?;
            let values = evaluations
                .iter()
                .filter_map(|((id, _), value)| (id == record.id()).then_some(value))
                .collect::<Vec<_>>();
            let context = super::postreview::CurrentPostreviewContextV2::from_current(
                &super::postreview::CurrentPostreviewReadPrefixV2 {
                    generation_id: store.generation_id().clone(),
                    last_sequence: cut.sequence,
                    last_digest: cut.event_digest.clone(),
                    byte_boundary: view.source.cut().byte_boundary,
                },
                &cut,
                &selector.actor,
                &owners.planning.selected_approved()?,
                original,
                postqualified.as_ref(),
                &owners.attempt,
                record,
                &owners.finding,
                findings.as_ref(),
                &owners.evidence,
                &values,
                attempt_issue_gate.as_ref(),
                &snapshot,
            )?;
            if let Some(input) = review_input {
                use keelume_engine::attempt::live::{
                    AttemptCurrentRequestV1, AttemptPostreviewWorkspaceFactsV1,
                    AttemptProgressOwnerFactsV1, AttemptReviewOwnerFactsV1,
                };
                use serde_json::json;
                let mut gaps = Vec::new();
                let mut proposal = None;
                let review_basis = if input.bound || input.intent.is_some() {
                    record.review_basis_root()?
                } else {
                    None
                };
                let review_subject = if input.bound {
                    match (review_basis.as_ref(), findings.as_ref()) {
                        (Some(basis), Some(facts))
                            if input.manifest_path().is_none() || review_manifest.is_some() =>
                        {
                            Some(super::ImplementationReviewSubjectV1 {
                                review_basis_root: basis.clone(),
                                findings: facts
                                    .applicable()
                                    .iter()
                                    .map(|finding| {
                                        (
                                            finding.finding_id().clone(),
                                            (
                                                finding.record_root().clone(),
                                                finding.correction_lineage_root().cloned(),
                                            ),
                                        )
                                    })
                                    .collect(),
                                evidence_selector: input
                                    .manifest_path()
                                    .zip(review_manifest.as_ref())
                                    .map(|(path, manifest)| {
                                        (path.clone(), manifest.digest().clone())
                                    }),
                            })
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                if let Some(intent) = &input.intent {
                    if let Some(expected) = &intent.expected_subject {
                        let current = review_subject.as_ref().ok_or_else(|| {
                            AppError::cli(
                                "implementation_review_subject_unavailable",
                                "this reading cannot establish the retained review subject",
                            )
                        })?;
                        expected.require_same_judged_subject(current, &intent.findings)?;
                    }
                    if let (Some(obligations), Some(facts)) = (postobligations, findings.as_ref()) {
                        let qualified = obligations.qualified();
                        // Join caller judgments to the complete owner's V, in
                        // owner order. No classification or default resolution.
                        let dispositions = facts
                            .applicable()
                            .iter()
                            .filter_map(|finding| {
                                intent.findings.get(finding.finding_id()).map(|disposition| json!({
                                "finding_id":finding.finding_id(),
                                "finding_record_root":finding.record_root(),
                                "correction_lineage_root":finding.correction_lineage_root(),
                                "disposition":disposition
                            }))
                            })
                            .collect::<Vec<_>>();
                        if dispositions.len() != intent.findings.len() {
                            return Err(AppError::cli(
                                "invalid_request",
                                "review names a Finding outside the owner-produced V",
                            ));
                        }
                        let submission = record.submission_record().ok_or_else(|| {
                            AppError::cli("data_missing", "review reading lacks its Submit")
                        })?;
                        let candidate = record.fixed_candidate().ok_or_else(|| {
                            AppError::cli(
                                "data_missing",
                                "review reading lacks its fixed candidate",
                            )
                        })?;
                        let evidence = review_manifest.as_ref().and_then(|manifest| {
                            evaluations.get(&(record.id().clone(), manifest.digest().clone()))
                        });
                        let request = json!({
                            "protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"action":"review",
                            "project_id":record.project_id(),"generation_id":record.generation_id(),
                            "operation_epoch":owners.bootstrap.operation_epoch(),"operation_id":intent.operation_id,
                            "attempt_id":record.id(),"actor_reference":input.selector.actor,
                            "reviewer_reference":input.selector.actor,"expected":cut,
                            "expected_record_root":record.root(),"expected_binding_root":record.binding_root(),
                            "expected_submission_root":submission.root(),"expected_candidate_root":candidate.root(),
                            "expected_review_basis_root":review_basis.as_ref().ok_or_else(|| {
                                AppError::cli("data_missing", "review basis is absent")
                            })?,
                            "expected_evidence_root":review_manifest.as_ref().map(|_| owners.evidence.root()),
                            "evidence_selector":review_manifest.as_ref().map(|manifest| json!({
                                "manifest_path":intent.manifest_path,"manifest_digest":manifest.digest()
                            })),
                            "verdict":intent.verdict,"findings":dispositions,"statement":intent.statement
                        });
                        let typed = AttemptCurrentRequestV1::from_json(
                            &keelume_model::canonicalize_json_value_v1(&request)?,
                        )?;
                        let AttemptCurrentRequestV1::Review(review) = typed else {
                            return Err(AppError::cli(
                                "invalid_request",
                                "expected Review request",
                            ));
                        };
                        // Reuse the already qualified WorkPackage set from this reading.
                        let required = qualified.required_upstream_work_package_ids()?;
                        let dependencies = required
                            .iter()
                            .filter_map(|id| {
                                read.work_packages()
                                    .iter()
                                    .find(|row| row.work_package_id() == id)
                                    .and_then(|row| row.qualified())
                                    .cloned()
                            })
                            .collect::<Vec<_>>();
                        let policies = record.workset_policy().into_iter().collect::<Vec<_>>();
                        let (workset, universe) =
                            crate::attempt::git_probe::observe_current_workset(
                                store,
                                &view.source,
                                &owners,
                                authority,
                                record.id(),
                                record.original_delivery_base(),
                                &policies,
                            )?;
                        authority.validate_universe(&universe)?;
                        let workspace = AttemptPostreviewWorkspaceFactsV1 {
                            workspace: crate::attempt::git_probe::workspace_facts(authority)?,
                            workset,
                            final_head: authority.revalidate(RevalidationMode::PinnedHead)?,
                        };
                        // This is the same pure preparation used by the writer.
                        // No prepared event, receipt or next state escapes here.
                        let issue_admission =
                            if review.verdict() == keelume_model::ReviewVerdict::Pass {
                                attempt_issue_gate
                                    .as_ref()
                                    .ok_or_else(|| {
                                        AppError::cli(
                                            "issue_gate_not_evaluated",
                                            "PASS proposal lacks the same-cut Issue gate",
                                        )
                                    })
                                    .and_then(|gate| gate.require_clear().map_err(AppError::from))
                            } else {
                                Ok(())
                            };
                        match issue_admission {
                            Ok(()) => match owners.attempt.prepare_review(
                                view.source.profile(),
                                review,
                                &cut,
                                &owners.roots(),
                                AttemptReviewOwnerFactsV1 {
                                    current: AttemptProgressOwnerFactsV1 {
                                        qualified,
                                        original: obligations.original(),
                                        dependencies: &dependencies,
                                        findings: facts,
                                    },
                                    evidence: evidence.map(|value| value.attempt_facts()),
                                },
                                &workspace,
                                evaluation_time_ms,
                            ) {
                                Ok(_) => proposal = Some(request),
                                Err(error) => gaps.push(json!({"source":"attempt","error":error})),
                            },
                            Err(error) => gaps.push(json!({"source":"issue","error":error})),
                        }
                    } else {
                        gaps.push(json!({"source":"work_package","reason":"current_qualified_approval_or_finding_facts_unavailable"}));
                    }
                } else {
                    gaps.push(json!({"source":"caller","reason":"review_intent_required"}));
                }
                let (schema_version, kind, projection_key, projection) = if input.overview {
                    (
                        if input.bound { 3 } else { 2 },
                        "implementation_review_overview",
                        "postreview_overview",
                        context.overview_output(),
                    )
                } else {
                    (
                        1,
                        "implementation_review_handoff",
                        "postreview_handoff",
                        context.into_handoff_output(),
                    )
                };
                let mut output = json!({
                    "protocol":keelume_model::NG_PROTOCOL,"schema_version":schema_version,"kind":kind,
                    "project_id":record.project_id(),"generation_id":record.generation_id(),
                    (projection_key):projection,
                    "finding_facts_status":if findings.is_some() {"evaluated"} else {"not_evaluated"},
                    "applicable_findings":findings.as_ref().map(|facts| facts.applicable()),
                    "required_pass_finding_ids":findings.as_ref().map(|facts| {
                        facts.applicable().iter().filter(|row| row.pass_disposition_required())
                            .map(|row| row.finding_id()).collect::<Vec<_>>()
                    }),
                    "gaps":gaps,"review_proposal":proposal,"write_authorized":false,
                    "publication":"not_attempted",
                    "limitations":["A proposal is not a Review or Accepted receipt; mutation rechecks the fresh writer cut."]
                });
                if input.bound {
                    output["review_subject"] =
                        json!(review_subject.as_ref().map(|subject| subject.output()));
                    output["limitations"].as_array_mut().expect("limitations array").push(json!(
                        "The retained subject pins the submitted basis, judged Finding versions/lineage and selected manifest; it authenticates neither origin nor actual reading and does not pin unrelated events or evaluation time."
                    ));
                }
                implementation_review = Some(output);
                None
            } else {
                Some(context)
            }
        }
        (None, None, None) => None,
        _ => {
            return Err(AppError::cli(
                "data_missing",
                "postreview lacks its required original",
            ));
        }
    };
    let controlled_evidence = evidence_demand
        .map(|demand| {
            let current = demand
                .current
                .then(|| super::evidence::current_output(view))
                .transpose()?;
            let verification_plan = match (
                preparation,
                preparation_selector.as_ref(),
                preparation_facts.as_ref(),
                preparation_obligations.as_ref(),
                preparation_manifest.as_ref(),
            ) {
                (
                    Some(input),
                    Some(selection),
                    Some((record, _)),
                    Some(required),
                    Some(manifest),
                ) => {
                    let evaluation = evaluations
                        .get(&(selection.attempt_id.clone(), manifest.digest().clone()))
                        .ok_or_else(|| {
                            AppError::cli("data_missing", "requested Evidence evaluation is absent")
                        })?;
                    Some(super::evidence::preparation_output(
                        input,
                        selection,
                        authority.canonical_root(),
                        &owners,
                        record,
                        &cut,
                        manifest,
                        required,
                        evaluation,
                    )?)
                }
                (None, None, None, None, None) => None,
                _ => {
                    return Err(AppError::cli(
                        "data_missing",
                        "requested Evidence inputs are incomplete",
                    ));
                }
            };
            Ok(super::ControlledEvidenceReadResultV1 {
                current,
                verification_plan,
            })
        })
        .transpose()?;
    let release = owners.release.current(&snapshot)?;
    Ok(CurrentReadingV1 {
        snapshot,
        release,
        postreview,
        controlled_evidence,
        implementation_review,
    })
}
