//! Immutable read identities and explicit observations of their freshness.
//! Domain current-family composition is separate from source acquisition.

pub(crate) mod acquisition;
pub(crate) mod current;
pub(crate) mod evidence;
pub(crate) mod history;
pub(crate) mod postreview;
pub(crate) mod release;
#[cfg(test)]
mod tests;

use keelume_model::{ProjectId, WorkspaceBinding, workspace::FileIdentity};
use keelume_store::read::{IndexedReadPrefix, ReadPrefix};
use serde::Serialize;

use crate::error::AppError;

/// A finite, explicitly requested observation. Construction cannot create an
/// unbounded scan result or confer write authority.
#[derive(Clone, Debug)]
pub struct WorksetReadPaths(Vec<keelume_model::RepoRelativePath>);

impl WorksetReadPaths {
    pub fn new(paths: Vec<keelume_model::RepoRelativePath>) -> Result<Self, AppError> {
        if paths.is_empty()
            || paths.len() > 64
            || paths.iter().map(|path| path.as_str().len()).sum::<usize>() > 16_384
            || paths
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != paths.len()
        {
            return Err(AppError::cli(
                "invalid_request",
                "live_paths requires 1..64 distinct paths and at most 16384 path bytes",
            ));
        }
        Ok(Self(paths))
    }

    pub(crate) fn from_wire(paths: Option<Vec<String>>) -> Result<Option<Self>, AppError> {
        paths
            .map(|paths| {
                let paths = paths
                    .into_iter()
                    .map(keelume_model::RepoRelativePath::new)
                    .collect::<Result<Vec<_>, _>>()?;
                Self::new(paths)
            })
            .transpose()
    }
}

/// Read-only packet request; it cannot carry a mutation intent.
#[derive(Clone, Debug)]
pub struct PlanReviewPacketRequest(pub(crate) crate::review::input::PlanReviewPacketInput);

/// Read-only packet request, separate from WorkPackage mutation requests.
#[derive(Clone, Debug)]
pub struct WorkPackageReviewPacketRequest(
    pub(crate) crate::review::input::WorkPackageReviewPacketInput,
);

/// Two named read-only review families; no arbitrary operation registry.
#[derive(Clone, Debug, Default)]
pub struct ReviewReadDemand {
    pub plan: Option<PlanReviewPacketRequest>,
    pub work_package: Option<WorkPackageReviewPacketRequest>,
}

#[derive(Debug, Default)]
pub struct ReviewReadResults {
    plan: Option<keelume_engine::ReviewCoverageV1>,
    work_package: Option<keelume_engine::WorkPackageSpecReviewCoverageV1>,
}

impl ReviewReadResults {
    pub fn plan(&self) -> Option<&keelume_engine::ReviewCoverageV1> {
        self.plan.as_ref()
    }
    pub fn work_package(&self) -> Option<&keelume_engine::WorkPackageSpecReviewCoverageV1> {
        self.work_package.as_ref()
    }
}

#[derive(Debug)]
pub struct ReviewReadView {
    version: ReadVersion,
    results: ReviewReadResults,
}
impl ReviewReadView {
    pub fn version(&self) -> &ReadVersion {
        &self.version
    }
    pub fn results(&self) -> &ReviewReadResults {
        &self.results
    }
}

/// Current output families only. Neither demand loads Evidence or Release.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CurrentReadDemand {
    Summary,
    Active,
}

/// The existing preparation wire contract, retained as a read selector. A held
/// template remains an observation; execution always performs fresh admission.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRunPreparationV1 {
    protocol: String,
    schema_version: u64,
    kind: String,
    actor_reference: String,
    attempt_id: String,
    operation_id: String,
    manifest_path: String,
    selected_verification_ids: Vec<String>,
    #[serde(
        default,
        deserialize_with = "EvidenceRunPreparationV1::deserialize_raw_output_directory"
    )]
    raw_output_directory: Option<std::path::PathBuf>,
}
pub(crate) struct EvidencePreparationSelectorV1 {
    pub(crate) attempt_id: keelume_model::AttemptId,
    pub(crate) actor: keelume_model::DeclaredRef,
    pub(crate) manifest_path: keelume_model::RepoRelativePath,
}
impl EvidenceRunPreparationV1 {
    // Missing and explicit null have different meanings in schema 2. The
    // default applies only to a missing field; a present value must be a path.
    fn deserialize_raw_output_directory<'de, D>(
        deserializer: D,
    ) -> Result<Option<std::path::PathBuf>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        <std::path::PathBuf as serde::Deserialize<'de>>::deserialize(deserializer).map(Some)
    }

    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        let input: Self =
            serde_json::from_value(keelume_model::canonical::parse_json_strict(bytes)?)
                .map_err(|error| AppError::cli("evidence_execution", error.to_string()))?;
        input.selection()?;
        Ok(input)
    }
    pub(crate) fn selection(&self) -> Result<EvidencePreparationSelectorV1, AppError> {
        // Typed Application callers can deserialize this public selector too.
        // Keep wire checks on the common fresh/held acquisition boundary.
        let raw_valid = match &self.raw_output_directory {
            None => self.schema_version == 2,
            Some(path) => {
                path.is_absolute()
                    && (self.schema_version == 1
                        || (path.file_name().is_some()
                            && !path.as_os_str().as_encoded_bytes().contains(&0)
                            && !path.components().any(|component| {
                                matches!(component, std::path::Component::ParentDir)
                            })))
            }
        };
        if self.protocol != keelume_model::NG_PROTOCOL
            || !matches!(self.schema_version, 1 | 2)
            || self.kind != "evidence_run_preparation"
            || !raw_valid
        {
            return Err(AppError::cli(
                "evidence_execution",
                "unsupported controlled Evidence preparation",
            ));
        }
        Ok(EvidencePreparationSelectorV1 {
            attempt_id: keelume_model::AttemptId::new(&self.attempt_id)?,
            actor: keelume_model::DeclaredRef::new(&self.actor_reference)?,
            manifest_path: keelume_model::RepoRelativePath::new(&self.manifest_path)?,
        })
    }
}

/// NG current facts and the existing controlled-run preparation observation.
/// All outputs are materialized at one cut. This is not an execution permit.
#[derive(Clone, Debug, Default)]
pub struct ControlledEvidenceReadDemandV1 {
    pub current: bool,
    pub verification_plan: Option<EvidenceRunPreparationV1>,
}
#[derive(Debug, Default)]
pub struct ControlledEvidenceReadResultV1 {
    pub(crate) current: Option<serde_json::Value>,
    pub(crate) verification_plan: Option<serde_json::Value>,
}
impl ControlledEvidenceReadResultV1 {
    pub fn current(&self) -> Option<&serde_json::Value> {
        self.current.as_ref()
    }
    pub fn verification_plan(&self) -> Option<&serde_json::Value> {
        self.verification_plan.as_ref()
    }
}

/// A bounded, named batch, not a registry of arbitrary deferred queries.
#[derive(Clone, Debug, Default)]
pub struct BatchReadDemand {
    pub current: Option<CurrentReadDemand>,
    pub work_package_preparation: Option<WorkPackagePreparationContextRequest>,
    pub effective: bool,
    pub capsule: Option<CapsuleReadDemand>,
    pub controlled_evidence: Option<ControlledEvidenceReadDemandV1>,
    pub evidence_current: bool,
    pub evidence_query: Option<EvidenceQueryDemand>,
    pub release: Option<ReleaseReadDemand>,
    pub review: ReviewReadDemand,
    pub attempt: AttemptReadDemand,
    pub finding: FindingReadDemand,
}

impl From<CurrentReadDemand> for BatchReadDemand {
    fn from(current: CurrentReadDemand) -> Self {
        Self {
            current: Some(current),
            ..Self::default()
        }
    }
}

impl BatchReadDemand {
    /// Only the delivered current execution family, optionally with Active.
    /// Mixed retired aggregate demands must not fall back to another producer.
    pub(crate) fn postreview_family(&self) -> bool {
        self.release.is_some()
            || matches!(self.capsule, Some(CapsuleReadDemand::CurrentPostreview(_)))
    }

    pub(crate) fn validate_postreview_family(&self) -> Result<(), AppError> {
        if self
            .controlled_evidence
            .as_ref()
            .is_some_and(|d| !d.current && d.verification_plan.is_none())
        {
            return Err(AppError::cli(
                "invalid_request",
                "controlled Evidence demand is empty",
            ));
        }
        let mut rest = self.clone();
        if matches!(rest.capsule, Some(CapsuleReadDemand::CurrentPostreview(_))) {
            rest.capsule = None;
        }
        rest.release = None;
        rest.controlled_evidence = None;
        if rest.current.is_none() {
            rest.current = Some(CurrentReadDemand::Active);
        }
        if rest.current_only() != Some(CurrentReadDemand::Active) {
            return Err(AppError::not_yet_migrated(
                "NG-006",
                "mixed postreview/release read family",
            ));
        }
        Ok(())
    }

    pub(crate) fn execution_only(&self) -> Option<&CurrentExecutionReadSelectorV1> {
        let Some(CapsuleReadDemand::CurrentExecution(selector)) = &self.capsule else {
            return None;
        };
        let mut rest = self.clone();
        rest.capsule = None;
        if rest.current.is_none() {
            rest.current = Some(CurrentReadDemand::Active);
        }
        (rest.current_only() == Some(CurrentReadDemand::Active)).then_some(selector)
    }

    pub(crate) fn current_only(&self) -> Option<CurrentReadDemand> {
        match self {
            Self {
                current: Some(current),
                work_package_preparation: None,
                effective: false,
                capsule: None,
                controlled_evidence: None,
                evidence_current: false,
                evidence_query: None,
                release: None,
                review:
                    ReviewReadDemand {
                        plan: None,
                        work_package: None,
                    },
                attempt:
                    AttemptReadDemand {
                        current: None,
                        readiness: None,
                        live_paths: None,
                    },
                finding:
                    FindingReadDemand {
                        current: None,
                        eligibility: None,
                    },
            } => Some(*current),
            _ => None,
        }
    }
}

/// Explicit Approved Plan selection; this read does not require a WorkPackageSpec.
#[derive(Clone, Debug)]
pub struct WorkPackagePreparationContextRequest {
    pub plan_ref: keelume_model::PlanRef,
    pub work_package_id: keelume_model::WorkPackageId,
}

/// One named context request. Results are observations, not lease or command
/// authority; pending mode retains its original workset checks during acquire.
#[derive(Clone, Debug)]
pub enum CapsuleReadDemand {
    /// Strict declared-reference NG context. No legacy actor conversion.
    CurrentExecution(CurrentExecutionReadSelectorV1),
    CurrentPostreview(CurrentPostreviewReadSelectorV2),
    /// Explicit finite live diagnosis, kept separate from the canonical capsule.
    ActiveWorkset {
        attempt_id: keelume_model::AttemptId,
        actor_context: keelume_engine::ExecutionActorContextV1,
        paths: WorksetReadPaths,
    },
    Active {
        attempt_id: keelume_model::AttemptId,
        actor_context: keelume_engine::ExecutionActorContextV1,
    },
    Pending {
        attempt_id: keelume_model::AttemptId,
        work_package_id: keelume_model::WorkPackageId,
        actor: keelume_model::ActorRef,
        codex_task_source: Option<keelume_model::SourceRef>,
    },
}

/// A read selector, never a caller-supplied eligibility or write capability.
#[derive(Clone, Debug)]
pub struct CurrentExecutionReadSelectorV1 {
    pub generation: keelume_model::GenerationId,
    pub project: keelume_model::ProjectId,
    pub actor: keelume_model::DeclaredRef,
    pub attempt: keelume_model::AttemptId,
    pub expected_context_digest: Option<keelume_model::Sha256Digest>,
}

/// Fresh source selector. The expected prefix binds canonical originals only;
/// it carries no historical evaluation time or held context digest.
#[derive(Clone, Debug)]
pub struct CurrentPostreviewReadSelectorV2 {
    pub generation: keelume_model::GenerationId,
    pub project: keelume_model::ProjectId,
    pub actor: keelume_model::DeclaredRef,
    pub attempt: keelume_model::AttemptId,
    pub expected_read_prefix: Option<serde_json::Value>,
}

/// Caller semantics for a fresh implementation review reading. Current authority
/// comes from the owners; schema 4 retains only previously returned subject references.
pub(crate) struct ImplementationReviewReadV1 {
    pub(crate) selector: CurrentPostreviewReadSelectorV2,
    pub(crate) intent: Option<ImplementationReviewIntentV1>,
    pub(crate) overview: bool,
    pub(crate) bound: bool,
    pub(crate) read_manifest_path: Option<keelume_model::RepoRelativePath>,
}

pub(crate) struct ImplementationReviewIntentV1 {
    pub(crate) operation_id: keelume_model::Sha256Digest,
    pub(crate) verdict: keelume_model::ReviewVerdict,
    pub(crate) findings: std::collections::BTreeMap<
        keelume_model::FindingId,
        keelume_engine::attempt::live::AttemptReviewDispositionV1,
    >,
    pub(crate) statement: keelume_model::ValidatedText,
    pub(crate) manifest_path: Option<keelume_model::RepoRelativePath>,
    pub(crate) expected_subject: Option<ImplementationReviewSubjectV1>,
}

/// Original owner references retained by the caller, not a new authority root,
/// authentication token, global read-prefix or proof of actual reading.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ImplementationReviewSubjectV1 {
    pub(crate) review_basis_root: keelume_model::Sha256Digest,
    pub(crate) findings: std::collections::BTreeMap<
        keelume_model::FindingId,
        (
            keelume_model::Sha256Digest,
            Option<keelume_model::Sha256Digest>,
        ),
    >,
    pub(crate) evidence_selector:
        Option<(keelume_model::RepoRelativePath, keelume_model::Sha256Digest)>,
}

impl ImplementationReviewSubjectV1 {
    fn from_value(value: serde_json::Value) -> Result<Self, AppError> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            review_basis_root: String,
            findings: Vec<Finding>,
            evidence_selector: serde_json::Value,
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Finding {
            finding_id: String,
            finding_record_root: String,
            correction_lineage_root: serde_json::Value,
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Manifest {
            manifest_path: String,
            manifest_digest: String,
        }
        let invalid = |detail| AppError::cli("invalid_request", detail);
        let input: Input =
            serde_json::from_value(value).map_err(|error| invalid(error.to_string()))?;
        let mut findings = std::collections::BTreeMap::new();
        for row in input.findings {
            let lineage = if row.correction_lineage_root.is_null() {
                None
            } else {
                Some(keelume_model::Sha256Digest::new(
                    row.correction_lineage_root.as_str().ok_or_else(|| {
                        invalid("Finding lineage must be a digest or null".into())
                    })?,
                )?)
            };
            if findings
                .insert(
                    keelume_model::FindingId::new(row.finding_id)?,
                    (
                        keelume_model::Sha256Digest::new(row.finding_record_root)?,
                        lineage,
                    ),
                )
                .is_some()
            {
                return Err(invalid(
                    "review subject Finding references must be unique".into(),
                ));
            }
        }
        let evidence_selector = if input.evidence_selector.is_null() {
            None
        } else {
            let manifest: Manifest = serde_json::from_value(input.evidence_selector)
                .map_err(|error| invalid(error.to_string()))?;
            Some((
                keelume_model::RepoRelativePath::new(manifest.manifest_path)?,
                keelume_model::Sha256Digest::new(manifest.manifest_digest)?,
            ))
        };
        Ok(Self {
            review_basis_root: keelume_model::Sha256Digest::new(input.review_basis_root)?,
            findings,
            evidence_selector,
        })
    }

    pub(crate) fn output(&self) -> serde_json::Value {
        serde_json::json!({
            "review_basis_root":self.review_basis_root,
            "findings":self.findings.iter().map(|(id, (record, lineage))| serde_json::json!({
                "finding_id":id,"finding_record_root":record,"correction_lineage_root":lineage,
            })).collect::<Vec<_>>(),
            "evidence_selector":self.evidence_selector.as_ref().map(|(path, digest)| serde_json::json!({
                "manifest_path":path,"manifest_digest":digest,
            })),
        })
    }

    pub(crate) fn require_same_judged_subject(
        &self,
        current: &Self,
        judgments: &std::collections::BTreeMap<
            keelume_model::FindingId,
            keelume_engine::attempt::live::AttemptReviewDispositionV1,
        >,
    ) -> Result<(), AppError> {
        if self.review_basis_root != current.review_basis_root
            || self.evidence_selector != current.evidence_selector
            || judgments.keys().any(|id| {
                !self.findings.contains_key(id) || self.findings.get(id) != current.findings.get(id)
            })
        {
            return Err(AppError::cli(
                "implementation_review_subject_mismatch",
                "the submitted candidate, a judged Finding version/lineage or selected manifest differs from the retained review subject; read and judge the intended subject explicitly",
            ));
        }
        Ok(())
    }
}

impl ImplementationReviewReadV1 {
    pub(crate) fn from_value(mut value: serde_json::Value) -> Result<Self, crate::error::AppError> {
        use crate::error::AppError;
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            protocol: String,
            schema_version: u64,
            kind: String,
            generation_id: String,
            project_id: String,
            attempt_id: String,
            reviewer_reference: String,
            review_intent: serde_json::Value,
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Intent {
            operation_id: String,
            verdict: String,
            findings: Vec<Disposition>,
            statement: String,
            evidence_manifest_path: serde_json::Value,
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Disposition {
            finding_id: String,
            disposition: String,
        }
        let invalid = |detail| AppError::cli("invalid_request", detail);
        let bound = value["schema_version"] == 4;
        if bound && value.get("review_intent").is_none() {
            return Err(invalid("schema 4 requires explicit review_intent".into()));
        }
        let selected_manifest = if bound {
            Some(
                value
                    .as_object_mut()
                    .and_then(|object| object.remove("evidence_manifest_path"))
                    .ok_or_else(|| {
                        invalid("schema 4 requires explicit evidence_manifest_path".into())
                    })?,
            )
        } else {
            None
        };
        let read_manifest_path = match selected_manifest.as_ref() {
            Some(serde_json::Value::String(path)) => {
                Some(keelume_model::RepoRelativePath::new(path.clone())?)
            }
            Some(serde_json::Value::Null) | None => None,
            _ => return Err(invalid("manifest path must be string or null".into())),
        };
        let expected_subject = if bound && !value["review_intent"].is_null() {
            let intent = value
                .get_mut("review_intent")
                .and_then(serde_json::Value::as_object_mut)
                .ok_or_else(|| invalid("review intent must be an object or null".into()))?;
            if intent.contains_key("evidence_manifest_path") {
                return Err(invalid(
                    "schema 4 selects evidence_manifest_path outside its intent".into(),
                ));
            }
            let subject = intent.remove("expected_subject").ok_or_else(|| {
                invalid("schema 4 intent requires the complete expected_subject".into())
            })?;
            intent.insert(
                "evidence_manifest_path".into(),
                selected_manifest.clone().expect("bound manifest selection"),
            );
            Some(ImplementationReviewSubjectV1::from_value(subject)?)
        } else {
            None
        };
        let overview = matches!(value["schema_version"].as_u64(), Some(3 | 4));
        if overview
            && value
                .as_object_mut()
                .and_then(|object| object.remove("projection"))
                != Some(serde_json::json!("overview"))
        {
            return Err(invalid(
                "implementation review schemas 3 and 4 require projection overview".into(),
            ));
        }
        let input: Input =
            serde_json::from_value(value).map_err(|error| invalid(error.to_string()))?;
        if input.protocol != keelume_model::NG_PROTOCOL
            || !matches!(input.schema_version, 2 | 3 | 4)
            || input.kind != "implementation"
        {
            return Err(invalid(
                "implementation review-handoff requires keelume/1 schema 2, or schema 3/4 overview"
                    .into(),
            ));
        }
        let intent = if input.review_intent.is_null() {
            None
        } else {
            let raw: Intent = serde_json::from_value(input.review_intent)
                .map_err(|error| invalid(error.to_string()))?;
            let verdict = match raw.verdict.as_str() {
                "pass" => keelume_model::ReviewVerdict::Pass,
                "changes_requested" => keelume_model::ReviewVerdict::ChangesRequested,
                _ => return Err(invalid("unknown review verdict".into())),
            };
            let manifest_path = if raw.evidence_manifest_path.is_null() {
                None
            } else {
                Some(keelume_model::RepoRelativePath::new(
                    raw.evidence_manifest_path
                        .as_str()
                        .ok_or_else(|| invalid("manifest path must be string or null".into()))?,
                )?)
            };
            if (verdict == keelume_model::ReviewVerdict::Pass) != manifest_path.is_some() {
                return Err(invalid(
                    "PASS requires a manifest path; CR requires null".into(),
                ));
            }
            let mut findings = std::collections::BTreeMap::new();
            for row in raw.findings {
                use keelume_engine::attempt::live::AttemptReviewDispositionV1;
                let disposition = match row.disposition.as_str() {
                    "open" => AttemptReviewDispositionV1::Open,
                    "resolved" => AttemptReviewDispositionV1::Resolved,
                    "not_applicable" => AttemptReviewDispositionV1::NotApplicable,
                    _ => return Err(invalid("unknown Finding disposition".into())),
                };
                if findings
                    .insert(keelume_model::FindingId::new(row.finding_id)?, disposition)
                    .is_some()
                {
                    return Err(invalid("Finding dispositions must be unique".into()));
                }
            }
            Some(ImplementationReviewIntentV1 {
                operation_id: keelume_model::Sha256Digest::new(raw.operation_id)?,
                verdict,
                findings,
                statement: keelume_model::ValidatedText::new(raw.statement)?,
                manifest_path,
                expected_subject,
            })
        };
        Ok(Self {
            selector: CurrentPostreviewReadSelectorV2 {
                generation: keelume_model::GenerationId::new(input.generation_id)?,
                project: keelume_model::ProjectId::new(input.project_id)?,
                attempt: keelume_model::AttemptId::new(input.attempt_id)?,
                actor: keelume_model::DeclaredRef::new(input.reviewer_reference)?,
                expected_read_prefix: None,
            },
            intent,
            overview,
            bound,
            read_manifest_path,
        })
    }

    pub(crate) fn manifest_path(&self) -> Option<&keelume_model::RepoRelativePath> {
        if self.bound {
            self.read_manifest_path.as_ref()
        } else {
            self.intent
                .as_ref()
                .and_then(|intent| intent.manifest_path.as_ref())
        }
    }
}

#[derive(Debug)]
pub struct CapsuleReadResult {
    capsule: keelume_engine::ExecutionCapsuleV1,
    handoff: serde_json::Value,
    workset_observation: Option<serde_json::Value>,
}

impl CapsuleReadResult {
    pub fn capsule(&self) -> &keelume_engine::ExecutionCapsuleV1 {
        &self.capsule
    }
    pub fn handoff(&self) -> &serde_json::Value {
        &self.handoff
    }
    pub fn workset_observation(&self) -> Option<&serde_json::Value> {
        self.workset_observation.as_ref()
    }
}

#[derive(Clone, Debug, Default)]
pub struct FindingReadDemand {
    pub current: Option<keelume_model::PlanRef>,
    pub eligibility: Option<FindingEligibilityDemand>,
}
#[derive(Clone, Debug)]
pub struct FindingEligibilityDemand {
    pub plan_ref: keelume_model::PlanRef,
    pub work_package_id: keelume_model::WorkPackageId,
}

/// Bounded, fully materialized Finding pages from one checked source.
#[derive(Debug, Default)]
pub struct FindingReadResults {
    current: Option<serde_json::Value>,
    eligibility: Option<serde_json::Value>,
    // Private read capability, paired with this batch's raw declaration and
    // selection seals. Never exported as eligibility or write authority.
    obligations: Option<keelume_engine::finding::FindingReadObligationsV1>,
}
impl FindingReadResults {
    pub fn current(&self) -> Option<&serde_json::Value> {
        self.current.as_ref()
    }
    pub fn eligibility(&self) -> Option<&serde_json::Value> {
        self.eligibility.as_ref()
    }
}

/// At most one named current work_package and one readiness record per batch.
#[derive(Clone, Debug, Default)]
pub struct AttemptReadDemand {
    pub current: Option<keelume_model::WorkPackageId>,
    pub readiness: Option<keelume_model::AttemptId>,
    pub live_paths: Option<WorksetReadPaths>,
}

#[derive(Debug, Serialize)]
pub struct AttemptCurrentResult {
    pub state_root: keelume_model::Sha256Digest,
    pub current: serde_json::Value,
    pub continuation: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workset_observation: Option<serde_json::Value>,
}

/// Bounded header, full counts and owner stats, plus a selected-record cursor.
#[derive(Debug, Default)]
pub struct AttemptReadResults {
    current: Option<AttemptCurrentResult>,
    readiness: Option<keelume_engine::attempt::AttemptReadinessV1>,
}

impl AttemptReadResults {
    pub fn current(&self) -> Option<&AttemptCurrentResult> {
        self.current.as_ref()
    }
    pub fn readiness(&self) -> Option<&keelume_engine::attempt::AttemptReadinessV1> {
        self.readiness.as_ref()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidenceQueryOutput {
    Reuse,
    VerificationPlan,
    Both,
}

#[derive(Clone, Debug)]
pub struct EvidenceQueryDemand {
    pub work_package_id: keelume_model::WorkPackageId,
    pub attempt_id: keelume_model::AttemptId,
    pub inputs: Vec<keelume_engine::evidence::EvidenceInputDeclarationV1>,
    pub output: EvidenceQueryOutput,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseReadDemand {
    Snapshot,
    Current,
}

#[derive(Debug, Serialize)]
pub struct EvidenceCurrentResult {
    pub state_root: keelume_model::Sha256Digest,
    pub current: keelume_engine::evidence::EvidenceCurrentProjectionV1,
}

#[derive(Debug)]
pub struct EvidenceQueryResult {
    pub reuse: Option<Vec<keelume_engine::evidence::EvidenceReuseDecisionV1>>,
    pub verification_plan: Option<keelume_engine::evidence::EvidenceVerificationPlanV1>,
}

/// Current observations, never persisted Release state or mutation authority.
#[derive(Debug, Serialize)]
pub struct ReleaseReconciliationStatusV1 {
    pub schema_version: u64,
    pub basis: &'static str,
    pub project_id: keelume_model::ProjectId,
    pub target_plan_ref: keelume_model::PlanRef,
    pub authority_last_sequence: u64,
    pub authority_last_event_digest: Option<keelume_model::Sha256Digest>,
    pub snapshot_root: keelume_model::Sha256Digest,
    pub finding_state_root: keelume_model::Sha256Digest,
    pub ready_for_reconciliation: bool,
    pub removed_work_package_blockers: Vec<keelume_engine::finding::FindingWorkPackageBlockerV1>,
}

/// Preserve the historical matrix's serialized fields and hash unchanged;
/// current reconciliation feasibility is explicit adjacent read metadata.
#[derive(Debug, Serialize)]
pub struct ReleaseSnapshotReadResult {
    #[serde(flatten)]
    pub historical: keelume_engine::release::ReleaseSnapshotV1,
    pub reconciliation: ReleaseReconciliationStatusV1,
}

#[derive(Debug)]
pub struct ReleaseReadResult {
    pub snapshot: ReleaseSnapshotReadResult,
    pub current: Option<keelume_engine::release::ReleaseCurrentV1>,
    pub state_root: Option<keelume_model::Sha256Digest>,
}

/// Every result is materialized from one source and published by one final
/// guard. Missing families stay absent; getters never acquire or fill them.
#[derive(Debug)]
pub struct BatchReadView {
    version: ReadVersion,
    work_package_preparation: Option<serde_json::Value>,
    raw_current: Option<ReadView>,
    effective: Option<EffectiveReadView>,
    capsule: Option<CapsuleReadResult>,
    evidence_current: Option<EvidenceCurrentResult>,
    evidence_query: Option<EvidenceQueryResult>,
    release: Option<ReleaseReadResult>,
    review: ReviewReadResults,
    attempt: AttemptReadResults,
    finding: FindingReadResults,
}

impl BatchReadView {
    pub fn controlled_evidence(&self) -> Option<&ControlledEvidenceReadResultV1> {
        self.raw_current.as_ref()?.controlled_evidence.as_ref()
    }
    pub fn postreview_context(&self) -> Option<&postreview::CurrentPostreviewContextV2> {
        self.raw_current.as_ref()?.postreview_context.as_ref()
    }
    pub fn current_release(&self) -> Option<&serde_json::Value> {
        match self.raw_current.as_ref()?.current_release.as_ref()? {
            CurrentReleaseReadResult::Snapshot(snapshot) => Some(snapshot.as_json()),
            CurrentReleaseReadResult::Current(value) => Some(value),
        }
    }
    /// Present only for Snapshot demand. Its canonical bytes belong to this
    /// same immutable reading; borrowing them does not observe current sources.
    pub fn current_release_snapshot(
        &self,
    ) -> Option<&keelume_engine::release::live::ReleaseCurrentSnapshotV1> {
        match self.raw_current.as_ref()?.current_release.as_ref()? {
            CurrentReleaseReadResult::Snapshot(snapshot) => Some(snapshot),
            CurrentReleaseReadResult::Current(_) => None,
        }
    }
    pub fn execution_context(&self) -> Option<&CurrentExecutionReadingV1> {
        self.raw_current.as_ref()?.execution_context.as_ref()
    }
    pub fn version(&self) -> &ReadVersion {
        &self.version
    }
    pub fn work_package_preparation(&self) -> Option<&serde_json::Value> {
        self.work_package_preparation.as_ref()
    }
    pub fn raw_current(&self) -> Option<&ReadView> {
        self.raw_current.as_ref()
    }
    pub fn effective(&self) -> Option<&EffectiveReadView> {
        self.effective.as_ref()
    }
    pub fn capsule(&self) -> Option<&CapsuleReadResult> {
        self.capsule.as_ref()
    }
    pub fn evidence_current(&self) -> Option<&EvidenceCurrentResult> {
        self.evidence_current.as_ref()
    }
    pub fn evidence_query(&self) -> Option<&EvidenceQueryResult> {
        self.evidence_query.as_ref()
    }
    pub fn release(&self) -> Option<&ReleaseReadResult> {
        self.release.as_ref()
    }
    pub fn review(&self) -> &ReviewReadResults {
        &self.review
    }
    pub fn attempt(&self) -> &AttemptReadResults {
        &self.attempt
    }
    pub fn finding(&self) -> &FindingReadResults {
        &self.finding
    }
}

/// Keep the demanded output only. Snapshot retains the owner's existing seal
/// (canonical bytes and JSON), without a second App-owned JSON payload.
#[derive(Debug)]
enum CurrentReleaseReadResult {
    Snapshot(Box<keelume_engine::release::live::ReleaseCurrentSnapshotV1>),
    Current(serde_json::Value),
}

/// Finalized immutable current facts and explicitly materialized read outputs.
/// No Store, full catalog, event prefix or full owner replay survives finalization.
#[derive(Debug)]
pub struct ReadView {
    version: ReadVersion,
    // Paired only after complete Engine finalization. No historical artifact
    // bodies or metadata catalog survives, and callers cannot supply a basis.
    summary: serde_json::Value,
    frontier: serde_json::Value,
    active: Option<serde_json::Value>,
    execution_context: Option<CurrentExecutionReadingV1>,
    execution_selector: Option<CurrentExecutionReadSelectorV1>,
    postreview_context: Option<postreview::CurrentPostreviewContextV2>,
    postreview_selector: Option<CurrentPostreviewReadSelectorV2>,
    current_release: Option<CurrentReleaseReadResult>,
    current_release_demand: Option<ReleaseReadDemand>,
    controlled_evidence: Option<ControlledEvidenceReadResultV1>,
    controlled_evidence_demand: Option<ControlledEvidenceReadDemandV1>,
}

/// Active reading composed from distinct checked owners. Private fields keep
/// the supplemental originals paired with the immutable execution reading.
#[derive(Debug)]
pub struct CurrentExecutionReadingV1 {
    context: keelume_engine::capsule::current::CurrentExecutionContextV1,
    finding_originals: keelume_engine::finding::live::FindingExecutionOriginalsV1,
    selector: CurrentExecutionReadSelectorV1,
}

impl ReadView {
    pub fn controlled_evidence(&self) -> Option<&ControlledEvidenceReadResultV1> {
        self.controlled_evidence.as_ref()
    }
    pub fn execution_context(&self) -> Option<&CurrentExecutionReadingV1> {
        self.execution_context.as_ref()
    }
    pub fn version(&self) -> &ReadVersion {
        &self.version
    }
    pub fn summary(&self) -> &serde_json::Value {
        &self.summary
    }
    pub fn frontier(&self) -> &serde_json::Value {
        &self.frontier
    }
    /// None means Active was not demanded, not that it was lazily loaded.
    pub fn active(&self) -> Option<&serde_json::Value> {
        self.active.as_ref()
    }
}

/// Finalized effective-plan facts for Ready/Blocked. This compilation belongs
/// to effective evaluation, not the ordinary Active selection in ReadView.
#[derive(Debug)]
pub struct EffectiveReadView {
    inputs: std::sync::Arc<EffectiveReadInputs>,
    ready: serde_json::Value,
    blocked: serde_json::Value,
}

/// Already-checked current facts, shared with Release without rendering
/// undemanded Ready/Blocked outputs or retaining a historical catalog.
#[derive(Debug)]
struct EffectiveReadInputs {
    version: ReadVersion,
    compilation: keelume_engine::CurrentCompilation,
    projection: keelume_engine::plan_transition::PlanTransitionCurrentV1,
}

impl EffectiveReadView {
    pub fn version(&self) -> &ReadVersion {
        &self.inputs.version
    }
    pub fn compilation(&self) -> &keelume_engine::CurrentCompilation {
        &self.inputs.compilation
    }
    pub fn projection(&self) -> &keelume_engine::plan_transition::PlanTransitionCurrentV1 {
        &self.inputs.projection
    }
    pub fn ready(&self) -> &serde_json::Value {
        &self.ready
    }
    pub fn blocked(&self) -> &serde_json::Value {
        &self.blocked
    }
}

/// Identifies an acquired source, not a command request, lease, or current seal.
/// Complete effective roots are added by the requested owner-family projection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReadVersion {
    project_id: ProjectId,
    prefix: ReadSource,
    git: GitReadObservation,
}

/// Preserve the full-prefix wire shape for existing history cursors. Indexed
/// sources explicitly serialize validation=indexed_chain and have no raw SHA.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum ReadSource {
    Full(ReadPrefix),
    Indexed(IndexedReadPrefix),
    Current(CurrentReadSourceV2),
}

/// A checked current coordinate with a narrow immutable event anchor for
/// explicit refresh. No owner state, source handle or authorization is retained.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CurrentReadSourceV2 {
    validation: &'static str,
    canonical_root: std::path::PathBuf,
    profile: keelume_model::current::profile::CurrentProfile,
    cut: keelume_store::current_state::CurrentCutV2,
    operation_address: keelume_model::event::OperationAddress,
}

impl ReadSource {
    pub fn canonical_root(&self) -> &std::path::Path {
        match self {
            Self::Full(p) => p.canonical_root(),
            Self::Indexed(p) => p.canonical_root(),
            Self::Current(p) => &p.canonical_root,
        }
    }
    pub fn last_sequence(&self) -> u64 {
        match self {
            Self::Full(p) => p.last_sequence(),
            Self::Indexed(p) => p.last_sequence(),
            Self::Current(p) => p.cut.last_sequence,
        }
    }
    pub fn last_digest(&self) -> Option<&keelume_model::Sha256Digest> {
        match self {
            Self::Full(p) => p.last_digest(),
            Self::Indexed(p) => p.last_digest(),
            Self::Current(p) => p.cut.last_digest.as_ref(),
        }
    }
    pub fn byte_boundary(&self) -> u64 {
        match self {
            Self::Full(p) => p.byte_boundary(),
            Self::Indexed(p) => p.byte_boundary(),
            Self::Current(p) => p.cut.byte_boundary,
        }
    }
    fn same_coordinate(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Full(a), Self::Full(b)) => a == b,
            (Self::Indexed(a), Self::Indexed(b)) => a == b,
            (Self::Full(full), Self::Indexed(indexed))
            | (Self::Indexed(indexed), Self::Full(full)) => indexed.same_coordinate(full),
            (Self::Current(a), Self::Current(b)) => a == b,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct GitReadObservation {
    binding: WorkspaceBinding,
    canonical_root_identity: FileIdentity,
    implementation_root_identity: FileIdentity,
    implementation_git_dir: std::path::PathBuf,
    implementation_git_dir_identity: FileIdentity,
    common_dir_identity: FileIdentity,
}

impl GitReadObservation {
    pub fn binding(&self) -> &WorkspaceBinding {
        &self.binding
    }

    fn same_identity(&self, other: &Self) -> bool {
        self.canonical_root_identity == other.canonical_root_identity
            && self.implementation_root_identity == other.implementation_root_identity
            && self.implementation_git_dir == other.implementation_git_dir
            && self.implementation_git_dir_identity == other.implementation_git_dir_identity
            && self.common_dir_identity == other.common_dir_identity
    }
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FreshnessObservation {
    Unchanged,
    NewSuffix { current: ReadVersion },
    GitChanged { current: ReadVersion },
    Unavailable { error: AppError },
}

impl ReadVersion {
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn prefix(&self) -> &ReadSource {
        &self.prefix
    }
    pub fn git(&self) -> &GitReadObservation {
        &self.git
    }
}
