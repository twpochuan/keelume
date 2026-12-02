use keelume_model::{
    AcceptanceCriterion, ActorId, ActorRef, AttemptId, AttemptState, EvidenceId, EvidenceResult,
    GitCommitId, ProjectId, RepoRelativePath, Sha256Digest, ValidatedText, VerificationId,
    VerificationTier, WorkPackageId, WorkPackageSpecRef,
};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};

use super::{EvidenceErrorCodeV1, EvidenceErrorV1};

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceClassV1 {
    Structural,
    Targeted,
    Regression,
    Runtime,
    Packaging,
}

impl EvidenceClassV1 {
    pub(crate) const fn rank(self) -> u8 {
        match self {
            Self::Structural => 0,
            Self::Targeted => 1,
            Self::Regression => 2,
            Self::Runtime => 3,
            Self::Packaging => 4,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceExternalInputKindV1 {
    Filesystem,
    Network,
    Service,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceHermeticityV1 {
    Hermetic,
    NonHermetic,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceAttemptCaptureStateV1 {
    ReviewPending,
    Accepted,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceExternalInputV1 {
    pub kind: EvidenceExternalInputKindV1,
    pub locator_digest: Sha256Digest,
    pub observed_digest: Sha256Digest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExternalInput {
    kind: EvidenceExternalInputKindV1,
    locator_digest: String,
    observed_digest: String,
}

impl<'de> Deserialize<'de> for EvidenceExternalInputV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawExternalInput::deserialize(deserializer)?;
        Ok(Self {
            kind: raw.kind,
            locator_digest: Sha256Digest::new(raw.locator_digest).map_err(D::Error::custom)?,
            observed_digest: Sha256Digest::new(raw.observed_digest).map_err(D::Error::custom)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceInputDeclarationV1 {
    pub schema_version: u64,
    pub verification_id: VerificationId,
    pub class: EvidenceClassV1,
    pub read_paths: Vec<String>,
    pub external_inputs: Vec<EvidenceExternalInputV1>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInputDeclaration {
    schema_version: u64,
    verification_id: String,
    class: EvidenceClassV1,
    read_paths: Vec<String>,
    external_inputs: Vec<EvidenceExternalInputV1>,
}

impl<'de> Deserialize<'de> for EvidenceInputDeclarationV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawInputDeclaration::deserialize(deserializer)?;
        Ok(Self {
            schema_version: raw.schema_version,
            verification_id: VerificationId::new(raw.verification_id).map_err(D::Error::custom)?,
            class: raw.class,
            read_paths: raw.read_paths,
            external_inputs: raw.external_inputs,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceObservationInputV1 {
    pub schema_version: u64,
    pub result: EvidenceResult,
    pub exit_code: Option<i32>,
    pub output_digest: Sha256Digest,
    pub observation: Option<ValidatedText>,
    pub declared_hermeticity: EvidenceHermeticityV1,
    pub input_declaration: EvidenceInputDeclarationV1,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawObservationInput {
    schema_version: u64,
    result: String,
    #[serde(deserialize_with = "required_option")]
    exit_code: Option<i32>,
    output_digest: String,
    #[serde(deserialize_with = "required_option")]
    observation: Option<String>,
    declared_hermeticity: EvidenceHermeticityV1,
    input_declaration: EvidenceInputDeclarationV1,
}

impl<'de> Deserialize<'de> for EvidenceObservationInputV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawObservationInput::deserialize(deserializer)?;
        let result = match raw.result.as_str() {
            "pass" => EvidenceResult::Pass,
            "fail" => EvidenceResult::Fail,
            "not_proven" => EvidenceResult::NotProven,
            _ => return Err(D::Error::custom("unknown evidence result")),
        };
        Ok(Self {
            schema_version: raw.schema_version,
            result,
            exit_code: raw.exit_code,
            output_digest: Sha256Digest::new(raw.output_digest).map_err(D::Error::custom)?,
            observation: raw
                .observation
                .map(ValidatedText::new)
                .transpose()
                .map_err(D::Error::custom)?,
            declared_hermeticity: raw.declared_hermeticity,
            input_declaration: raw.input_declaration,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceRecordRequestV1 {
    pub schema_version: u64,
    pub actor: ActorRef,
    pub project_id: ProjectId,
    pub work_package_id: WorkPackageId,
    pub verification_id: VerificationId,
    pub attempt_id: AttemptId,
    pub evidence_id: EvidenceId,
    pub expected_state_root: Sha256Digest,
    pub observation: EvidenceObservationInputV1,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawActor {
    session_id: String,
    #[serde(deserialize_with = "required_option")]
    agent_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecordRequest {
    schema_version: u64,
    actor: RawActor,
    project_id: String,
    work_package_id: String,
    verification_id: String,
    attempt_id: String,
    evidence_id: String,
    expected_state_root: String,
    observation: EvidenceObservationInputV1,
}

impl<'de> Deserialize<'de> for EvidenceRecordRequestV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawRecordRequest::deserialize(deserializer)?;
        Ok(Self {
            schema_version: raw.schema_version,
            actor: ActorRef {
                session_id: ActorId::new(raw.actor.session_id).map_err(D::Error::custom)?,
                agent_id: raw
                    .actor
                    .agent_id
                    .map(ActorId::new)
                    .transpose()
                    .map_err(D::Error::custom)?,
            },
            project_id: ProjectId::new(raw.project_id).map_err(D::Error::custom)?,
            work_package_id: WorkPackageId::new(raw.work_package_id).map_err(D::Error::custom)?,
            verification_id: VerificationId::new(raw.verification_id).map_err(D::Error::custom)?,
            attempt_id: AttemptId::new(raw.attempt_id).map_err(D::Error::custom)?,
            evidence_id: EvidenceId::new(raw.evidence_id).map_err(D::Error::custom)?,
            expected_state_root: Sha256Digest::new(raw.expected_state_root)
                .map_err(D::Error::custom)?,
            observation: raw.observation,
        })
    }
}

fn required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// Wire representation of the WorkPackageSpec owner's precise Verification dependency.
/// Absence is legacy, never a modern empty set. This is not a new proof producer.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanDependencyBasisV1 {
    schema_version: u64,
    root: Sha256Digest,
}

impl PlanDependencyBasisV1 {
    pub(super) fn from_projection(
        dependency: &crate::work_package_spec::VerificationPlanDependencyV1,
    ) -> Option<Self> {
        match dependency {
            crate::work_package_spec::VerificationPlanDependencyV1::LegacyAbsent => None,
            crate::work_package_spec::VerificationPlanDependencyV1::Known(root) => Some(Self {
                schema_version: 1,
                root: root.clone(),
            }),
        }
    }

    pub(super) fn projection(
        basis: Option<&Self>,
    ) -> crate::work_package_spec::VerificationPlanDependencyV1 {
        match basis {
            None => crate::work_package_spec::VerificationPlanDependencyV1::LegacyAbsent,
            Some(basis) => {
                crate::work_package_spec::VerificationPlanDependencyV1::Known(basis.root.clone())
            }
        }
    }
}

impl<'de> Deserialize<'de> for PlanDependencyBasisV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            schema_version: u64,
            root: String,
        }
        let raw = Raw::deserialize(deserializer)?;
        if raw.schema_version != 1 {
            return Err(D::Error::custom(
                "unknown Evidence dependency basis version",
            ));
        }
        Ok(Self {
            schema_version: 1,
            root: Sha256Digest::new(raw.root).map_err(D::Error::custom)?,
        })
    }
}

pub(super) fn present_dependency_basis<'de, D>(
    deserializer: D,
) -> Result<Option<PlanDependencyBasisV1>, D::Error>
where
    D: Deserializer<'de>,
{
    PlanDependencyBasisV1::deserialize(deserializer).map(Some)
}

fn present_summary_version<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    u64::deserialize(deserializer).map(Some)
}

pub(super) fn validate_dependency_version(
    version: u64,
    basis: Option<&PlanDependencyBasisV1>,
) -> Result<(), EvidenceErrorV1> {
    if matches!((version, basis), (1, None) | (2, Some(_))) {
        Ok(())
    } else {
        Err(EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceVerificationObligationV1 {
    pub(super) schema_version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) dependency_basis: Option<PlanDependencyBasisV1>,
    pub(super) work_package_id: WorkPackageId,
    pub(super) verification_id: VerificationId,
    pub(super) tier: VerificationTier,
    pub(super) procedure: ValidatedText,
    pub(super) verification_acceptance_ids: Vec<keelume_model::AcceptanceId>,
    pub(super) acceptance_slices: Vec<AcceptanceCriterion>,
    pub(super) semantic_witness_roots: Vec<Sha256Digest>,
    pub(super) obligation_root: Sha256Digest,
}

/// Sealed authorization derived from the current immutable Verification definition.
///
/// The normative authorization is exactly the verification-obligation slice: it has
/// no caller-supplied fields and cannot be constructed or deserialized externally.
///
/// ```compile_fail
/// let _: keelume_engine::EvidenceDefinitionAuthorizationV1 =
///     serde_json::from_str("{}").unwrap();
/// ```
pub type EvidenceDefinitionAuthorizationV1 = EvidenceVerificationObligationV1;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceInputEntryV1 {
    pub(super) path: RepoRelativePath,
    pub(super) git_mode: u32,
    pub(super) git_object_id: String,
    pub(super) content_digest: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceEnvironmentV1 {
    pub(super) operating_system: String,
    pub(super) architecture: String,
    pub(super) declared_environment: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceToolchainV1 {
    pub(super) git_version: String,
    pub(super) rust_release: String,
    pub(super) rust_host: String,
    pub(super) rust_llvm: String,
    pub(super) cargo_version: String,
}

/// Service-sealed observation authority.
///
/// ```compile_fail
/// let _: keelume_engine::EvidenceObservationV1 = serde_json::from_str("{}").unwrap();
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceObservationV1 {
    pub(super) schema_version: u64,
    pub(super) result: EvidenceResult,
    pub(super) exit_code: Option<i32>,
    pub(super) output_digest: Sha256Digest,
    pub(super) observation: Option<ValidatedText>,
    pub(super) declared_hermeticity: EvidenceHermeticityV1,
    pub(super) input_declaration: EvidenceInputDeclarationV1,
    pub(super) observation_root: Sha256Digest,
}

/// Service-sealed command envelope.
///
/// ```compile_fail
/// let _: keelume_engine::EvidenceCommandEnvelopeV1 = serde_json::from_str("{}").unwrap();
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceCommandEnvelopeV1 {
    pub(super) schema_version: u64,
    pub(super) action: String,
    pub(super) operation_id: Sha256Digest,
    pub(super) request: EvidenceRecordRequestV1,
    pub(super) request_digest: Sha256Digest,
}

/// Service-sealed quote authority.
///
/// ```compile_fail
/// let _: keelume_engine::EvidenceQuoteV1 = serde_json::from_str("{}").unwrap();
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceQuoteV1 {
    pub(super) schema_version: u64,
    pub(super) request_digest: Sha256Digest,
    pub(super) expected_state_root: Sha256Digest,
    pub(super) observation_root: Sha256Digest,
    pub(super) work_package_spec_artifact_raw_digest: Sha256Digest,
    pub(super) work_package_spec_semantic_digest: Sha256Digest,
    pub(super) work_package_spec_readiness_root: Sha256Digest,
    pub(super) attempt_state_at_capture: EvidenceAttemptCaptureStateV1,
    pub(super) attempt_record_root: Sha256Digest,
    pub(super) attempt_readiness_root: Option<Sha256Digest>,
    pub(super) fixed_diff_root: Sha256Digest,
    pub(super) implementation_commit: GitCommitId,
    pub(super) workspace_receipt_root: Sha256Digest,
    pub(super) obligation_root: Sha256Digest,
    pub(super) read_set_root: Sha256Digest,
    pub(super) environment_root: Sha256Digest,
    pub(super) toolchain_root: Sha256Digest,
    pub(super) policy_root: Sha256Digest,
    pub(super) input_closure_root: Sha256Digest,
    pub(super) quote_root: Sha256Digest,
}

/// Service-produced capture authority. External callers can inspect it but
/// cannot construct, mutate, or deserialize it.
///
/// ```compile_fail
/// use keelume_engine::EvidenceManifestV1;
/// let _ = EvidenceManifestV1 { schema_version: 1 };
/// ```
///
/// ```compile_fail
/// # fn change(mut value: keelume_engine::EvidenceManifestV1) {
/// value.manifest_root = panic!();
/// # }
/// ```
///
/// ```compile_fail
/// let _: keelume_engine::EvidenceManifestV1 = serde_json::from_str("{}").unwrap();
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceManifestV1 {
    pub(super) schema_version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) dependency_basis: Option<PlanDependencyBasisV1>,
    pub(super) evidence_id: EvidenceId,
    pub(super) project_id: ProjectId,
    pub(super) work_package_id: WorkPackageId,
    pub(super) verification_id: VerificationId,
    pub(super) class: EvidenceClassV1,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    pub(super) work_package_spec_artifact_raw_digest: Sha256Digest,
    pub(super) work_package_spec_semantic_digest: Sha256Digest,
    pub(super) work_package_spec_readiness_root: Sha256Digest,
    pub(super) obligation_root: Sha256Digest,
    pub(super) semantic_witness_roots: Vec<Sha256Digest>,
    pub(super) procedure: ValidatedText,
    pub(super) procedure_digest: Sha256Digest,
    pub(super) attempt_id: AttemptId,
    pub(super) attempt_state_at_capture: EvidenceAttemptCaptureStateV1,
    pub(super) fixed_attempt_record_root: Sha256Digest,
    pub(super) fixed_diff_root: Sha256Digest,
    pub(super) implementation_commit: GitCommitId,
    pub(super) workspace_receipt_root: Sha256Digest,
    pub(super) attempt_readiness_root: Option<Sha256Digest>,
    pub(super) read_entries: Vec<EvidenceInputEntryV1>,
    pub(super) read_set_root: Sha256Digest,
    pub(super) external_input_roots: Vec<Sha256Digest>,
    pub(super) input_closure_root: Sha256Digest,
    pub(super) environment: EvidenceEnvironmentV1,
    pub(super) environment_root: Sha256Digest,
    pub(super) toolchain: EvidenceToolchainV1,
    pub(super) toolchain_root: Sha256Digest,
    pub(super) policy_root: Sha256Digest,
    pub(super) hermeticity: EvidenceHermeticityV1,
    pub(super) result: EvidenceResult,
    pub(super) exit_code: Option<i32>,
    pub(super) output_digest: Sha256Digest,
    pub(super) observation: Option<ValidatedText>,
    pub(super) actor: ActorRef,
    pub(super) manifest_root: Sha256Digest,
}

/// Service-sealed persisted record.
///
/// ```compile_fail
/// let _: keelume_engine::EvidenceRecordV1 = serde_json::from_str("{}").unwrap();
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceRecordV1 {
    pub(super) schema_version: u64,
    pub(super) command: EvidenceCommandEnvelopeV1,
    pub(super) command_root: Sha256Digest,
    pub(super) quote: EvidenceQuoteV1,
    pub(super) quote_root: Sha256Digest,
    pub(super) manifest: EvidenceManifestV1,
    pub(super) manifest_root: Sha256Digest,
    pub(super) record_root: Sha256Digest,
}

/// The immutable dependencies and reuse fields of one checked Evidence record.
/// No command, quote, observation/output body or environment/toolchain text is
/// retained. This is a rebuildable descriptor, not an approval or Merkle proof.
/// Only the Evidence owner produces it from checked records; indexed use must
/// additionally bind the complete descriptor set to its qualified source.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceRecordSummaryV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) schema_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) dependency_basis: Option<PlanDependencyBasisV1>,
    pub(super) evidence_id: EvidenceId,
    pub(super) project_id: ProjectId,
    pub(super) work_package_id: WorkPackageId,
    pub(super) verification_id: VerificationId,
    pub(super) class: EvidenceClassV1,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    pub(super) work_package_spec_artifact_raw_digest: Sha256Digest,
    pub(super) work_package_spec_semantic_digest: Sha256Digest,
    pub(super) obligation_root: Sha256Digest,
    pub(super) procedure_digest: Sha256Digest,
    pub(super) semantic_witness_roots: Vec<Sha256Digest>,
    pub(super) attempt_id: AttemptId,
    pub(super) fixed_diff_root: Sha256Digest,
    pub(super) manifest_root: Sha256Digest,
    pub(super) implementation_commit: GitCommitId,
    pub(super) read_entries: Vec<EvidenceInputEntryV1>,
    pub(super) read_set_root: Sha256Digest,
    pub(super) external_input_roots: Vec<Sha256Digest>,
    pub(super) environment_root: Sha256Digest,
    pub(super) toolchain_root: Sha256Digest,
    pub(super) policy_root: Sha256Digest,
    pub(super) hermeticity: EvidenceHermeticityV1,
    pub(super) result: EvidenceResult,
    pub(super) record_root: Sha256Digest,
}

impl EvidenceRecordSummaryV1 {
    pub fn encode_payload(
        &self,
    ) -> Result<keelume_model::canonical::CanonicalPayload, EvidenceErrorV1> {
        let value = serde_json::to_value(self).map_err(|_| EvidenceErrorV1::stats_overflow())?;
        keelume_model::canonical::CanonicalPayload::new(
            keelume_model::canonicalize_json_value_v1(&value)
                .map_err(|_| EvidenceErrorV1::stats_overflow())?,
        )
        .map_err(|_| EvidenceErrorV1::stats_overflow())
    }

    // Decoding is deliberately owner-private. A syntactically valid descriptor
    // is not a checked RecordSet or permission to select a proof.
    pub(super) fn decode_payload(
        payload: &keelume_model::canonical::CanonicalPayload,
    ) -> Result<Self, EvidenceErrorV1> {
        let invalid = || EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent);
        let raw: RawEvidenceSummary =
            serde_json::from_slice(payload.as_bytes()).map_err(|_| invalid())?;
        // Legacy descriptors had no version field; even explicit 1 is not their wire.
        if raw.schema_version.is_some_and(|version| version != 2) {
            return Err(invalid());
        }
        validate_dependency_version(
            raw.schema_version.unwrap_or(1),
            raw.dependency_basis.as_ref(),
        )?;
        let digest = |value| Sha256Digest::new(value).map_err(|_| invalid());
        let work_package_spec_ref = WorkPackageSpecRef::from_json_v1(
            &serde_json::to_vec(&raw.work_package_spec_ref).map_err(|_| invalid())?,
        )
        .map_err(|_| invalid())?;
        let result = match raw.result.as_str() {
            "pass" => keelume_model::EvidenceResult::Pass,
            "fail" => keelume_model::EvidenceResult::Fail,
            "not_proven" => keelume_model::EvidenceResult::NotProven,
            _ => return Err(invalid()),
        };
        let summary = Self {
            schema_version: raw.schema_version,
            dependency_basis: raw.dependency_basis,
            evidence_id: EvidenceId::new(raw.evidence_id).map_err(|_| invalid())?,
            project_id: ProjectId::new(raw.project_id).map_err(|_| invalid())?,
            work_package_id: WorkPackageId::new(raw.work_package_id).map_err(|_| invalid())?,
            verification_id: VerificationId::new(raw.verification_id).map_err(|_| invalid())?,
            class: raw.class,
            work_package_spec_ref,
            work_package_spec_artifact_raw_digest: digest(
                raw.work_package_spec_artifact_raw_digest,
            )?,
            work_package_spec_semantic_digest: digest(raw.work_package_spec_semantic_digest)?,
            obligation_root: digest(raw.obligation_root)?,
            procedure_digest: digest(raw.procedure_digest)?,
            semantic_witness_roots: raw
                .semantic_witness_roots
                .into_iter()
                .map(digest)
                .collect::<Result<_, _>>()?,
            attempt_id: AttemptId::new(raw.attempt_id).map_err(|_| invalid())?,
            fixed_diff_root: digest(raw.fixed_diff_root)?,
            manifest_root: digest(raw.manifest_root)?,
            implementation_commit: GitCommitId::new(raw.implementation_commit)
                .map_err(|_| invalid())?,
            read_entries: raw
                .read_entries
                .into_iter()
                .map(|entry| {
                    Ok(EvidenceInputEntryV1 {
                        path: keelume_model::RepoRelativePath::new(entry.path)
                            .map_err(|_| invalid())?,
                        git_mode: entry.git_mode,
                        git_object_id: entry.git_object_id,
                        content_digest: digest(entry.content_digest)?,
                    })
                })
                .collect::<Result<_, EvidenceErrorV1>>()?,
            read_set_root: digest(raw.read_set_root)?,
            external_input_roots: raw
                .external_input_roots
                .into_iter()
                .map(digest)
                .collect::<Result<_, _>>()?,
            environment_root: digest(raw.environment_root)?,
            toolchain_root: digest(raw.toolchain_root)?,
            policy_root: digest(raw.policy_root)?,
            hermeticity: raw.hermeticity,
            result,
            record_root: digest(raw.record_root)?,
        };
        if summary.work_package_id != summary.work_package_spec_ref.work_package_id {
            return Err(invalid());
        }
        Ok(summary)
    }

    pub(super) fn from_record(record: &EvidenceRecordV1) -> Self {
        let manifest = &record.manifest;
        Self {
            schema_version: (manifest.schema_version == 2).then_some(2),
            dependency_basis: manifest.dependency_basis.clone(),
            evidence_id: manifest.evidence_id.clone(),
            project_id: manifest.project_id.clone(),
            work_package_id: manifest.work_package_id.clone(),
            verification_id: manifest.verification_id.clone(),
            class: manifest.class,
            work_package_spec_ref: manifest.work_package_spec_ref.clone(),
            work_package_spec_artifact_raw_digest: manifest
                .work_package_spec_artifact_raw_digest
                .clone(),
            work_package_spec_semantic_digest: manifest.work_package_spec_semantic_digest.clone(),
            obligation_root: manifest.obligation_root.clone(),
            procedure_digest: manifest.procedure_digest.clone(),
            semantic_witness_roots: manifest.semantic_witness_roots.clone(),
            attempt_id: manifest.attempt_id.clone(),
            fixed_diff_root: manifest.fixed_diff_root.clone(),
            manifest_root: record.manifest_root.clone(),
            implementation_commit: manifest.implementation_commit.clone(),
            read_entries: manifest.read_entries.clone(),
            read_set_root: manifest.read_set_root.clone(),
            external_input_roots: manifest.external_input_roots.clone(),
            environment_root: manifest.environment_root.clone(),
            toolchain_root: manifest.toolchain_root.clone(),
            policy_root: manifest.policy_root.clone(),
            hermeticity: manifest.hermeticity,
            result: manifest.result,
            record_root: record.record_root.clone(),
        }
    }
    pub fn evidence_id(&self) -> &EvidenceId {
        &self.evidence_id
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn work_package_spec_ref(&self) -> &WorkPackageSpecRef {
        &self.work_package_spec_ref
    }
    pub fn record_root(&self) -> &Sha256Digest {
        &self.record_root
    }
    pub fn implementation_commit(&self) -> &GitCommitId {
        &self.implementation_commit
    }
    pub fn read_entries(&self) -> &[EvidenceInputEntryV1] {
        &self.read_entries
    }
    pub fn work_package_id(&self) -> &WorkPackageId {
        &self.work_package_id
    }
    pub fn verification_id(&self) -> &VerificationId {
        &self.verification_id
    }
    pub fn class(&self) -> EvidenceClassV1 {
        self.class
    }
    pub fn work_package_spec_semantic_digest(&self) -> &Sha256Digest {
        &self.work_package_spec_semantic_digest
    }
    pub fn obligation_root(&self) -> &Sha256Digest {
        &self.obligation_root
    }
    pub fn attempt_id(&self) -> &AttemptId {
        &self.attempt_id
    }
    pub fn fixed_diff_root(&self) -> &Sha256Digest {
        &self.fixed_diff_root
    }
    pub fn manifest_root(&self) -> &Sha256Digest {
        &self.manifest_root
    }
    pub fn result(&self) -> EvidenceResult {
        self.result
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEvidenceSummary {
    #[serde(default, deserialize_with = "present_summary_version")]
    schema_version: Option<u64>,
    #[serde(default, deserialize_with = "present_dependency_basis")]
    dependency_basis: Option<PlanDependencyBasisV1>,
    evidence_id: String,
    project_id: String,
    work_package_id: String,
    verification_id: String,
    class: EvidenceClassV1,
    work_package_spec_ref: serde_json::Value,
    work_package_spec_artifact_raw_digest: String,
    work_package_spec_semantic_digest: String,
    obligation_root: String,
    procedure_digest: String,
    semantic_witness_roots: Vec<String>,
    attempt_id: String,
    fixed_diff_root: String,
    manifest_root: String,
    implementation_commit: String,
    read_entries: Vec<RawEvidenceSummaryInput>,
    read_set_root: String,
    external_input_roots: Vec<String>,
    environment_root: String,
    toolchain_root: String,
    policy_root: String,
    hermeticity: EvidenceHermeticityV1,
    result: String,
    record_root: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEvidenceSummaryInput {
    path: String,
    git_mode: u32,
    git_object_id: String,
    content_digest: String,
}

/// Service-sealed durable receipt.
///
/// ```compile_fail
/// let _: keelume_engine::EvidenceRecordResultV1 = serde_json::from_str("{}").unwrap();
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceRecordResultV1 {
    pub(super) schema_version: u64,
    pub(super) evidence_id: EvidenceId,
    pub(super) event_sequence: u64,
    pub(super) record_root: Sha256Digest,
    pub(super) request_digest: Sha256Digest,
    pub(super) resulting_state_root: Sha256Digest,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct EvidenceStatsV1 {
    pub store_replays: u64,
    pub ledger_events_seen: u64,
    pub evidence_records_seen: u64,
    pub git_paths_resolved: u64,
    pub git_blobs_hashed: u64,
    pub input_bytes_hashed: u64,
    pub reuse_candidates_seen: u64,
    pub reuse_field_comparisons: u64,
    pub plan_steps_emitted: u64,
    pub prerequisite_edges_emitted: u64,
    pub semantic_witness_root_visits: u64,
    pub work_units: u64,
}

impl EvidenceStatsV1 {
    pub fn finish(&mut self) -> Result<(), EvidenceErrorV1> {
        self.work_units = [
            self.store_replays,
            self.ledger_events_seen,
            self.evidence_records_seen,
            self.git_paths_resolved,
            self.git_blobs_hashed,
            self.input_bytes_hashed,
            self.reuse_candidates_seen,
            self.reuse_field_comparisons,
            self.plan_steps_emitted,
            self.prerequisite_edges_emitted,
            self.semantic_witness_root_visits,
        ]
        .into_iter()
        .try_fold(0_u64, u64::checked_add)
        .ok_or_else(EvidenceErrorV1::stats_overflow)?;
        Ok(())
    }
}

/// Strictly replayed Evidence authority; construction remains service-private.
///
/// ```compile_fail
/// let _: keelume_engine::EvidenceStateV1 = serde_json::from_str("{}").unwrap();
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceStateV1 {
    pub(super) schema_version: u64,
    pub(super) records: Vec<EvidenceRecordV1>,
    pub(super) state_root: Sha256Digest,
    #[serde(skip)]
    pub(super) stats: EvidenceStatsV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceCurrentRowV1 {
    pub(super) work_package_id: WorkPackageId,
    pub(super) verification_id: VerificationId,
    pub(super) record: EvidenceRecordV1,
    pub(super) record_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceCurrentProjectionV1 {
    pub(super) schema_version: u64,
    pub(super) rows: Vec<EvidenceCurrentRowV1>,
    pub(super) current_root: Sha256Digest,
    #[serde(skip)]
    pub(super) stats: EvidenceStatsV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceHistoryProjectionV1 {
    pub(super) schema_version: u64,
    pub(super) records: Vec<EvidenceRecordV1>,
    pub(super) record_roots: Vec<Sha256Digest>,
    pub(super) history_root: Sha256Digest,
    #[serde(skip)]
    pub(super) stats: EvidenceStatsV1,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceReuseStatusV1 {
    Reusable,
    FreshRequired,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceReuseReasonV1 {
    CompatibleHermeticPass,
    Runtime,
    Packaging,
    Approval,
    Missing,
    Result,
    NonHermetic,
    Definition,
    Policy,
    InputClosure,
    Environment,
    Toolchain,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceReuseDecisionV1 {
    pub(super) schema_version: u64,
    pub(super) verification_id: VerificationId,
    pub(super) status: EvidenceReuseStatusV1,
    pub(super) reason: EvidenceReuseReasonV1,
    pub(super) record_root: Option<Sha256Digest>,
    pub(super) decision_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EvidenceVerificationStepStateV1 {
    Reusable {
        record_root: Sha256Digest,
    },
    FreshRequired {
        reason: EvidenceReuseReasonV1,
    },
    Blocked {
        reason: EvidencePlanBlockReasonV1,
        blocker_step_ids: Vec<VerificationId>,
    },
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidencePlanBlockReasonV1 {
    PrerequisiteUnsatisfied,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceVerificationStepV1 {
    pub(super) verification_id: VerificationId,
    pub(super) class: EvidenceClassV1,
    pub(super) state: EvidenceVerificationStepStateV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidencePrerequisiteEdgeV1 {
    pub(super) from: VerificationId,
    pub(super) to: VerificationId,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceVerificationPlanV1 {
    pub(super) schema_version: u64,
    pub(super) work_package_id: WorkPackageId,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    pub(super) steps: Vec<EvidenceVerificationStepV1>,
    pub(super) prerequisite_edges: Vec<EvidencePrerequisiteEdgeV1>,
    pub(super) plan_root: Sha256Digest,
    #[serde(skip)]
    pub(super) stats: EvidenceStatsV1,
}

macro_rules! ref_getters {
    ($type:ty { $($name:ident : $return:ty),* $(,)? }) => {
        impl $type { $(pub fn $name(&self) -> &$return { &self.$name })* }
    };
}

ref_getters!(EvidenceVerificationObligationV1 { work_package_id: WorkPackageId, verification_id: VerificationId, procedure: ValidatedText, verification_acceptance_ids: Vec<keelume_model::AcceptanceId>, acceptance_slices: Vec<AcceptanceCriterion>, semantic_witness_roots: Vec<Sha256Digest>, obligation_root: Sha256Digest });
impl EvidenceVerificationObligationV1 {
    pub fn tier(&self) -> VerificationTier {
        self.tier
    }
}
ref_getters!(EvidenceInputEntryV1 {
    path: RepoRelativePath,
    git_object_id: String,
    content_digest: Sha256Digest
});
impl EvidenceInputEntryV1 {
    pub fn git_mode(&self) -> u32 {
        self.git_mode
    }
}
ref_getters!(EvidenceEnvironmentV1 { operating_system: String, architecture: String, declared_environment: Vec<String> });
ref_getters!(EvidenceToolchainV1 {
    git_version: String,
    rust_release: String,
    rust_host: String,
    rust_llvm: String,
    cargo_version: String
});
ref_getters!(EvidenceObservationV1 { output_digest: Sha256Digest, observation: Option<ValidatedText>, input_declaration: EvidenceInputDeclarationV1, observation_root: Sha256Digest });
impl EvidenceObservationV1 {
    pub fn result(&self) -> EvidenceResult {
        self.result
    }
    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }
    pub fn declared_hermeticity(&self) -> EvidenceHermeticityV1 {
        self.declared_hermeticity
    }
}
ref_getters!(EvidenceCommandEnvelopeV1 {
    operation_id: Sha256Digest,
    request: EvidenceRecordRequestV1,
    request_digest: Sha256Digest
});
ref_getters!(EvidenceQuoteV1 { request_digest: Sha256Digest, expected_state_root: Sha256Digest, observation_root: Sha256Digest, work_package_spec_artifact_raw_digest: Sha256Digest, work_package_spec_semantic_digest: Sha256Digest, work_package_spec_readiness_root: Sha256Digest, attempt_record_root: Sha256Digest, attempt_readiness_root: Option<Sha256Digest>, fixed_diff_root: Sha256Digest, implementation_commit: GitCommitId, workspace_receipt_root: Sha256Digest, obligation_root: Sha256Digest, read_set_root: Sha256Digest, environment_root: Sha256Digest, toolchain_root: Sha256Digest, policy_root: Sha256Digest, input_closure_root: Sha256Digest, quote_root: Sha256Digest });
impl EvidenceQuoteV1 {
    pub fn attempt_state_at_capture(&self) -> EvidenceAttemptCaptureStateV1 {
        self.attempt_state_at_capture
    }
}
ref_getters!(EvidenceManifestV1 { evidence_id: EvidenceId, project_id: ProjectId, work_package_id: WorkPackageId, verification_id: VerificationId, work_package_spec_ref: WorkPackageSpecRef, work_package_spec_artifact_raw_digest: Sha256Digest, work_package_spec_semantic_digest: Sha256Digest, work_package_spec_readiness_root: Sha256Digest, obligation_root: Sha256Digest, semantic_witness_roots: Vec<Sha256Digest>, procedure: ValidatedText, procedure_digest: Sha256Digest, attempt_id: AttemptId, fixed_attempt_record_root: Sha256Digest, fixed_diff_root: Sha256Digest, implementation_commit: GitCommitId, workspace_receipt_root: Sha256Digest, attempt_readiness_root: Option<Sha256Digest>, read_entries: Vec<EvidenceInputEntryV1>, read_set_root: Sha256Digest, external_input_roots: Vec<Sha256Digest>, input_closure_root: Sha256Digest, environment: EvidenceEnvironmentV1, environment_root: Sha256Digest, toolchain: EvidenceToolchainV1, toolchain_root: Sha256Digest, policy_root: Sha256Digest, output_digest: Sha256Digest, observation: Option<ValidatedText>, actor: ActorRef, manifest_root: Sha256Digest });
impl EvidenceManifestV1 {
    pub fn schema_version(&self) -> u64 {
        self.schema_version
    }
    pub fn dependency_basis(&self) -> Option<&PlanDependencyBasisV1> {
        self.dependency_basis.as_ref()
    }
    pub fn class(&self) -> EvidenceClassV1 {
        self.class
    }
    pub fn attempt_state_at_capture(&self) -> EvidenceAttemptCaptureStateV1 {
        self.attempt_state_at_capture
    }
    pub fn hermeticity(&self) -> EvidenceHermeticityV1 {
        self.hermeticity
    }
    pub fn result(&self) -> EvidenceResult {
        self.result
    }
    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }
}
ref_getters!(EvidenceRecordV1 {
    command: EvidenceCommandEnvelopeV1,
    command_root: Sha256Digest,
    quote: EvidenceQuoteV1,
    quote_root: Sha256Digest,
    manifest: EvidenceManifestV1,
    manifest_root: Sha256Digest,
    record_root: Sha256Digest
});
ref_getters!(EvidenceRecordResultV1 {
    evidence_id: EvidenceId,
    record_root: Sha256Digest,
    request_digest: Sha256Digest,
    resulting_state_root: Sha256Digest
});
impl EvidenceRecordResultV1 {
    pub fn event_sequence(&self) -> u64 {
        self.event_sequence
    }
}
ref_getters!(EvidenceStateV1 { records: Vec<EvidenceRecordV1>, state_root: Sha256Digest, stats: EvidenceStatsV1 });
ref_getters!(EvidenceCurrentRowV1 {
    work_package_id: WorkPackageId,
    verification_id: VerificationId,
    record: EvidenceRecordV1,
    record_root: Sha256Digest
});
ref_getters!(EvidenceCurrentProjectionV1 { rows: Vec<EvidenceCurrentRowV1>, current_root: Sha256Digest, stats: EvidenceStatsV1 });
ref_getters!(EvidenceHistoryProjectionV1 { records: Vec<EvidenceRecordV1>, record_roots: Vec<Sha256Digest>, history_root: Sha256Digest, stats: EvidenceStatsV1 });
ref_getters!(EvidenceReuseDecisionV1 { verification_id: VerificationId, record_root: Option<Sha256Digest>, decision_root: Sha256Digest });
impl EvidenceReuseDecisionV1 {
    pub fn status(&self) -> EvidenceReuseStatusV1 {
        self.status
    }
    pub fn reason(&self) -> EvidenceReuseReasonV1 {
        self.reason
    }
}
ref_getters!(EvidenceVerificationStepV1 {
    verification_id: VerificationId,
    state: EvidenceVerificationStepStateV1
});
impl EvidenceVerificationStepV1 {
    pub fn class(&self) -> EvidenceClassV1 {
        self.class
    }
}
ref_getters!(EvidencePrerequisiteEdgeV1 {
    from: VerificationId,
    to: VerificationId
});
ref_getters!(EvidenceVerificationPlanV1 { work_package_id: WorkPackageId, work_package_spec_ref: WorkPackageSpecRef, steps: Vec<EvidenceVerificationStepV1>, prerequisite_edges: Vec<EvidencePrerequisiteEdgeV1>, plan_root: Sha256Digest, stats: EvidenceStatsV1 });

pub(crate) fn capture_state(value: AttemptState) -> Option<EvidenceAttemptCaptureStateV1> {
    match value {
        AttemptState::ReviewPending => Some(EvidenceAttemptCaptureStateV1::ReviewPending),
        AttemptState::Accepted => Some(EvidenceAttemptCaptureStateV1::Accepted),
        _ => None,
    }
}
