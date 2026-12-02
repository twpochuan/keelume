use serde::{Deserialize, Serialize, de::DeserializeOwned, ser::SerializeStruct};
use serde_json::Value;

use crate::{
    AcceptanceId, ActorId, AttemptId, ErrorCode, EvidenceId, FindingId, GitCommitId, JsonPointer,
    MilestoneId, ModelError, ModelSchemaVersion, OpaqueLocator, PlanId, ProjectId,
    RepoRelativePath, RequirementId, ReviewId, Revision, SemanticDecisionId, SemanticInteractionId,
    SemanticPartitionId, Sha256Digest, SurveyId, ValidatedText, VerificationId,
    WorkPackageBehaviorContractV1, WorkPackageId,
};

/// A durable choice contains its original fixed source. The floating
/// packaged-default selector is accepted only when inspecting an installed copy.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AssessmentMethod {
    Disabled {},
    Installed {
        executable: std::path::PathBuf,
        binary_digest: String,
        method_digest: String,
        operations_digest: String,
    },
    Git {
        repository: std::path::PathBuf,
        version: String,
        commit: String,
        files: Vec<String>,
    },
}

impl AssessmentMethod {
    pub fn validate(&self) -> Result<(), ModelError> {
        let invalid = |detail| ModelError::new(ErrorCode::InvalidWireShape, detail);
        match self {
            Self::Disabled {} => Ok(()),
            Self::Installed {
                executable,
                binary_digest,
                method_digest,
                operations_digest,
            } => {
                if !executable.is_absolute() {
                    return Err(invalid("installed method needs its absolute executable"));
                }
                for value in [binary_digest, method_digest, operations_digest] {
                    Sha256Digest::new(value.clone())?;
                }
                Ok(())
            }
            Self::Git {
                repository,
                version,
                commit,
                files,
            } => {
                if !repository.is_absolute()
                    || version.trim().is_empty()
                    || version.contains('\0')
                    || files.is_empty()
                    || files
                        .iter()
                        .collect::<std::collections::BTreeSet<_>>()
                        .len()
                        != files.len()
                {
                    return Err(invalid(
                        "Git method requires an absolute checkout, a named version and distinct file paths",
                    ));
                }
                GitCommitId::new(commit.clone())?;
                for path in files {
                    RepoRelativePath::new(path.clone())?;
                }
                Ok(())
            }
        }
    }
}

/// Original declaration for this invocation. The locator identifies the
/// decision, including when its text matches another independent commission.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AssessmentDeclarationV1 {
    pub decided_by: crate::DeclaredRef,
    pub source_locator: OpaqueLocator,
    pub original_text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_opening: Option<AssessmentProjectOpening>,
}

/// Portion of the named consent available to this Project opening. It does not
/// establish a trigger, add a recipient, or grant another model operation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssessmentProjectOpening {
    pub project_id: String,
    pub generation_id: String,
    pub investment_limit: String,
    pub work_packages: AssessmentReadablePackages,
    pub material_reads: Vec<Value>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssessmentReadablePackages {
    AllCurrent,
    Selected(Vec<String>),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AssessmentModeChoiceV1 {
    pub value: bool,
    #[serde(flatten)]
    pub declaration: AssessmentDeclarationV1,
}

/// These choices belong to the operation fingerprint, outside the enduring
/// candidate content and outside both persistent settings documents.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AssessmentInvocationV1 {
    work: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_nodes: Option<AssessmentModeChoiceV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_initiated: Option<AssessmentModeChoiceV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub one_time_commission: Option<AssessmentDeclarationV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub independent_purpose: Option<String>,
}

impl AssessmentDeclarationV1 {
    pub fn from_value(value: &Value) -> Result<Self, ModelError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            decided_by: String,
            source_locator: String,
            original_text: String,
        }
        let row: Wire = serde_json::from_value(value.clone())
            .map_err(|error| ModelError::new(ErrorCode::InvalidWireShape, error.to_string()))?;
        if row.original_text.trim().is_empty() || row.original_text.contains('\0') {
            return Err(ModelError::new(
                ErrorCode::InvalidText,
                "assessment declaration requires the complete nonblank, NUL-free original text",
            ));
        }
        Ok(Self {
            decided_by: crate::DeclaredRef::new(row.decided_by)?,
            source_locator: OpaqueLocator::new(row.source_locator)?,
            original_text: row.original_text,
            project_opening: None,
        })
    }

    /// Only an actual invocation or trigger declaration accepts reading scope.
    pub fn from_consent(value: &Value) -> Result<Self, ModelError> {
        let mut original = value.clone();
        let selection = original
            .as_object_mut()
            .and_then(|o| o.remove("project_opening"));
        let mut declaration = Self::from_value(&original)?;
        if let Some(selection) = selection {
            let opening: AssessmentProjectOpening = serde_json::from_value(selection)
                .map_err(|error| ModelError::new(ErrorCode::InvalidWireShape, error.to_string()))?;
            ProjectId::new(&opening.project_id)?;
            crate::GenerationId::new(opening.generation_id.clone())?;
            ValidatedText::new(&opening.investment_limit)?;
            if let AssessmentReadablePackages::Selected(ids) = &opening.work_packages {
                for id in ids {
                    WorkPackageId::new(id)?;
                }
            }
            declaration.project_opening = Some(opening);
        }
        Ok(declaration)
    }
}

impl AssessmentInvocationV1 {
    /// Each entry supplies its observed work identity, including an exact
    /// source outside a Project. The invocation never infers an identity.
    pub fn for_work(value: &Value, work: Value) -> Result<Self, ModelError> {
        let invalid = |detail| ModelError::new(ErrorCode::InvalidWireShape, detail);
        let fields = value
            .as_object()
            .ok_or_else(|| invalid("assessment_invocation must be an object"))?;
        if fields.get("work") != Some(&work) {
            return Err(invalid(
                "assessment_invocation.work differs from the observed work",
            ));
        }
        if fields.len() < 2
            || fields.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "work"
                        | "policy_nodes"
                        | "primary_initiated"
                        | "one_time_commission"
                        | "independent_purpose"
                )
            })
        {
            return Err(invalid(
                "assessment_invocation requires a named mode choice or one_time_commission",
            ));
        }
        let mode = |raw: &Value| -> Result<AssessmentModeChoiceV1, ModelError> {
            let mut row = raw
                .as_object()
                .cloned()
                .ok_or_else(|| invalid("assessment mode choice must be an object"))?;
            let value = row
                .shift_remove("value")
                .and_then(|v| v.as_bool())
                .ok_or_else(|| invalid("assessment mode choice requires a boolean"))?;
            Ok(AssessmentModeChoiceV1 {
                value,
                declaration: AssessmentDeclarationV1::from_consent(&Value::Object(row))?,
            })
        };
        let independent_purpose = fields
            .get("independent_purpose")
            .map(|purpose| {
                if !fields.contains_key("one_time_commission") {
                    return Err(invalid(
                        "an independent purpose requires its own one_time_commission",
                    ));
                }
                purpose
                    .as_str()
                    .filter(|s| !s.trim().is_empty() && !s.contains('\0'))
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        invalid("supply the actual nonblank independent research purpose")
                    })
            })
            .transpose()?;
        Ok(Self {
            work,
            independent_purpose,
            policy_nodes: fields.get("policy_nodes").map(mode).transpose()?,
            primary_initiated: fields.get("primary_initiated").map(mode).transpose()?,
            one_time_commission: fields
                .get("one_time_commission")
                .map(AssessmentDeclarationV1::from_consent)
                .transpose()?,
        })
    }
}

/// Exact names only. NG authority consumers must still check no-follow file
/// facts and authoritative roles. This does not extend WorksetProfileV1.
pub const NG_AUTHORITY_OS_MISC_NAMES: [&str; 3] = [".DS_Store", "Thumbs.db", "desktop.ini"];

macro_rules! unit_enum {
    ($name:ident { $($variant:ident),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            $($variant),+
        }
    };
}

unit_enum!(DeclarationState {
    Draft,
    Frozen,
    Approved,
    Superseded
});
unit_enum!(AttemptState {
    InProgress,
    ReviewPending,
    ChangesRequested,
    Accepted,
    Aborted
});
unit_enum!(FindingState {
    Open,
    Deferred,
    Resolved,
    Invalidated,
    Promoted
});
unit_enum!(WorkPackageKind {
    Implementation,
    Release
});
unit_enum!(RequirementKind {
    Behavior,
    Constraint,
    Governance
});
unit_enum!(AcceptanceScenario {
    Success,
    Validation,
    Failure,
    Recovery,
    Integration
});
unit_enum!(VerificationTier {
    Targeted,
    Regression,
    Runtime
});
unit_enum!(FindingCategory {
    CurrentAcBlocker,
    SafetyOrIntegrity,
    PlanError,
    NewRequirement,
    EdgeCase,
    Optimization,
});
unit_enum!(FindingSeverity {
    Minor,
    Major,
    Blocking
});
unit_enum!(EvidenceResult {
    Pass,
    Fail,
    NotProven
});
unit_enum!(ReviewVerdict {
    Pass,
    ChangesRequested
});
unit_enum!(SourceKind {
    CodexThread,
    File,
    Url,
    Other
});
unit_enum!(AllowedActionKind {
    SelectPlan,
    PublishPlan,
    StartAttempt,
    CheckpointAttempt,
    SubmitAttempt,
    FinalizeReview,
    DispositionFinding,
    RecordEvidence,
    PublishRelease,
    RecoverProject,
});
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticMaterialEffectV1 {
    Identity,
    Authority,
    Gate,
    Receipt,
    Mutation,
    Error,
    Eligibility,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ObjectRef {
    Project {
        project_id: ProjectId,
    },
    PlanRevision {
        plan_id: PlanId,
        revision: Revision,
    },
    WorkPackage {
        work_package_id: WorkPackageId,
    },
    WorkPackageSpecRevision {
        work_package_id: WorkPackageId,
        revision: Revision,
    },
    Attempt {
        attempt_id: AttemptId,
    },
    Finding {
        finding_id: FindingId,
    },
    Evidence {
        evidence_id: EvidenceId,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GitHead {
    Branch {
        name: ValidatedText,
        commit: GitCommitId,
    },
    Detached {
        commit: GitCommitId,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Project {
    pub schema_version: ModelSchemaVersion,
    pub id: ProjectId,
    pub name: ValidatedText,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SurveyDraftRevision {
    pub schema_version: ModelSchemaVersion,
    pub id: SurveyId,
    pub project_id: ProjectId,
    pub revision: Revision,
    pub state: DeclarationState,
    pub body: ValidatedText,
    pub sources: Vec<SourceRef>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanRevision {
    pub schema_version: ModelSchemaVersion,
    pub id: PlanId,
    pub project_id: ProjectId,
    pub revision: Revision,
    pub state: DeclarationState,
    pub goal: ValidatedText,
    pub observable_success: Vec<ValidatedText>,
    pub non_goals: Vec<ValidatedText>,
    pub constraints: Vec<ValidatedText>,
    pub assumptions: Vec<ValidatedText>,
    pub unacceptable_failures: Vec<ValidatedText>,
    pub requirements: Vec<RequirementClaim>,
    pub milestones: Vec<Milestone>,
    pub execution_dependencies: Vec<ExecutionDependency>,
    pub selected_frontier: Vec<WorkPackageId>,
    pub sources: Vec<SourceRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub responsibility_contract: Option<PlanResponsibilityContractV1>,
}

/// Declaration values only; Planning owns source completeness and assignment.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanResponsibilityContractV1 {
    /// Plan-specific declaration version; this does not widen ModelSchemaVersion.
    pub version: u64,
    pub definitions: Vec<PlanResponsibilityDefinitionV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guarantee_uses: Option<Vec<PlanGuaranteeUseV2>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_document_roles: Option<Vec<PlanSourceDocumentRoleV2>>,
}

impl PlanResponsibilityContractV1 {
    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, ModelError> {
        Self::try_from(decode_wire::<WirePlanResponsibilityContractV1>(bytes)?)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanGuaranteeUseV2 {
    pub consumer_work_package_id: WorkPackageId,
    pub consumer_definition: ValidatedText,
    pub provider_work_package_id: WorkPackageId,
    pub provider_definition: ValidatedText,
    pub source_refs: Vec<PlanResponsibilitySourceV1>,
}

unit_enum!(PlanSourcePurposeV2 {
    Background,
    Normative,
    Unknown
});

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanSourceDocumentRoleV2 {
    pub source: SourceRef,
    pub purpose: PlanSourcePurposeV2,
    pub source_refs: Vec<PlanResponsibilitySourceV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanResponsibilityDefinitionV1 {
    pub id: ValidatedText,
    pub source_refs: Vec<PlanResponsibilitySourceV1>,
    pub owner_work_package_id: WorkPackageId,
    pub required_support: PlanResponsibilitySupportV1,
}

unit_enum!(PlanResponsibilityTextSectionV1 {
    ObservableSuccess,
    NonGoals,
    Constraints,
    Assumptions,
    UnacceptableFailures,
});

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PlanResponsibilitySourceV1 {
    Goal,
    Text {
        section: PlanResponsibilityTextSectionV1,
        text_digest: Sha256Digest,
    },
    Requirement {
        requirement_id: RequirementId,
    },
    MilestoneOutcome {
        milestone_id: MilestoneId,
    },
    MilestoneExit {
        milestone_id: MilestoneId,
        text_digest: Sha256Digest,
    },
    Dependency {
        upstream_work_package_id: WorkPackageId,
        downstream_work_package_id: WorkPackageId,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PlanResponsibilitySupportV1 {
    WorkPackages {
        work_package_ids: Vec<WorkPackageId>,
    },
    AllWorkPackages,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackage {
    pub schema_version: ModelSchemaVersion,
    pub id: WorkPackageId,
    pub project_id: ProjectId,
    pub title: ValidatedText,
    pub kind: WorkPackageKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkPackageSpecRevision {
    pub schema_version: ModelSchemaVersion,
    pub work_package_id: WorkPackageId,
    pub revision: Revision,
    pub state: DeclarationState,
    pub goal: ValidatedText,
    pub in_scope: Vec<ValidatedText>,
    pub out_of_scope: Vec<ValidatedText>,
    pub allowed_paths: Vec<RepoRelativePath>,
    pub workset_policy: Option<WorksetPolicyV1>,
    pub owned_requirements: Vec<RequirementId>,
    pub integration_outcome: Option<ValidatedText>,
    pub acceptance: Vec<AcceptanceCriterion>,
    pub verifications: Vec<VerificationDefinition>,
    pub semantic_inventory: Option<SemanticInventoryV1>,
    /// Required on the new live route; None exists only for historical consumers.
    pub behavior_contract: Option<WorkPackageBehaviorContractV1>,
    pub stop_conditions: Vec<ValidatedText>,
}

impl Serialize for WorkPackageSpecRevision {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if self.behavior_contract.is_some() && self.semantic_inventory.is_some() {
            return Err(serde::ser::Error::custom(
                "WorkPackageSpec cannot mix behavior_contract and semantic_inventory",
            ));
        }
        let mut record = serializer.serialize_struct(
            "WorkPackageSpecRevision",
            14 + usize::from(self.workset_policy.is_some()),
        )?;
        record.serialize_field("schema_version", &self.schema_version)?;
        record.serialize_field("work_package_id", &self.work_package_id)?;
        record.serialize_field("revision", &self.revision)?;
        record.serialize_field("state", &self.state)?;
        record.serialize_field("goal", &self.goal)?;
        record.serialize_field("in_scope", &self.in_scope)?;
        record.serialize_field("out_of_scope", &self.out_of_scope)?;
        record.serialize_field("allowed_paths", &self.allowed_paths)?;
        if let Some(policy) = &self.workset_policy {
            record.serialize_field("workset_policy", policy)?;
        }
        record.serialize_field("owned_requirements", &self.owned_requirements)?;
        record.serialize_field("integration_outcome", &self.integration_outcome)?;
        record.serialize_field("acceptance", &self.acceptance)?;
        record.serialize_field("verifications", &self.verifications)?;
        if let Some(contract) = &self.behavior_contract {
            record.serialize_field("behavior_contract", contract)?;
        } else {
            // Preserve required nullable historical wire and its original roots.
            record.serialize_field("semantic_inventory", &self.semantic_inventory)?;
        }
        record.serialize_field("stop_conditions", &self.stop_conditions)?;
        record.end()
    }
}

/// Immutable declaration values only. Engine owns normalization and legality.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorksetPolicyV1 {
    pub version: ModelSchemaVersion,
    pub profile: WorksetProfileV1,
    pub effective_rules: Vec<WorksetSelectorV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_projection: Option<CanonicalProjectionV1>,
}

/// Explicit delivery classification, not a selector or permission to write authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum CanonicalProjectionV1 {
    #[serde(rename = "verified-authority-v1")]
    VerifiedAuthorityV1,
}

/// Logical current cut. Encoded bytes are a carried cumulative counter, never
/// a segment offset or evidence that deleted prefix bytes still exist.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CanonicalEventCutV1 {
    pub sequence: u64,
    pub event_digest: Option<Sha256Digest>,
    pub encoded_byte_count: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CanonicalSegmentPositionV1 {
    pub ordinal: u64,
    pub byte_boundary: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CanonicalSegmentEventRangeV1 {
    pub ordinal: u64,
    pub byte_offset: u64,
    pub byte_boundary: u64,
}

/// The physical start remains fixed while an active segment grows.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CanonicalSegmentStartV1 {
    pub ordinal: u64,
    pub before: CanonicalEventCutV1,
    pub previous_seal_digest: Option<Sha256Digest>,
}

/// Actual bytes checked within one segment, not a virtual full ledger prefix.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CanonicalSegmentPrefixV1 {
    pub start: CanonicalSegmentStartV1,
    pub through: CanonicalEventCutV1,
    pub byte_length: u64,
    pub bytes_digest: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CanonicalSegmentSealV1 {
    pub prefix: CanonicalSegmentPrefixV1,
    pub raw_digest: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CanonicalSegmentHeadV1 {
    pub active: CanonicalSegmentStartV1,
    pub raw_digest: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CanonicalSegmentedSourceV1 {
    pub source_format: u64,
    pub generation_id: crate::GenerationId,
    pub canonical_root: OpaqueLocator,
    pub profile: crate::current::profile::CurrentProfile,
    pub cut: CanonicalEventCutV1,
    pub head: CanonicalSegmentHeadV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CanonicalSegmentedBaseV1 {
    pub path: RepoRelativePath,
    pub raw_digest: Sha256Digest,
    pub cut: CanonicalEventCutV1,
    pub anchor_range: CanonicalSegmentEventRangeV1,
    pub resume_at: CanonicalSegmentPositionV1,
}

/// Current segmented physical observations. Legacy full-file facts retain
/// their separate existing types and cannot be substituted for these values.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CanonicalSegmentedContentV1 {
    SegmentPrefix {
        prefix: CanonicalSegmentPrefixV1,
    },
    SegmentSeal {
        seal: CanonicalSegmentSealV1,
    },
    SegmentHead {
        head: CanonicalSegmentHeadV1,
    },
    ImmutableArtifact {
        raw_digest: Sha256Digest,
    },
    CurrentBase {
        profile: crate::current::profile::CurrentProfile,
        coordinate: CanonicalSegmentedBaseV1,
    },
    CurrentPointer {
        profile: crate::current::profile::CurrentProfile,
        current: CanonicalSegmentedBaseV1,
        previous: Option<CanonicalSegmentedBaseV1>,
        raw_digest: Sha256Digest,
    },
}

/// Coordinates of bytes checked by Store within one acquired authority.
/// These observations alone are neither a fresh read handle nor a policy decision.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CanonicalLedgerPrefixV1 {
    pub sequence: u64,
    pub event_digest: Option<Sha256Digest>,
    pub byte_length: u64,
    pub bytes_digest: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CanonicalAuthoritySourceV1 {
    pub generation_id: crate::GenerationId,
    pub canonical_root: OpaqueLocator,
    pub head: CanonicalLedgerPrefixV1,
}

/// Exact content membership; Git mode/existence and delivery policy stay separate.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CanonicalCurrentBaseV2 {
    pub path: RepoRelativePath,
    pub raw_digest: Sha256Digest,
    pub sequence: u64,
    pub event_digest: Sha256Digest,
    pub byte_offset: u64,
    pub byte_boundary: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CanonicalAuthorityContentV1 {
    LedgerPrefix {
        prefix: CanonicalLedgerPrefixV1,
    },
    ImmutableArtifact {
        raw_digest: Sha256Digest,
    },
    CurrentBase {
        profile: crate::current::profile::CurrentProfile,
        coordinate: CanonicalCurrentBaseV2,
    },
    CurrentPointer {
        profile: crate::current::profile::CurrentProfile,
        current: CanonicalCurrentBaseV2,
        previous: Option<CanonicalCurrentBaseV2>,
        raw_digest: Sha256Digest,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum WorksetProfileV1 {
    #[serde(rename = "none")]
    None,
    #[serde(rename = "minimal-os-v1")]
    MinimalOsV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorksetBasenameScopeV1 {
    Directory { path: RepoRelativePath },
    ImplementationNonprotected,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorksetSelectorV1 {
    ExactFile {
        path: RepoRelativePath,
    },
    Directory {
        path: RepoRelativePath,
    },
    Basename {
        scope: WorksetBasenameScopeV1,
        name: ValidatedText,
    },
    Suffix {
        directory: RepoRelativePath,
        suffix: ValidatedText,
    },
}

/// Closed, rebuildable Store slots. This value names a layout member, not a
/// path permission or a claim that its bytes passed Store integrity checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnedDerivedCacheMemberV1 {
    Index,
    CurrentCheckpoint,
    CurrentDelta,
    CurrentManifest,
    HistoryManifest,
    HistoryBucket(u8),
    HistorySummaryBucket(u8),
    HistoryArtifactBucket(u8),
    OperationsManifest,
    SegmentedOperationsManifest,
    SegmentedOperationsPage {
        generation: u64,
        bucket: u8,
        ordinal: u64,
    },
    OperationsBucket(u8),
    OperationsSummaryBucket(u8),
    OperationsArtifactBucket(u8),
}

impl OwnedDerivedCacheMemberV1 {
    /// Exact location relative to the bound canonical root, never a glob/tree.
    pub fn canonical_relative_path(self) -> String {
        let member = match self {
            Self::Index => "index.json".to_owned(),
            Self::CurrentCheckpoint => "current-v1/checkpoint.json".to_owned(),
            Self::CurrentDelta => "current-v1/delta.jsonl".to_owned(),
            Self::CurrentManifest => "current-v1/manifest.json".to_owned(),
            Self::HistoryManifest => "history-v1/manifest.json".to_owned(),
            Self::HistoryBucket(bucket) => format!("history-v1/{bucket:02x}.jsonl"),
            Self::HistorySummaryBucket(bucket) => {
                format!("history-v1/summary-{bucket:02x}.jsonl")
            }
            Self::HistoryArtifactBucket(bucket) => {
                format!("history-v1/artifact-{bucket:02x}.jsonl")
            }
            Self::SegmentedOperationsManifest => "operations-v3/manifest.json".to_owned(),
            Self::SegmentedOperationsPage {
                generation,
                bucket,
                ordinal,
            } => format!(
                "operations-v3/generation-{generation:020}/{bucket:02x}-{ordinal:020}.jsonl"
            ),
            Self::OperationsManifest => "operations-v2/manifest.json".to_owned(),
            Self::OperationsBucket(bucket) => format!("operations-v2/{bucket:02x}.jsonl"),
            Self::OperationsSummaryBucket(bucket) => {
                format!("operations-v2/summary-{bucket:02x}.jsonl")
            }
            Self::OperationsArtifactBucket(bucket) => {
                format!("operations-v2/artifact-{bucket:02x}.jsonl")
            }
        };
        format!(".keelume/.runtime/{member}")
    }
}

/// Ephemeral same-scan observation supplied by Store through Application.
/// No serializer: this is neither a user declaration nor durable authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnedDerivedCacheObservationV1 {
    pub member: OwnedDerivedCacheMemberV1,
    pub locator: OpaqueLocator,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SemanticDecisionV1 {
    pub id: SemanticDecisionId,
    pub statement: ValidatedText,
    pub material_effects: Vec<SemanticMaterialEffectV1>,
    pub partitions: Vec<SemanticPartitionV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SemanticPartitionV1 {
    pub id: SemanticPartitionId,
    pub statement: ValidatedText,
    pub acceptance_ids: Vec<AcceptanceId>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SemanticInteractionV1 {
    pub id: SemanticInteractionId,
    pub statement: ValidatedText,
    pub participant_partition_ids: Vec<SemanticPartitionId>,
    pub verification_ids: Vec<VerificationId>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SemanticInventoryV1 {
    Applicable {
        decisions: Vec<SemanticDecisionV1>,
        interactions: Vec<SemanticInteractionV1>,
        interaction_selection_rationale: ValidatedText,
    },
    NotApplicable {
        rationale: ValidatedText,
        verification_witness_ids: Vec<VerificationId>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Attempt {
    pub schema_version: ModelSchemaVersion,
    pub id: AttemptId,
    pub project_id: ProjectId,
    pub plan: PlanRef,
    pub work_package_spec: WorkPackageSpecRef,
    pub workspace: WorkspaceBinding,
    pub base_commit: GitCommitId,
    pub capsule_digest: Sha256Digest,
    pub allowed_paths: Vec<RepoRelativePath>,
    pub codex_task_source: Option<SourceRef>,
    pub state: AttemptState,
    pub checkpoint: Option<Checkpoint>,
    pub implementation_commit: Option<GitCommitId>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Finding {
    pub schema_version: ModelSchemaVersion,
    pub id: FindingId,
    pub work_package_id: WorkPackageId,
    pub attempt_id: Option<AttemptId>,
    pub category: FindingCategory,
    pub severity: FindingSeverity,
    pub summary: ValidatedText,
    pub state: FindingState,
    pub disposition_note: Option<ValidatedText>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Evidence {
    pub schema_version: ModelSchemaVersion,
    pub id: EvidenceId,
    pub work_package_id: WorkPackageId,
    pub verification_id: VerificationId,
    pub implementation_commit: GitCommitId,
    pub definition_digest: Sha256Digest,
    pub procedure_digest: Sha256Digest,
    pub input_root: Sha256Digest,
    pub environment_digest: Sha256Digest,
    pub output_digest: Sha256Digest,
    pub hermetic: bool,
    pub result: EvidenceResult,
    pub observation: Option<ValidatedText>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewResult {
    pub schema_version: ModelSchemaVersion,
    pub id: ReviewId,
    pub subject: ObjectRef,
    pub candidate_digest: Sha256Digest,
    pub reviewer: ActorRef,
    pub verdict: ReviewVerdict,
    pub findings: Vec<ReviewFinding>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AllowedActionSet {
    pub schema_version: ModelSchemaVersion,
    pub actor: ActorRef,
    pub context_digest: Sha256Digest,
    pub actions: Vec<AllowedAction>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanRef {
    pub plan_id: PlanId,
    pub revision: Revision,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecRef {
    pub work_package_id: WorkPackageId,
    pub revision: Revision,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RequirementClaim {
    pub id: RequirementId,
    pub title: ValidatedText,
    pub kind: RequirementKind,
    pub owner_work_package_id: WorkPackageId,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Milestone {
    pub id: MilestoneId,
    pub title: ValidatedText,
    pub outcome: ValidatedText,
    pub exit_conditions: Vec<ValidatedText>,
    pub work_package_ids: Vec<WorkPackageId>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExecutionDependency {
    pub upstream_work_package_id: WorkPackageId,
    pub downstream_work_package_id: WorkPackageId,
    pub intent: ValidatedText,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AcceptanceCriterion {
    pub id: AcceptanceId,
    pub requirement_ids: Vec<RequirementId>,
    pub scenario: AcceptanceScenario,
    pub statement: ValidatedText,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct VerificationDefinition {
    pub id: VerificationId,
    pub acceptance_ids: Vec<AcceptanceId>,
    pub tier: VerificationTier,
    pub procedure: ValidatedText,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Checkpoint {
    pub sequence: Revision,
    pub summary: ValidatedText,
    pub commit: Option<GitCommitId>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SourceRef {
    pub kind: SourceKind,
    pub locator: OpaqueLocator,
    pub observed_digest: Option<Sha256Digest>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ActorRef {
    pub session_id: ActorId,
    pub agent_id: Option<ActorId>,
}

unit_enum!(DeclaredContributionRoleV1 {
    Preparer,
    Implementer,
    Contributor
});

/// A fixed production target, not an owner-specific admission or a write grant.
/// CandidateContent is the owner's pre-participation root, avoiding a cycle.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeclaredContributionTargetV1 {
    CandidateContent { content_root: Sha256Digest },
    Attempt { attempt_id: AttemptId },
}

/// Declared production participation. Review authorship and transport are
/// deliberately not roles here; owners retain those in separate review/audit
/// records and supply any additional exact exclusions to Engine policy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DeclaredContributionV1 {
    pub declared_reference: crate::DeclaredRef,
    pub role: DeclaredContributionRoleV1,
    pub source_operation_epoch: crate::OperationEpoch,
    pub source_operation_id: Sha256Digest,
    pub target: DeclaredContributionTargetV1,
}

impl DeclaredContributionV1 {
    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, ModelError> {
        // Reject duplicate decoded keys before an internally tagged enum or
        // any JSON Value can discard them.
        crate::canonical::parse_json_strict(bytes)?;
        let raw: WireDeclaredContributionV1 = decode_wire(bytes)?;
        let target = match raw.target {
            WireDeclaredContributionTargetV1::CandidateContent { content_root } => {
                DeclaredContributionTargetV1::CandidateContent {
                    content_root: field(
                        "target",
                        field("content_root", Sha256Digest::new(content_root)),
                    )?,
                }
            }
            WireDeclaredContributionTargetV1::Attempt { attempt_id } => {
                DeclaredContributionTargetV1::Attempt {
                    attempt_id: field("target", field("attempt_id", AttemptId::new(attempt_id)))?,
                }
            }
        };
        Ok(Self {
            declared_reference: field(
                "declared_reference",
                crate::DeclaredRef::new(raw.declared_reference),
            )?,
            role: match raw.role.as_str() {
                "preparer" => DeclaredContributionRoleV1::Preparer,
                "implementer" => DeclaredContributionRoleV1::Implementer,
                "contributor" => DeclaredContributionRoleV1::Contributor,
                _ => {
                    return Err(ModelError::at(
                        ErrorCode::InvalidWireShape,
                        JsonPointer::field("role"),
                        "unknown declared contribution role",
                    ));
                }
            },
            source_operation_epoch: field(
                "source_operation_epoch",
                crate::OperationEpoch::new(raw.source_operation_epoch),
            )?,
            source_operation_id: field(
                "source_operation_id",
                Sha256Digest::new(raw.source_operation_id),
            )?,
            target,
        })
    }
}

/// Host-qualified executor values, separate from mutation/lease ActorRef.
/// A qualification domain is supplied by a source adapter which can establish
/// distinct executor keys within that domain, never by a public review request.
/// Merely decoding these values does not authenticate a live executor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct QualifiedExecutorV3 {
    pub qualification_domain: Sha256Digest,
    pub namespace: ActorId,
    pub executor_id: ActorId,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExecutorSourceV3 {
    pub relative_path: RepoRelativePath,
    pub record_line: u64,
    pub metadata_digest: Sha256Digest,
    pub record_digest: Sha256Digest,
}

/// Durable source observations, not an independence decision or write grant.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExecutorFactsV3 {
    pub schema_version: u64,
    pub actor: ActorRef,
    pub executor: QualifiedExecutorV3,
    pub context_id: ActorId,
    pub parent_context_id: Option<ActorId>,
    pub source: ExecutorSourceV3,
}

unit_enum!(ParticipantRoleV3 {
    Preparer,
    Implementer,
    Contributor
});

/// None is an explicitly unresolved known participant, not an empty exclusion.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ParticipantV3 {
    pub actor: ActorRef,
    pub role: ParticipantRoleV3,
    pub executor: Option<ExecutorFactsV3>,
}

impl ExecutorFactsV3 {
    pub fn from_json_v3(bytes: &[u8]) -> Result<Self, ModelError> {
        Self::from_wire(decode_wire(bytes)?)
    }

    fn from_wire(raw: WireExecutorFactsV3) -> Result<Self, ModelError> {
        if raw.schema_version != 3 {
            return Err(ModelError::at(
                ErrorCode::UnsupportedSchema,
                JsonPointer::field("schema_version"),
                "executor facts require version 3",
            ));
        }
        if raw.source.record_line == 0 {
            return Err(ModelError::new(
                ErrorCode::InvalidWireShape,
                "native source record_line must be positive",
            ));
        }
        Ok(Self {
            schema_version: 3,
            actor: field("actor", ActorRef::try_from(raw.actor))?,
            executor: QualifiedExecutorV3 {
                qualification_domain: field(
                    "qualification_domain",
                    Sha256Digest::new(raw.executor.qualification_domain),
                )?,
                namespace: field("namespace", ActorId::new(raw.executor.namespace))?,
                executor_id: field("executor_id", ActorId::new(raw.executor.executor_id))?,
            },
            context_id: field("context_id", ActorId::new(raw.context_id))?,
            parent_context_id: optional_field(
                "parent_context_id",
                raw.parent_context_id,
                ActorId::new,
            )?,
            source: ExecutorSourceV3 {
                relative_path: field(
                    "relative_path",
                    RepoRelativePath::new(raw.source.relative_path),
                )?,
                record_line: raw.source.record_line,
                metadata_digest: field(
                    "metadata_digest",
                    Sha256Digest::new(raw.source.metadata_digest),
                )?,
                record_digest: field("record_digest", Sha256Digest::new(raw.source.record_digest))?,
            },
        })
    }
}

impl ParticipantV3 {
    pub fn from_json_v3(bytes: &[u8]) -> Result<Self, ModelError> {
        let raw: WireParticipantV3 = decode_wire(bytes)?;
        Ok(Self {
            actor: field("actor", ActorRef::try_from(raw.actor))?,
            role: match raw.role {
                WireParticipantRoleV3::Preparer => ParticipantRoleV3::Preparer,
                WireParticipantRoleV3::Implementer => ParticipantRoleV3::Implementer,
                WireParticipantRoleV3::Contributor => ParticipantRoleV3::Contributor,
            },
            executor: optional_field("executor", raw.executor, ExecutorFactsV3::from_wire)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkspaceBinding {
    pub project_id: ProjectId,
    pub canonical_root: OpaqueLocator,
    pub implementation_root: OpaqueLocator,
    pub git_common_dir: OpaqueLocator,
    pub head: GitHead,
    pub base_commit: GitCommitId,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewFinding {
    pub severity: FindingSeverity,
    pub summary: ValidatedText,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AllowedAction {
    pub kind: AllowedActionKind,
    pub subject: ObjectRef,
}

macro_rules! wire_unit_enum {
    ($wire:ident => $public:ident { $($variant:ident),+ $(,)? }) => {
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum $wire { $($variant),+ }

        impl From<$wire> for $public {
            fn from(value: $wire) -> Self {
                match value { $($wire::$variant => Self::$variant),+ }
            }
        }
    };
}

wire_unit_enum!(WireDeclarationState => DeclarationState { Draft, Frozen, Approved, Superseded });
wire_unit_enum!(WireAttemptState => AttemptState { InProgress, ReviewPending, ChangesRequested, Accepted, Aborted });
wire_unit_enum!(WireFindingState => FindingState { Open, Deferred, Resolved, Invalidated, Promoted });
wire_unit_enum!(WireWorkPackageKind => WorkPackageKind { Implementation, Release });
wire_unit_enum!(WireRequirementKind => RequirementKind { Behavior, Constraint, Governance });
wire_unit_enum!(WireAcceptanceScenario => AcceptanceScenario { Success, Validation, Failure, Recovery, Integration });
wire_unit_enum!(WireVerificationTier => VerificationTier { Targeted, Regression, Runtime });
wire_unit_enum!(WireFindingCategory => FindingCategory {
    CurrentAcBlocker, SafetyOrIntegrity, PlanError, NewRequirement, EdgeCase, Optimization
});
wire_unit_enum!(WireFindingSeverity => FindingSeverity { Minor, Major, Blocking });
wire_unit_enum!(WireEvidenceResult => EvidenceResult { Pass, Fail, NotProven });
wire_unit_enum!(WireReviewVerdict => ReviewVerdict { Pass, ChangesRequested });
wire_unit_enum!(WireSourceKind => SourceKind { CodexThread, File, Url, Other });
wire_unit_enum!(WireAllowedActionKind => AllowedActionKind {
    SelectPlan, PublishPlan, StartAttempt, CheckpointAttempt, SubmitAttempt, FinalizeReview,
    DispositionFinding, RecordEvidence, PublishRelease, RecoverProject
});
wire_unit_enum!(WireSemanticMaterialEffectV1 => SemanticMaterialEffectV1 {
    Identity, Authority, Gate, Receipt, Mutation, Error, Eligibility
});

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum WireObjectRef {
    Project {
        project_id: String,
    },
    PlanRevision {
        plan_id: String,
        revision: Value,
    },
    WorkPackage {
        work_package_id: String,
    },
    WorkPackageSpecRevision {
        work_package_id: String,
        revision: Value,
    },
    Attempt {
        attempt_id: String,
    },
    Finding {
        finding_id: String,
    },
    Evidence {
        evidence_id: String,
    },
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum WireGitHead {
    Branch { name: String, commit: String },
    Detached { commit: String },
}

macro_rules! wire_struct {
    ($name:ident { $($(#[$attribute:meta])* $field:ident : $kind:ty),* $(,)? }) => {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct $name { $( $(#[$attribute])* $field: $kind ),* }
    };
}

fn deserialize_required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

wire_struct!(WireProject {
    schema_version: Value,
    id: String,
    name: String
});
wire_struct!(WireSurveyDraftRevision {
    schema_version: Value, id: String, project_id: String, revision: Value,
    state: WireDeclarationState, body: String, sources: Vec<WireSourceRef>
});
wire_struct!(WirePlanRevision {
    schema_version: Value, id: String, project_id: String, revision: Value,
    state: WireDeclarationState, goal: String, observable_success: Vec<String>,
    non_goals: Vec<String>, constraints: Vec<String>, assumptions: Vec<String>,
    unacceptable_failures: Vec<String>, requirements: Vec<WireRequirementClaim>,
    milestones: Vec<WireMilestone>, execution_dependencies: Vec<WireDependencyEdge>,
    selected_frontier: Vec<String>, sources: Vec<WireSourceRef>,
    #[serde(default, deserialize_with = "deserialize_present_responsibility_contract")]
    responsibility_contract: Option<WirePlanResponsibilityContractV1>
});

wire_struct!(WirePlanResponsibilityContractV1 {
    version: Value, definitions: Vec<WirePlanResponsibilityDefinitionV1>,
    #[serde(default, deserialize_with = "deserialize_present_guarantee_uses")]
    guarantee_uses: Option<Vec<WirePlanGuaranteeUseV2>>,
    #[serde(default, deserialize_with = "deserialize_present_source_roles")]
    source_document_roles: Option<Vec<WirePlanSourceDocumentRoleV2>>
});
wire_struct!(WirePlanGuaranteeUseV2 {
    consumer_work_package_id: String, consumer_definition: String,
    provider_work_package_id: String, provider_definition: String,
    source_refs: Vec<WirePlanResponsibilitySourceV1>
});
wire_struct!(WirePlanSourceDocumentRoleV2 {
    source: WireSourceRef, purpose: WirePlanSourcePurposeV2,
    source_refs: Vec<WirePlanResponsibilitySourceV1>
});
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum WirePlanSourcePurposeV2 {
    Background,
    Normative,
    Unknown,
}
fn deserialize_present_guarantee_uses<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Vec<WirePlanGuaranteeUseV2>>, D::Error> {
    Vec::deserialize(d).map(Some)
}
fn deserialize_present_source_roles<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Vec<WirePlanSourceDocumentRoleV2>>, D::Error> {
    Vec::deserialize(d).map(Some)
}
wire_struct!(WirePlanResponsibilityDefinitionV1 {
    id: String, source_refs: Vec<WirePlanResponsibilitySourceV1>,
    owner_work_package_id: String, required_support: WirePlanResponsibilitySupportV1
});

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum WirePlanResponsibilityTextSectionV1 {
    ObservableSuccess,
    NonGoals,
    Constraints,
    Assumptions,
    UnacceptableFailures,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum WirePlanResponsibilitySourceV1 {
    Goal {},
    Text {
        section: WirePlanResponsibilityTextSectionV1,
        text_digest: String,
    },
    Requirement {
        requirement_id: String,
    },
    MilestoneOutcome {
        milestone_id: String,
    },
    MilestoneExit {
        milestone_id: String,
        text_digest: String,
    },
    Dependency {
        upstream_work_package_id: String,
        downstream_work_package_id: String,
    },
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum WirePlanResponsibilitySupportV1 {
    WorkPackages { work_package_ids: Vec<String> },
    AllWorkPackages {},
}

fn deserialize_present_responsibility_contract<'de, D>(
    deserializer: D,
) -> Result<Option<WirePlanResponsibilityContractV1>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    WirePlanResponsibilityContractV1::deserialize(deserializer).map(Some)
}
wire_struct!(WireWorkPackage {
    schema_version: Value,
    id: String,
    project_id: String,
    title: String,
    kind: WireWorkPackageKind
});
wire_struct!(WireWorkPackageSpecRevision {
    schema_version: Value, work_package_id: String, revision: Value, state: WireDeclarationState,
    goal: String, in_scope: Vec<String>, out_of_scope: Vec<String>, allowed_paths: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_present_workset_policy")]
    workset_policy: Option<WireWorksetPolicyV1>,
    owned_requirements: Vec<String>,
    #[serde(deserialize_with = "deserialize_required_option")]
    integration_outcome: Option<String>,
    acceptance: Vec<WireAcceptanceCriterion>, verifications: Vec<WireVerificationDefinition>,
    #[serde(deserialize_with = "deserialize_required_option")]
    semantic_inventory: Option<WireSemanticInventoryV1>,
    stop_conditions: Vec<String>
});

wire_struct!(WireLiveWorkPackageSpecRevision {
    schema_version: Value, work_package_id: String, revision: Value, state: WireDeclarationState,
    goal: String, in_scope: Vec<String>, out_of_scope: Vec<String>, allowed_paths: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_present_workset_policy")]
    workset_policy: Option<WireWorksetPolicyV1>,
    owned_requirements: Vec<String>,
    #[serde(deserialize_with = "deserialize_required_option")]
    integration_outcome: Option<String>,
    acceptance: Vec<WireAcceptanceCriterion>, verifications: Vec<WireVerificationDefinition>,
    behavior_contract: Value,
    stop_conditions: Vec<String>
});

wire_struct!(WireWorksetPolicyV1 {
    version: Value,
    profile: WireWorksetProfileV1,
    effective_rules: Vec<WireWorksetSelectorV1>,
    #[serde(default, deserialize_with = "deserialize_present_canonical_projection")]
    canonical_projection: Option<WireCanonicalProjectionV1>
});

#[derive(Deserialize)]
enum WireCanonicalProjectionV1 {
    #[serde(rename = "verified-authority-v1")]
    VerifiedAuthorityV1,
}

fn deserialize_present_canonical_projection<'de, D>(
    deserializer: D,
) -> Result<Option<WireCanonicalProjectionV1>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    WireCanonicalProjectionV1::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
enum WireWorksetProfileV1 {
    #[serde(rename = "none")]
    None,
    #[serde(rename = "minimal-os-v1")]
    MinimalOsV1,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum WireWorksetBasenameScopeV1 {
    Directory { path: String },
    ImplementationNonprotected,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum WireWorksetSelectorV1 {
    ExactFile {
        path: String,
    },
    Directory {
        path: String,
    },
    Basename {
        scope: WireWorksetBasenameScopeV1,
        name: String,
    },
    Suffix {
        directory: String,
        suffix: String,
    },
}

fn deserialize_present_workset_policy<'de, D>(
    deserializer: D,
) -> Result<Option<WireWorksetPolicyV1>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // Called only for a present field. Null is not the legacy omission case.
    WireWorksetPolicyV1::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum WireSemanticInventoryV1 {
    Applicable {
        decisions: Vec<WireSemanticDecisionV1>,
        interactions: Vec<WireSemanticInteractionV1>,
        interaction_selection_rationale: String,
    },
    NotApplicable {
        rationale: String,
        verification_witness_ids: Vec<String>,
    },
}

wire_struct!(WireSemanticDecisionV1 {
    id: String,
    statement: String,
    material_effects: Vec<WireSemanticMaterialEffectV1>,
    partitions: Vec<WireSemanticPartitionV1>
});
wire_struct!(WireSemanticPartitionV1 {
    id: String,
    statement: String,
    acceptance_ids: Vec<String>
});
wire_struct!(WireSemanticInteractionV1 {
    id: String,
    statement: String,
    participant_partition_ids: Vec<String>,
    verification_ids: Vec<String>
});
wire_struct!(WireAttempt {
    schema_version: Value, id: String, project_id: String, plan: WirePlanRef,
    work_package_spec: WireWorkPackageSpecRef, workspace: WireWorkspaceBinding, base_commit: String,
    capsule_digest: String, allowed_paths: Vec<String>,
    #[serde(deserialize_with = "deserialize_required_option")]
    codex_task_source: Option<WireSourceRef>,
    state: WireAttemptState,
    #[serde(deserialize_with = "deserialize_required_option")]
    checkpoint: Option<WireCheckpoint>,
    #[serde(deserialize_with = "deserialize_required_option")]
    implementation_commit: Option<String>
});
wire_struct!(WireFinding {
    schema_version: Value, id: String, work_package_id: String,
    #[serde(deserialize_with = "deserialize_required_option")]
    attempt_id: Option<String>,
    category: WireFindingCategory, severity: WireFindingSeverity, summary: String,
    state: WireFindingState,
    #[serde(deserialize_with = "deserialize_required_option")]
    disposition_note: Option<String>
});
wire_struct!(WireEvidence {
    schema_version: Value, id: String, work_package_id: String, verification_id: String,
    implementation_commit: String, definition_digest: String, procedure_digest: String,
    input_root: String, environment_digest: String, output_digest: String,
    hermetic: bool, result: WireEvidenceResult,
    #[serde(deserialize_with = "deserialize_required_option")]
    observation: Option<String>
});
wire_struct!(WireReviewResult {
    schema_version: Value, id: String, subject: WireObjectRef, candidate_digest: String,
    reviewer: WireActorRef, verdict: WireReviewVerdict, findings: Vec<WireReviewFinding>
});
wire_struct!(WireAllowedActionSet {
    schema_version: Value, actor: WireActorRef, context_digest: String,
    actions: Vec<WireAllowedAction>
});
wire_struct!(WirePlanRef {
    plan_id: String,
    revision: Value
});
wire_struct!(WireWorkPackageSpecRef {
    work_package_id: String,
    revision: Value
});
wire_struct!(WireRequirementClaim {
    id: String,
    title: String,
    kind: WireRequirementKind,
    owner_work_package_id: String
});
wire_struct!(WireMilestone {
    id: String, title: String, outcome: String, exit_conditions: Vec<String>, work_package_ids: Vec<String>
});
wire_struct!(WireDependencyEdge {
    upstream_work_package_id: String,
    downstream_work_package_id: String,
    intent: String
});
wire_struct!(WireAcceptanceCriterion {
    id: String, requirement_ids: Vec<String>, scenario: WireAcceptanceScenario, statement: String
});
wire_struct!(WireVerificationDefinition {
    id: String, acceptance_ids: Vec<String>, tier: WireVerificationTier, procedure: String
});
wire_struct!(WireCheckpoint {
    sequence: Value, summary: String,
    #[serde(deserialize_with = "deserialize_required_option")]
    commit: Option<String>
});
wire_struct!(WireSourceRef {
    kind: WireSourceKind, locator: String,
    #[serde(deserialize_with = "deserialize_required_option")]
    observed_digest: Option<String>
});
wire_struct!(WireActorRef {
    session_id: String,
    #[serde(deserialize_with = "deserialize_required_option")]
    agent_id: Option<String>
});

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum WireDeclaredContributionTargetV1 {
    CandidateContent { content_root: String },
    Attempt { attempt_id: String },
}
wire_struct!(WireDeclaredContributionV1 {
    declared_reference: String,
    role: String,
    source_operation_epoch: u64,
    source_operation_id: String,
    target: WireDeclaredContributionTargetV1
});

wire_struct!(WireQualifiedExecutorV3 {
    qualification_domain: String,
    namespace: String,
    executor_id: String
});
wire_struct!(WireExecutorSourceV3 {
    relative_path: String,
    record_line: u64,
    metadata_digest: String,
    record_digest: String
});
wire_struct!(WireExecutorFactsV3 {
    schema_version: u64, actor: WireActorRef, executor: WireQualifiedExecutorV3,
    context_id: String,
    #[serde(deserialize_with = "deserialize_required_option")]
    parent_context_id: Option<String>,
    source: WireExecutorSourceV3
});
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum WireParticipantRoleV3 {
    Preparer,
    Implementer,
    Contributor,
}
wire_struct!(WireParticipantV3 {
    actor: WireActorRef, role: WireParticipantRoleV3,
    #[serde(deserialize_with = "deserialize_required_option")]
    executor: Option<WireExecutorFactsV3>
});
wire_struct!(WireWorkspaceBinding {
    project_id: String,
    canonical_root: String,
    implementation_root: String,
    git_common_dir: String,
    head: WireGitHead,
    base_commit: String
});
wire_struct!(WireReviewFinding {
    severity: WireFindingSeverity,
    summary: String
});
wire_struct!(WireAllowedAction {
    kind: WireAllowedActionKind,
    subject: WireObjectRef
});

fn field<T>(name: &str, result: Result<T, ModelError>) -> Result<T, ModelError> {
    result.map_err(|error| error.prefix(JsonPointer::field(name)))
}

fn optional_field<T, U>(
    name: &str,
    value: Option<U>,
    convert: impl FnOnce(U) -> Result<T, ModelError>,
) -> Result<Option<T>, ModelError> {
    value
        .map(convert)
        .transpose()
        .map_err(|error| error.prefix(JsonPointer::field(name)))
}

fn vector_field<T, U>(
    name: &str,
    values: Vec<U>,
    mut convert: impl FnMut(U) -> Result<T, ModelError>,
) -> Result<Vec<T>, ModelError> {
    values
        .into_iter()
        .enumerate()
        .map(|(index, value)| {
            convert(value).map_err(|error| {
                error
                    .prefix(JsonPointer::index(index))
                    .prefix(JsonPointer::field(name))
            })
        })
        .collect()
}

fn decode_wire<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ModelError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let decoded = serde_path_to_error::deserialize(&mut deserializer);
    match decoded {
        Ok(value) => deserializer.end().map(|()| value).map_err(|error| {
            ModelError::new(ErrorCode::InvalidJson, format!("invalid JSON: {error}"))
        }),
        Err(error) => {
            let pointer = JsonPointer::from_serde_path(&error.path().to_string());
            let inner = error.into_inner();
            let code = match inner.classify() {
                serde_json::error::Category::Data => ErrorCode::InvalidWireShape,
                serde_json::error::Category::Io
                | serde_json::error::Category::Syntax
                | serde_json::error::Category::Eof => ErrorCode::InvalidJson,
            };
            let path = if code == ErrorCode::InvalidJson {
                JsonPointer::root()
            } else {
                pointer
            };
            Err(ModelError::at(
                code,
                path,
                format!("wire decode failed: {inner}"),
            ))
        }
    }
}

macro_rules! impl_from_json {
    ($public:ty, $wire:ty) => {
        impl $public {
            pub fn from_json_v1(bytes: &[u8]) -> Result<Self, ModelError> {
                Self::try_from(decode_wire::<$wire>(bytes)?)
            }
        }
    };
}

impl TryFrom<WireObjectRef> for ObjectRef {
    type Error = ModelError;

    fn try_from(value: WireObjectRef) -> Result<Self, Self::Error> {
        Ok(match value {
            WireObjectRef::Project { project_id } => Self::Project {
                project_id: field("project_id", ProjectId::new(project_id))?,
            },
            WireObjectRef::PlanRevision { plan_id, revision } => Self::PlanRevision {
                plan_id: field("plan_id", PlanId::new(plan_id))?,
                revision: field("revision", Revision::from_wire(revision))?,
            },
            WireObjectRef::WorkPackage { work_package_id } => Self::WorkPackage {
                work_package_id: field("work_package_id", WorkPackageId::new(work_package_id))?,
            },
            WireObjectRef::WorkPackageSpecRevision {
                work_package_id,
                revision,
            } => Self::WorkPackageSpecRevision {
                work_package_id: field("work_package_id", WorkPackageId::new(work_package_id))?,
                revision: field("revision", Revision::from_wire(revision))?,
            },
            WireObjectRef::Attempt { attempt_id } => Self::Attempt {
                attempt_id: field("attempt_id", AttemptId::new(attempt_id))?,
            },
            WireObjectRef::Finding { finding_id } => Self::Finding {
                finding_id: field("finding_id", FindingId::new(finding_id))?,
            },
            WireObjectRef::Evidence { evidence_id } => Self::Evidence {
                evidence_id: field("evidence_id", EvidenceId::new(evidence_id))?,
            },
        })
    }
}

impl TryFrom<WireGitHead> for GitHead {
    type Error = ModelError;

    fn try_from(value: WireGitHead) -> Result<Self, Self::Error> {
        Ok(match value {
            WireGitHead::Branch { name, commit } => Self::Branch {
                name: field("name", ValidatedText::new(name))?,
                commit: field("commit", GitCommitId::new(commit))?,
            },
            WireGitHead::Detached { commit } => Self::Detached {
                commit: field("commit", GitCommitId::new(commit))?,
            },
        })
    }
}

impl TryFrom<WireProject> for Project {
    type Error = ModelError;

    fn try_from(value: WireProject) -> Result<Self, Self::Error> {
        Ok(Self {
            schema_version: field(
                "schema_version",
                ModelSchemaVersion::from_wire(value.schema_version),
            )?,
            id: field("id", ProjectId::new(value.id))?,
            name: field("name", ValidatedText::new(value.name))?,
        })
    }
}

impl TryFrom<WireSurveyDraftRevision> for SurveyDraftRevision {
    type Error = ModelError;

    fn try_from(value: WireSurveyDraftRevision) -> Result<Self, Self::Error> {
        Ok(Self {
            schema_version: field(
                "schema_version",
                ModelSchemaVersion::from_wire(value.schema_version),
            )?,
            id: field("id", SurveyId::new(value.id))?,
            project_id: field("project_id", ProjectId::new(value.project_id))?,
            revision: field("revision", Revision::from_wire(value.revision))?,
            state: value.state.into(),
            body: field("body", ValidatedText::new(value.body))?,
            sources: vector_field("sources", value.sources, SourceRef::try_from)?,
        })
    }
}

impl TryFrom<WirePlanRevision> for PlanRevision {
    type Error = ModelError;

    fn try_from(value: WirePlanRevision) -> Result<Self, Self::Error> {
        Ok(Self {
            schema_version: field(
                "schema_version",
                ModelSchemaVersion::from_wire(value.schema_version),
            )?,
            id: field("id", PlanId::new(value.id))?,
            project_id: field("project_id", ProjectId::new(value.project_id))?,
            revision: field("revision", Revision::from_wire(value.revision))?,
            state: value.state.into(),
            goal: field("goal", ValidatedText::new(value.goal))?,
            observable_success: vector_field(
                "observable_success",
                value.observable_success,
                ValidatedText::new,
            )?,
            non_goals: vector_field("non_goals", value.non_goals, ValidatedText::new)?,
            constraints: vector_field("constraints", value.constraints, ValidatedText::new)?,
            assumptions: vector_field("assumptions", value.assumptions, ValidatedText::new)?,
            unacceptable_failures: vector_field(
                "unacceptable_failures",
                value.unacceptable_failures,
                ValidatedText::new,
            )?,
            requirements: vector_field(
                "requirements",
                value.requirements,
                RequirementClaim::try_from,
            )?,
            milestones: vector_field("milestones", value.milestones, Milestone::try_from)?,
            execution_dependencies: vector_field(
                "execution_dependencies",
                value.execution_dependencies,
                ExecutionDependency::try_from,
            )?,
            selected_frontier: vector_field(
                "selected_frontier",
                value.selected_frontier,
                WorkPackageId::new,
            )?,
            sources: vector_field("sources", value.sources, SourceRef::try_from)?,
            responsibility_contract: optional_field(
                "responsibility_contract",
                value.responsibility_contract,
                PlanResponsibilityContractV1::try_from,
            )?,
        })
    }
}

impl TryFrom<WirePlanResponsibilityContractV1> for PlanResponsibilityContractV1 {
    type Error = ModelError;
    fn try_from(value: WirePlanResponsibilityContractV1) -> Result<Self, Self::Error> {
        let version = match value.version.as_u64() {
            Some(version @ (1 | 2)) => version,
            _ => {
                return Err(ModelError::new(
                    ErrorCode::UnsupportedSchema,
                    "unsupported Plan responsibility version",
                ));
            }
        };
        if (version == 2)
            != (value.guarantee_uses.is_some() && value.source_document_roles.is_some())
            || (version == 1
                && (value.guarantee_uses.is_some() || value.source_document_roles.is_some()))
        {
            return Err(ModelError::new(
                ErrorCode::InvalidWireShape,
                "v2 requires explicit guarantee_uses and source_document_roles; v1 cannot classify them",
            ));
        }
        Ok(Self {
            version,
            guarantee_uses: value
                .guarantee_uses
                .map(|rows| {
                    vector_field("guarantee_uses", rows, |row| {
                        Ok(PlanGuaranteeUseV2 {
                            consumer_work_package_id: field(
                                "consumer_work_package_id",
                                WorkPackageId::new(row.consumer_work_package_id),
                            )?,
                            consumer_definition: field(
                                "consumer_definition",
                                ValidatedText::new(row.consumer_definition),
                            )?,
                            provider_work_package_id: field(
                                "provider_work_package_id",
                                WorkPackageId::new(row.provider_work_package_id),
                            )?,
                            provider_definition: field(
                                "provider_definition",
                                ValidatedText::new(row.provider_definition),
                            )?,
                            source_refs: vector_field(
                                "source_refs",
                                row.source_refs,
                                PlanResponsibilitySourceV1::try_from,
                            )?,
                        })
                    })
                })
                .transpose()?,
            source_document_roles: value
                .source_document_roles
                .map(|rows| {
                    vector_field("source_document_roles", rows, |row| {
                        Ok(PlanSourceDocumentRoleV2 {
                            source: field("source", SourceRef::try_from(row.source))?,
                            purpose: match row.purpose {
                                WirePlanSourcePurposeV2::Background => {
                                    PlanSourcePurposeV2::Background
                                }
                                WirePlanSourcePurposeV2::Normative => {
                                    PlanSourcePurposeV2::Normative
                                }
                                WirePlanSourcePurposeV2::Unknown => PlanSourcePurposeV2::Unknown,
                            },
                            source_refs: vector_field(
                                "source_refs",
                                row.source_refs,
                                PlanResponsibilitySourceV1::try_from,
                            )?,
                        })
                    })
                })
                .transpose()?,
            definitions: vector_field("definitions", value.definitions, |definition| {
                let required_support = match definition.required_support {
                    WirePlanResponsibilitySupportV1::WorkPackages { work_package_ids } => {
                        PlanResponsibilitySupportV1::WorkPackages {
                            work_package_ids: field(
                                "required_support",
                                vector_field(
                                    "work_package_ids",
                                    work_package_ids,
                                    WorkPackageId::new,
                                ),
                            )?,
                        }
                    }
                    WirePlanResponsibilitySupportV1::AllWorkPackages {} => {
                        PlanResponsibilitySupportV1::AllWorkPackages
                    }
                };
                Ok(PlanResponsibilityDefinitionV1 {
                    id: field("id", ValidatedText::new(definition.id))?,
                    source_refs: vector_field(
                        "source_refs",
                        definition.source_refs,
                        PlanResponsibilitySourceV1::try_from,
                    )?,
                    owner_work_package_id: field(
                        "owner_work_package_id",
                        WorkPackageId::new(definition.owner_work_package_id),
                    )?,
                    required_support,
                })
            })?,
        })
    }
}

impl TryFrom<WirePlanResponsibilitySourceV1> for PlanResponsibilitySourceV1 {
    type Error = ModelError;
    fn try_from(value: WirePlanResponsibilitySourceV1) -> Result<Self, Self::Error> {
        Ok(match value {
            WirePlanResponsibilitySourceV1::Goal {} => Self::Goal,
            WirePlanResponsibilitySourceV1::Text {
                section,
                text_digest,
            } => Self::Text {
                section: match section {
                    WirePlanResponsibilityTextSectionV1::ObservableSuccess => {
                        PlanResponsibilityTextSectionV1::ObservableSuccess
                    }
                    WirePlanResponsibilityTextSectionV1::NonGoals => {
                        PlanResponsibilityTextSectionV1::NonGoals
                    }
                    WirePlanResponsibilityTextSectionV1::Constraints => {
                        PlanResponsibilityTextSectionV1::Constraints
                    }
                    WirePlanResponsibilityTextSectionV1::Assumptions => {
                        PlanResponsibilityTextSectionV1::Assumptions
                    }
                    WirePlanResponsibilityTextSectionV1::UnacceptableFailures => {
                        PlanResponsibilityTextSectionV1::UnacceptableFailures
                    }
                },
                text_digest: field("text_digest", Sha256Digest::new(text_digest))?,
            },
            WirePlanResponsibilitySourceV1::Requirement { requirement_id } => Self::Requirement {
                requirement_id: field("requirement_id", RequirementId::new(requirement_id))?,
            },
            WirePlanResponsibilitySourceV1::MilestoneOutcome { milestone_id } => {
                Self::MilestoneOutcome {
                    milestone_id: field("milestone_id", MilestoneId::new(milestone_id))?,
                }
            }
            WirePlanResponsibilitySourceV1::MilestoneExit {
                milestone_id,
                text_digest,
            } => Self::MilestoneExit {
                milestone_id: field("milestone_id", MilestoneId::new(milestone_id))?,
                text_digest: field("text_digest", Sha256Digest::new(text_digest))?,
            },
            WirePlanResponsibilitySourceV1::Dependency {
                upstream_work_package_id,
                downstream_work_package_id,
            } => Self::Dependency {
                upstream_work_package_id: field(
                    "upstream_work_package_id",
                    WorkPackageId::new(upstream_work_package_id),
                )?,
                downstream_work_package_id: field(
                    "downstream_work_package_id",
                    WorkPackageId::new(downstream_work_package_id),
                )?,
            },
        })
    }
}

impl TryFrom<WireWorkPackage> for WorkPackage {
    type Error = ModelError;

    fn try_from(value: WireWorkPackage) -> Result<Self, Self::Error> {
        Ok(Self {
            schema_version: field(
                "schema_version",
                ModelSchemaVersion::from_wire(value.schema_version),
            )?,
            id: field("id", WorkPackageId::new(value.id))?,
            project_id: field("project_id", ProjectId::new(value.project_id))?,
            title: field("title", ValidatedText::new(value.title))?,
            kind: value.kind.into(),
        })
    }
}

impl TryFrom<WireWorksetPolicyV1> for WorksetPolicyV1 {
    type Error = ModelError;

    fn try_from(value: WireWorksetPolicyV1) -> Result<Self, Self::Error> {
        Ok(Self {
            version: field("version", ModelSchemaVersion::from_wire(value.version))?,
            profile: match value.profile {
                WireWorksetProfileV1::None => WorksetProfileV1::None,
                WireWorksetProfileV1::MinimalOsV1 => WorksetProfileV1::MinimalOsV1,
            },
            effective_rules: vector_field(
                "effective_rules",
                value.effective_rules,
                WorksetSelectorV1::try_from,
            )?,
            canonical_projection: value
                .canonical_projection
                .map(|projection| match projection {
                    WireCanonicalProjectionV1::VerifiedAuthorityV1 => {
                        CanonicalProjectionV1::VerifiedAuthorityV1
                    }
                }),
        })
    }
}

impl TryFrom<WireWorksetSelectorV1> for WorksetSelectorV1 {
    type Error = ModelError;

    fn try_from(value: WireWorksetSelectorV1) -> Result<Self, Self::Error> {
        Ok(match value {
            WireWorksetSelectorV1::ExactFile { path } => Self::ExactFile {
                path: field("path", RepoRelativePath::new(path))?,
            },
            WireWorksetSelectorV1::Directory { path } => Self::Directory {
                path: field("path", RepoRelativePath::new(path))?,
            },
            WireWorksetSelectorV1::Basename { scope, name } => Self::Basename {
                scope: match scope {
                    WireWorksetBasenameScopeV1::Directory { path } => {
                        WorksetBasenameScopeV1::Directory {
                            path: field("scope", field("path", RepoRelativePath::new(path)))?,
                        }
                    }
                    WireWorksetBasenameScopeV1::ImplementationNonprotected => {
                        WorksetBasenameScopeV1::ImplementationNonprotected
                    }
                },
                name: field("name", ValidatedText::new(name))?,
            },
            WireWorksetSelectorV1::Suffix { directory, suffix } => Self::Suffix {
                directory: field("directory", RepoRelativePath::new(directory))?,
                suffix: field("suffix", ValidatedText::new(suffix))?,
            },
        })
    }
}

impl TryFrom<WireWorkPackageSpecRevision> for WorkPackageSpecRevision {
    type Error = ModelError;

    fn try_from(value: WireWorkPackageSpecRevision) -> Result<Self, Self::Error> {
        Ok(Self {
            schema_version: field(
                "schema_version",
                ModelSchemaVersion::from_wire(value.schema_version),
            )?,
            work_package_id: field("work_package_id", WorkPackageId::new(value.work_package_id))?,
            revision: field("revision", Revision::from_wire(value.revision))?,
            state: value.state.into(),
            goal: field("goal", ValidatedText::new(value.goal))?,
            in_scope: vector_field("in_scope", value.in_scope, ValidatedText::new)?,
            out_of_scope: vector_field("out_of_scope", value.out_of_scope, ValidatedText::new)?,
            allowed_paths: vector_field(
                "allowed_paths",
                value.allowed_paths,
                RepoRelativePath::new,
            )?,
            workset_policy: optional_field(
                "workset_policy",
                value.workset_policy,
                WorksetPolicyV1::try_from,
            )?,
            owned_requirements: vector_field(
                "owned_requirements",
                value.owned_requirements,
                RequirementId::new,
            )?,
            integration_outcome: optional_field(
                "integration_outcome",
                value.integration_outcome,
                ValidatedText::new,
            )?,
            acceptance: vector_field(
                "acceptance",
                value.acceptance,
                AcceptanceCriterion::try_from,
            )?,
            verifications: vector_field(
                "verifications",
                value.verifications,
                VerificationDefinition::try_from,
            )?,
            semantic_inventory: optional_field(
                "semantic_inventory",
                value.semantic_inventory,
                SemanticInventoryV1::try_from,
            )?,
            behavior_contract: None,
            stop_conditions: vector_field(
                "stop_conditions",
                value.stop_conditions,
                ValidatedText::new,
            )?,
        })
    }
}

impl WorkPackageSpecRevision {
    /// Decode only the new live declaration, never the historical inventory wire.
    pub fn from_live_json_v1(bytes: &[u8]) -> Result<Self, ModelError> {
        let original = crate::canonical::parse_json_strict(bytes)?;
        if original.get("semantic_inventory").is_some() {
            return Err(ModelError::at(
                ErrorCode::InvalidWireShape,
                JsonPointer::field("semantic_inventory"),
                "semantic_inventory is not a live WorkPackage field, including when null",
            ));
        }
        if original.get("behavior_contract").is_none_or(Value::is_null) {
            return Err(ModelError::at(
                ErrorCode::InvalidWireShape,
                JsonPointer::field("behavior_contract"),
                "a non-null behavior_contract is required",
            ));
        }
        let wire: WireLiveWorkPackageSpecRevision = serde_path_to_error::deserialize(original)
            .map_err(|error| {
                let path = JsonPointer::from_serde_path(&error.path().to_string());
                ModelError::at(
                    ErrorCode::InvalidWireShape,
                    path,
                    format!("wire decode failed: {}", error.into_inner()),
                )
            })?;
        Self::try_from(wire)
    }
}

impl TryFrom<WireLiveWorkPackageSpecRevision> for WorkPackageSpecRevision {
    type Error = ModelError;

    fn try_from(value: WireLiveWorkPackageSpecRevision) -> Result<Self, Self::Error> {
        Ok(Self {
            schema_version: field(
                "schema_version",
                ModelSchemaVersion::from_wire(value.schema_version),
            )?,
            work_package_id: field("work_package_id", WorkPackageId::new(value.work_package_id))?,
            revision: field("revision", Revision::from_wire(value.revision))?,
            state: value.state.into(),
            goal: field("goal", ValidatedText::new(value.goal))?,
            in_scope: vector_field("in_scope", value.in_scope, ValidatedText::new)?,
            out_of_scope: vector_field("out_of_scope", value.out_of_scope, ValidatedText::new)?,
            allowed_paths: vector_field(
                "allowed_paths",
                value.allowed_paths,
                RepoRelativePath::new,
            )?,
            workset_policy: optional_field(
                "workset_policy",
                value.workset_policy,
                WorksetPolicyV1::try_from,
            )?,
            owned_requirements: vector_field(
                "owned_requirements",
                value.owned_requirements,
                RequirementId::new,
            )?,
            integration_outcome: optional_field(
                "integration_outcome",
                value.integration_outcome,
                ValidatedText::new,
            )?,
            acceptance: vector_field(
                "acceptance",
                value.acceptance,
                AcceptanceCriterion::try_from,
            )?,
            verifications: vector_field(
                "verifications",
                value.verifications,
                VerificationDefinition::try_from,
            )?,
            semantic_inventory: None,
            behavior_contract: Some(field(
                "behavior_contract",
                WorkPackageBehaviorContractV1::from_value(&value.behavior_contract),
            )?),
            stop_conditions: vector_field(
                "stop_conditions",
                value.stop_conditions,
                ValidatedText::new,
            )?,
        })
    }
}

impl TryFrom<WireSemanticInventoryV1> for SemanticInventoryV1 {
    type Error = ModelError;

    fn try_from(value: WireSemanticInventoryV1) -> Result<Self, Self::Error> {
        Ok(match value {
            WireSemanticInventoryV1::Applicable {
                decisions,
                interactions,
                interaction_selection_rationale,
            } => Self::Applicable {
                decisions: vector_field("decisions", decisions, SemanticDecisionV1::try_from)?,
                interactions: vector_field(
                    "interactions",
                    interactions,
                    SemanticInteractionV1::try_from,
                )?,
                interaction_selection_rationale: field(
                    "interaction_selection_rationale",
                    ValidatedText::new(interaction_selection_rationale),
                )?,
            },
            WireSemanticInventoryV1::NotApplicable {
                rationale,
                verification_witness_ids,
            } => Self::NotApplicable {
                rationale: field("rationale", ValidatedText::new(rationale))?,
                verification_witness_ids: vector_field(
                    "verification_witness_ids",
                    verification_witness_ids,
                    VerificationId::new,
                )?,
            },
        })
    }
}

impl TryFrom<WireSemanticDecisionV1> for SemanticDecisionV1 {
    type Error = ModelError;

    fn try_from(value: WireSemanticDecisionV1) -> Result<Self, Self::Error> {
        Ok(Self {
            id: field("id", SemanticDecisionId::new(value.id))?,
            statement: field("statement", ValidatedText::new(value.statement))?,
            material_effects: value.material_effects.into_iter().map(Into::into).collect(),
            partitions: vector_field(
                "partitions",
                value.partitions,
                SemanticPartitionV1::try_from,
            )?,
        })
    }
}

impl TryFrom<WireSemanticPartitionV1> for SemanticPartitionV1 {
    type Error = ModelError;

    fn try_from(value: WireSemanticPartitionV1) -> Result<Self, Self::Error> {
        Ok(Self {
            id: field("id", SemanticPartitionId::new(value.id))?,
            statement: field("statement", ValidatedText::new(value.statement))?,
            acceptance_ids: vector_field(
                "acceptance_ids",
                value.acceptance_ids,
                AcceptanceId::new,
            )?,
        })
    }
}

impl TryFrom<WireSemanticInteractionV1> for SemanticInteractionV1 {
    type Error = ModelError;

    fn try_from(value: WireSemanticInteractionV1) -> Result<Self, Self::Error> {
        Ok(Self {
            id: field("id", SemanticInteractionId::new(value.id))?,
            statement: field("statement", ValidatedText::new(value.statement))?,
            participant_partition_ids: vector_field(
                "participant_partition_ids",
                value.participant_partition_ids,
                SemanticPartitionId::new,
            )?,
            verification_ids: vector_field(
                "verification_ids",
                value.verification_ids,
                VerificationId::new,
            )?,
        })
    }
}

impl TryFrom<WireAttempt> for Attempt {
    type Error = ModelError;

    fn try_from(value: WireAttempt) -> Result<Self, Self::Error> {
        Ok(Self {
            schema_version: field(
                "schema_version",
                ModelSchemaVersion::from_wire(value.schema_version),
            )?,
            id: field("id", AttemptId::new(value.id))?,
            project_id: field("project_id", ProjectId::new(value.project_id))?,
            plan: field("plan", PlanRef::try_from(value.plan))?,
            work_package_spec: field(
                "work_package_spec",
                WorkPackageSpecRef::try_from(value.work_package_spec),
            )?,
            workspace: field("workspace", WorkspaceBinding::try_from(value.workspace))?,
            base_commit: field("base_commit", GitCommitId::new(value.base_commit))?,
            capsule_digest: field("capsule_digest", Sha256Digest::new(value.capsule_digest))?,
            allowed_paths: vector_field(
                "allowed_paths",
                value.allowed_paths,
                RepoRelativePath::new,
            )?,
            codex_task_source: optional_field(
                "codex_task_source",
                value.codex_task_source,
                SourceRef::try_from,
            )?,
            state: value.state.into(),
            checkpoint: optional_field("checkpoint", value.checkpoint, Checkpoint::try_from)?,
            implementation_commit: optional_field(
                "implementation_commit",
                value.implementation_commit,
                GitCommitId::new,
            )?,
        })
    }
}

impl TryFrom<WireFinding> for Finding {
    type Error = ModelError;

    fn try_from(value: WireFinding) -> Result<Self, Self::Error> {
        Ok(Self {
            schema_version: field(
                "schema_version",
                ModelSchemaVersion::from_wire(value.schema_version),
            )?,
            id: field("id", FindingId::new(value.id))?,
            work_package_id: field("work_package_id", WorkPackageId::new(value.work_package_id))?,
            attempt_id: optional_field("attempt_id", value.attempt_id, AttemptId::new)?,
            category: value.category.into(),
            severity: value.severity.into(),
            summary: field("summary", ValidatedText::new(value.summary))?,
            state: value.state.into(),
            disposition_note: optional_field(
                "disposition_note",
                value.disposition_note,
                ValidatedText::new,
            )?,
        })
    }
}

impl TryFrom<WireEvidence> for Evidence {
    type Error = ModelError;

    fn try_from(value: WireEvidence) -> Result<Self, Self::Error> {
        Ok(Self {
            schema_version: field(
                "schema_version",
                ModelSchemaVersion::from_wire(value.schema_version),
            )?,
            id: field("id", EvidenceId::new(value.id))?,
            work_package_id: field("work_package_id", WorkPackageId::new(value.work_package_id))?,
            verification_id: field(
                "verification_id",
                VerificationId::new(value.verification_id),
            )?,
            implementation_commit: field(
                "implementation_commit",
                GitCommitId::new(value.implementation_commit),
            )?,
            definition_digest: field(
                "definition_digest",
                Sha256Digest::new(value.definition_digest),
            )?,
            procedure_digest: field(
                "procedure_digest",
                Sha256Digest::new(value.procedure_digest),
            )?,
            input_root: field("input_root", Sha256Digest::new(value.input_root))?,
            environment_digest: field(
                "environment_digest",
                Sha256Digest::new(value.environment_digest),
            )?,
            output_digest: field("output_digest", Sha256Digest::new(value.output_digest))?,
            hermetic: value.hermetic,
            result: value.result.into(),
            observation: optional_field("observation", value.observation, ValidatedText::new)?,
        })
    }
}

impl TryFrom<WireReviewResult> for ReviewResult {
    type Error = ModelError;

    fn try_from(value: WireReviewResult) -> Result<Self, Self::Error> {
        Ok(Self {
            schema_version: field(
                "schema_version",
                ModelSchemaVersion::from_wire(value.schema_version),
            )?,
            id: field("id", ReviewId::new(value.id))?,
            subject: field("subject", ObjectRef::try_from(value.subject))?,
            candidate_digest: field(
                "candidate_digest",
                Sha256Digest::new(value.candidate_digest),
            )?,
            reviewer: field("reviewer", ActorRef::try_from(value.reviewer))?,
            verdict: value.verdict.into(),
            findings: vector_field("findings", value.findings, ReviewFinding::try_from)?,
        })
    }
}

impl TryFrom<WireAllowedActionSet> for AllowedActionSet {
    type Error = ModelError;

    fn try_from(value: WireAllowedActionSet) -> Result<Self, Self::Error> {
        Ok(Self {
            schema_version: field(
                "schema_version",
                ModelSchemaVersion::from_wire(value.schema_version),
            )?,
            actor: field("actor", ActorRef::try_from(value.actor))?,
            context_digest: field("context_digest", Sha256Digest::new(value.context_digest))?,
            actions: vector_field("actions", value.actions, AllowedAction::try_from)?,
        })
    }
}

impl TryFrom<WirePlanRef> for PlanRef {
    type Error = ModelError;

    fn try_from(value: WirePlanRef) -> Result<Self, Self::Error> {
        Ok(Self {
            plan_id: field("plan_id", PlanId::new(value.plan_id))?,
            revision: field("revision", Revision::from_wire(value.revision))?,
        })
    }
}

impl TryFrom<WireWorkPackageSpecRef> for WorkPackageSpecRef {
    type Error = ModelError;

    fn try_from(value: WireWorkPackageSpecRef) -> Result<Self, Self::Error> {
        Ok(Self {
            work_package_id: field("work_package_id", WorkPackageId::new(value.work_package_id))?,
            revision: field("revision", Revision::from_wire(value.revision))?,
        })
    }
}

impl TryFrom<WireRequirementClaim> for RequirementClaim {
    type Error = ModelError;

    fn try_from(value: WireRequirementClaim) -> Result<Self, Self::Error> {
        Ok(Self {
            id: field("id", RequirementId::new(value.id))?,
            title: field("title", ValidatedText::new(value.title))?,
            kind: value.kind.into(),
            owner_work_package_id: field(
                "owner_work_package_id",
                WorkPackageId::new(value.owner_work_package_id),
            )?,
        })
    }
}

impl TryFrom<WireMilestone> for Milestone {
    type Error = ModelError;

    fn try_from(value: WireMilestone) -> Result<Self, Self::Error> {
        Ok(Self {
            id: field("id", MilestoneId::new(value.id))?,
            title: field("title", ValidatedText::new(value.title))?,
            outcome: field("outcome", ValidatedText::new(value.outcome))?,
            exit_conditions: vector_field(
                "exit_conditions",
                value.exit_conditions,
                ValidatedText::new,
            )?,
            work_package_ids: vector_field(
                "work_package_ids",
                value.work_package_ids,
                WorkPackageId::new,
            )?,
        })
    }
}

impl TryFrom<WireDependencyEdge> for ExecutionDependency {
    type Error = ModelError;

    fn try_from(value: WireDependencyEdge) -> Result<Self, Self::Error> {
        Ok(Self {
            upstream_work_package_id: field(
                "upstream_work_package_id",
                WorkPackageId::new(value.upstream_work_package_id),
            )?,
            downstream_work_package_id: field(
                "downstream_work_package_id",
                WorkPackageId::new(value.downstream_work_package_id),
            )?,
            intent: field("intent", ValidatedText::new(value.intent))?,
        })
    }
}

impl TryFrom<WireAcceptanceCriterion> for AcceptanceCriterion {
    type Error = ModelError;

    fn try_from(value: WireAcceptanceCriterion) -> Result<Self, Self::Error> {
        Ok(Self {
            id: field("id", AcceptanceId::new(value.id))?,
            requirement_ids: vector_field(
                "requirement_ids",
                value.requirement_ids,
                RequirementId::new,
            )?,
            scenario: value.scenario.into(),
            statement: field("statement", ValidatedText::new(value.statement))?,
        })
    }
}

impl TryFrom<WireVerificationDefinition> for VerificationDefinition {
    type Error = ModelError;

    fn try_from(value: WireVerificationDefinition) -> Result<Self, Self::Error> {
        Ok(Self {
            id: field("id", VerificationId::new(value.id))?,
            acceptance_ids: vector_field(
                "acceptance_ids",
                value.acceptance_ids,
                AcceptanceId::new,
            )?,
            tier: value.tier.into(),
            procedure: field("procedure", ValidatedText::new(value.procedure))?,
        })
    }
}

impl TryFrom<WireCheckpoint> for Checkpoint {
    type Error = ModelError;

    fn try_from(value: WireCheckpoint) -> Result<Self, Self::Error> {
        Ok(Self {
            sequence: field("sequence", Revision::from_wire(value.sequence))?,
            summary: field("summary", ValidatedText::new(value.summary))?,
            commit: optional_field("commit", value.commit, GitCommitId::new)?,
        })
    }
}

impl TryFrom<WireSourceRef> for SourceRef {
    type Error = ModelError;

    fn try_from(value: WireSourceRef) -> Result<Self, Self::Error> {
        Ok(Self {
            kind: value.kind.into(),
            locator: field("locator", OpaqueLocator::new(value.locator))?,
            observed_digest: optional_field(
                "observed_digest",
                value.observed_digest,
                Sha256Digest::new,
            )?,
        })
    }
}

impl TryFrom<WireActorRef> for ActorRef {
    type Error = ModelError;

    fn try_from(value: WireActorRef) -> Result<Self, Self::Error> {
        Ok(Self {
            session_id: field("session_id", ActorId::new(value.session_id))?,
            agent_id: optional_field("agent_id", value.agent_id, ActorId::new)?,
        })
    }
}

impl TryFrom<WireWorkspaceBinding> for WorkspaceBinding {
    type Error = ModelError;

    fn try_from(value: WireWorkspaceBinding) -> Result<Self, Self::Error> {
        Ok(Self {
            project_id: field("project_id", ProjectId::new(value.project_id))?,
            canonical_root: field("canonical_root", OpaqueLocator::new(value.canonical_root))?,
            implementation_root: field(
                "implementation_root",
                OpaqueLocator::new(value.implementation_root),
            )?,
            git_common_dir: field("git_common_dir", OpaqueLocator::new(value.git_common_dir))?,
            head: field("head", GitHead::try_from(value.head))?,
            base_commit: field("base_commit", GitCommitId::new(value.base_commit))?,
        })
    }
}

impl TryFrom<WireReviewFinding> for ReviewFinding {
    type Error = ModelError;

    fn try_from(value: WireReviewFinding) -> Result<Self, Self::Error> {
        Ok(Self {
            severity: value.severity.into(),
            summary: field("summary", ValidatedText::new(value.summary))?,
        })
    }
}

impl TryFrom<WireAllowedAction> for AllowedAction {
    type Error = ModelError;

    fn try_from(value: WireAllowedAction) -> Result<Self, Self::Error> {
        Ok(Self {
            kind: value.kind.into(),
            subject: field("subject", ObjectRef::try_from(value.subject))?,
        })
    }
}

impl_from_json!(ObjectRef, WireObjectRef);
impl_from_json!(GitHead, WireGitHead);
impl_from_json!(Project, WireProject);
impl_from_json!(SurveyDraftRevision, WireSurveyDraftRevision);
impl_from_json!(PlanRevision, WirePlanRevision);
impl_from_json!(WorkPackage, WireWorkPackage);
impl_from_json!(WorkPackageSpecRevision, WireWorkPackageSpecRevision);
impl_from_json!(WorksetPolicyV1, WireWorksetPolicyV1);
impl_from_json!(SemanticInventoryV1, WireSemanticInventoryV1);
impl_from_json!(SemanticDecisionV1, WireSemanticDecisionV1);
impl_from_json!(SemanticPartitionV1, WireSemanticPartitionV1);
impl_from_json!(SemanticInteractionV1, WireSemanticInteractionV1);
impl_from_json!(Attempt, WireAttempt);
impl_from_json!(Finding, WireFinding);
impl_from_json!(Evidence, WireEvidence);
impl_from_json!(ReviewResult, WireReviewResult);
impl_from_json!(AllowedActionSet, WireAllowedActionSet);
impl_from_json!(PlanRef, WirePlanRef);
impl_from_json!(WorkPackageSpecRef, WireWorkPackageSpecRef);
impl_from_json!(RequirementClaim, WireRequirementClaim);
impl_from_json!(Milestone, WireMilestone);
impl_from_json!(ExecutionDependency, WireDependencyEdge);
impl_from_json!(AcceptanceCriterion, WireAcceptanceCriterion);
impl_from_json!(VerificationDefinition, WireVerificationDefinition);
impl_from_json!(Checkpoint, WireCheckpoint);
impl_from_json!(SourceRef, WireSourceRef);
impl_from_json!(ActorRef, WireActorRef);
impl_from_json!(WorkspaceBinding, WireWorkspaceBinding);
impl_from_json!(ReviewFinding, WireReviewFinding);
impl_from_json!(AllowedAction, WireAllowedAction);

macro_rules! impl_model_value {
    ($($kind:ty),+ $(,)?) => { $(impl crate::canonical::ModelValue for $kind {})+ };
}

impl_model_value!(
    ObjectRef,
    GitHead,
    Project,
    SurveyDraftRevision,
    PlanRevision,
    WorkPackage,
    WorkPackageSpecRevision,
    SemanticInventoryV1,
    SemanticDecisionV1,
    SemanticPartitionV1,
    SemanticInteractionV1,
    Attempt,
    Finding,
    Evidence,
    ReviewResult,
    AllowedActionSet,
    PlanRef,
    WorkPackageSpecRef,
    RequirementClaim,
    Milestone,
    ExecutionDependency,
    AcceptanceCriterion,
    VerificationDefinition,
    Checkpoint,
    SourceRef,
    ActorRef,
    WorkspaceBinding,
    ReviewFinding,
    AllowedAction,
);
