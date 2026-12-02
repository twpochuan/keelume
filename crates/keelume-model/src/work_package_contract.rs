//! New live WorkPackage declaration values. Engine owns completeness and admission.

use serde::Serialize;
use serde_json::{Map, Value};

use crate::{
    AcceptanceId, ErrorCode, JsonPointer, ModelError, ModelSchemaVersion, SemanticDecisionId,
    SemanticInteractionId, SemanticPartitionId, Sha256Digest, ValidatedText, VerificationId,
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageBehaviorContractV1 {
    pub version: ModelSchemaVersion,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assessment_support: Option<Box<WorkPackageAssessmentSupportV1>>,
    pub scenarios: Vec<WorkPackageBehaviorScenarioV1>,
    pub sources: Vec<WorkPackageBehaviorSourceV1>,
    pub decisions: WorkPackageBehaviorDecisionsV1,
    pub interactions: WorkPackageBehaviorInteractionsV1,
    pub external_bases: Vec<WorkPackageExternalBasisV1>,
    pub existing_behavior_bases: Vec<WorkPackageExistingBehaviorBasisV1>,
    pub method_limits: Vec<WorkPackageMethodLimitV1>,
    pub unfinished_capabilities: Vec<WorkPackageUnfinishedCapabilityV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageBehaviorScenarioV1 {
    pub id: ValidatedText,
    pub preconditions: Vec<ValidatedText>,
    pub action: ValidatedText,
    pub outcome: ValidatedText,
    pub basis: Vec<WorkPackageBehaviorBasisRefV1>,
    pub acceptance_ids: Vec<AcceptanceId>,
    pub verification_ids: Vec<VerificationId>,
    pub effects: Vec<WorkPackageBehaviorEffectV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkPackageBehaviorBasisRefV1 {
    PlanSource { source_id: Sha256Digest },
    External { basis_id: ValidatedText },
    ExistingBehavior { basis_id: ValidatedText },
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkPackageBehaviorEffectV1 {
    Identity,
    Authority,
    Gate,
    Receipt,
    Mutation,
    Delete,
    ExternalInterface,
    SecurityIntegrity,
    History,
    Migration,
    Packaging,
    Runtime,
    Error,
    Eligibility,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageBehaviorSourceV1 {
    pub source_id: Sha256Digest,
    pub applicability: WorkPackageSourceApplicabilityV1,
}

/// A declaration of non-applicability is not permission to drop an obligation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageNonApplicabilityV1 {
    pub rationale: ValidatedText,
    pub basis: Vec<WorkPackageBehaviorBasisRefV1>,
    pub witness_scenario_ids: Vec<ValidatedText>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkPackageSourceApplicabilityV1 {
    Applicable {
        scenario_ids: Vec<ValidatedText>,
    },
    NotApplicable {
        justification: WorkPackageNonApplicabilityV1,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkPackageBehaviorDecisionsV1 {
    Applicable {
        decisions: Vec<WorkPackageBehaviorDecisionV1>,
    },
    NotApplicable {
        justification: WorkPackageNonApplicabilityV1,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageBehaviorDecisionV1 {
    pub id: SemanticDecisionId,
    pub statement: ValidatedText,
    pub partitions: Vec<WorkPackageBehaviorPartitionV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageBehaviorPartitionV1 {
    pub id: SemanticPartitionId,
    pub statement: ValidatedText,
    pub scenario_ids: Vec<ValidatedText>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkPackageBehaviorInteractionsV1 {
    Applicable {
        interactions: Vec<WorkPackageBehaviorInteractionV1>,
        selection_rationale: ValidatedText,
    },
    NotApplicable {
        justification: WorkPackageNonApplicabilityV1,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageBehaviorInteractionV1 {
    pub id: SemanticInteractionId,
    pub statement: ValidatedText,
    pub participant_partition_ids: Vec<SemanticPartitionId>,
    pub scenario_ids: Vec<ValidatedText>,
    pub verification_ids: Vec<VerificationId>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageExternalBasisV1 {
    pub id: ValidatedText,
    pub url: ValidatedText,
    pub observed_on: ValidatedText,
    pub applicable_version: ValidatedText,
    pub excerpt: String,
    pub excerpt_digest: Sha256Digest,
    pub full_document_digest: Option<Sha256Digest>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageExistingBehaviorBasisV1 {
    pub id: ValidatedText,
    pub source_reference: ValidatedText,
    pub statement: ValidatedText,
    pub original_text: String,
    pub original_digest: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageMethodLimitV1 {
    pub out_of_scope: ValidatedText,
    pub basis: Vec<WorkPackageBehaviorBasisRefV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageUnfinishedCapabilityV1 {
    pub statement: ValidatedText,
    pub source_ids: Vec<Sha256Digest>,
    pub stop_conditions: Vec<ValidatedText>,
    pub acceptance_ids: Vec<AcceptanceId>,
}

impl WorkPackageBehaviorContractV1 {
    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, ModelError> {
        Self::from_value(&crate::canonical::parse_json_strict(bytes)?)
    }

    pub(crate) fn from_value(value: &Value) -> Result<Self, ModelError> {
        let mut keys = vec![
            "version",
            "scenarios",
            "sources",
            "decisions",
            "interactions",
            "external_bases",
            "existing_behavior_bases",
            "method_limits",
            "unfinished_capabilities",
        ];
        if value.get("assessment_support").is_some() {
            keys.push("assessment_support");
        }
        let object = exact_object(value, &keys)?;
        Ok(Self {
            assessment_support: object
                .get("assessment_support")
                .map(assessment_support)
                .transpose()?
                .map(Box::new),
            version: field(object, "version", |v| {
                ModelSchemaVersion::from_wire(v.clone())
            })?,
            scenarios: field(object, "scenarios", |v| list(v, scenario))?,
            sources: field(object, "sources", |v| list(v, source))?,
            decisions: field(object, "decisions", decisions)?,
            interactions: field(object, "interactions", interactions)?,
            external_bases: field(object, "external_bases", |v| list(v, external_basis))?,
            existing_behavior_bases: field(object, "existing_behavior_bases", |v| {
                list(v, existing_basis)
            })?,
            method_limits: field(object, "method_limits", |v| list(v, method_limit))?,
            unfinished_capabilities: field(object, "unfinished_capabilities", |v| {
                list(v, unfinished)
            })?,
        })
    }
}

/// Exact material bytes are resolved by the materials owner on the established Project root.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
#[serde(try_from = "Value")]
pub struct WorkPackageAssessmentMaterialV1 {
    pub path: crate::RepoRelativePath,
    pub content_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageAssessmentReportV1 {
    pub material: WorkPackageAssessmentMaterialV1,
    pub author_reference: crate::DeclaredRef,
    pub source: ValidatedText,
    pub subject_digest: Sha256Digest,
    pub method_digest: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkPackageAssessmentTextV1 {
    Inline {
        original_text: String,
    },
    Material {
        material: WorkPackageAssessmentMaterialV1,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageAssessmentDispositionV1 {
    pub author_reference: crate::DeclaredRef,
    pub content: WorkPackageAssessmentTextV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageAssessmentApplicabilityV1 {
    pub subject_digest: Sha256Digest,
    pub statement: ValidatedText,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageAssessmentSupportV1 {
    pub schema_version: ModelSchemaVersion,
    pub report: WorkPackageAssessmentReportV1,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub additional_reports: Vec<WorkPackageAssessmentReportV1>,
    pub disposition: WorkPackageAssessmentDispositionV1,
    pub applicability: Option<WorkPackageAssessmentApplicabilityV1>,
}

fn assessment_material(value: &Value) -> Result<WorkPackageAssessmentMaterialV1, ModelError> {
    let row = exact_object(value, &["path", "content_sha256"])?;
    Ok(WorkPackageAssessmentMaterialV1 {
        path: field(row, "path", |v| crate::RepoRelativePath::new(string(v)?))?,
        content_sha256: field(row, "content_sha256", digest)?,
    })
}

impl TryFrom<Value> for WorkPackageAssessmentMaterialV1 {
    type Error = ModelError;
    fn try_from(value: Value) -> Result<Self, Self::Error> {
        assessment_material(&value)
    }
}

impl WorkPackageAssessmentSupportV1 {
    pub fn reports(&self) -> impl Iterator<Item = &WorkPackageAssessmentReportV1> {
        std::iter::once(&self.report).chain(&self.additional_reports)
    }
}

fn assessment_report(value: &Value) -> Result<WorkPackageAssessmentReportV1, ModelError> {
    let report = exact_object(
        value,
        &[
            "material",
            "author_reference",
            "source",
            "subject_digest",
            "method_digest",
        ],
    )?;
    Ok(WorkPackageAssessmentReportV1 {
        material: field(report, "material", assessment_material)?,
        author_reference: field(report, "author_reference", |v| {
            crate::DeclaredRef::new(string(v)?)
        })?,
        source: field(report, "source", text)?,
        subject_digest: field(report, "subject_digest", digest)?,
        method_digest: field(report, "method_digest", digest)?,
    })
}

fn assessment_support(value: &Value) -> Result<WorkPackageAssessmentSupportV1, ModelError> {
    let mut keys = vec!["schema_version", "report", "disposition", "applicability"];
    if value.get("additional_reports").is_some() {
        keys.push("additional_reports");
    }
    let record = exact_object(value, &keys)?;
    let disposition = exact_object(&record["disposition"], &["author_reference", "content"])?;
    let content = &disposition["content"];
    let content = match tag(content)? {
        "inline" => {
            let row = exact_object(content, &["kind", "original_text"])?;
            let original = string(&row["original_text"])?;
            if original.trim().is_empty() || original.contains('\0') {
                return Err(shape(
                    "disposition must be nonblank, NUL-free complete text",
                ));
            }
            WorkPackageAssessmentTextV1::Inline {
                original_text: original.to_owned(),
            }
        }
        "material" => {
            let row = exact_object(content, &["kind", "material"])?;
            WorkPackageAssessmentTextV1::Material {
                material: assessment_material(&row["material"])?,
            }
        }
        _ => return Err(shape("unsupported assessment disposition kind")),
    };
    Ok(WorkPackageAssessmentSupportV1 {
        schema_version: ModelSchemaVersion::from_wire(record["schema_version"].clone())?,
        report: assessment_report(&record["report"])?,
        additional_reports: record
            .get("additional_reports")
            .map(|rows| list(rows, assessment_report))
            .transpose()?
            .unwrap_or_default(),
        disposition: WorkPackageAssessmentDispositionV1 {
            author_reference: field(disposition, "author_reference", |v| {
                crate::DeclaredRef::new(string(v)?)
            })?,
            content,
        },
        applicability: if record["applicability"].is_null() {
            None
        } else {
            let row = exact_object(&record["applicability"], &["subject_digest", "statement"])?;
            Some(WorkPackageAssessmentApplicabilityV1 {
                subject_digest: field(row, "subject_digest", digest)?,
                statement: field(row, "statement", text)?,
            })
        },
    })
}

impl crate::canonical::ModelValue for WorkPackageBehaviorContractV1 {}

fn scenario(value: &Value) -> Result<WorkPackageBehaviorScenarioV1, ModelError> {
    let object = exact_object(
        value,
        &[
            "id",
            "preconditions",
            "action",
            "outcome",
            "basis",
            "acceptance_ids",
            "verification_ids",
            "effects",
        ],
    )?;
    Ok(WorkPackageBehaviorScenarioV1 {
        id: field(object, "id", text)?,
        preconditions: field(object, "preconditions", |v| list(v, text))?,
        action: field(object, "action", text)?,
        outcome: field(object, "outcome", text)?,
        basis: field(object, "basis", |v| list(v, basis_ref))?,
        acceptance_ids: field(object, "acceptance_ids", |v| list(v, acceptance_id))?,
        verification_ids: field(object, "verification_ids", |v| list(v, verification_id))?,
        effects: field(object, "effects", |v| list(v, effect))?,
    })
}

fn basis_ref(value: &Value) -> Result<WorkPackageBehaviorBasisRefV1, ModelError> {
    Ok(match tag(value)? {
        "plan_source" => {
            let object = exact_object(value, &["kind", "source_id"])?;
            WorkPackageBehaviorBasisRefV1::PlanSource {
                source_id: field(object, "source_id", digest)?,
            }
        }
        "external" => {
            let object = exact_object(value, &["kind", "basis_id"])?;
            WorkPackageBehaviorBasisRefV1::External {
                basis_id: field(object, "basis_id", text)?,
            }
        }
        "existing_behavior" => {
            let object = exact_object(value, &["kind", "basis_id"])?;
            WorkPackageBehaviorBasisRefV1::ExistingBehavior {
                basis_id: field(object, "basis_id", text)?,
            }
        }
        _ => return Err(unknown_tag()),
    })
}

fn effect(value: &Value) -> Result<WorkPackageBehaviorEffectV1, ModelError> {
    use WorkPackageBehaviorEffectV1 as Effect;
    Ok(match string(value)? {
        "identity" => Effect::Identity,
        "authority" => Effect::Authority,
        "gate" => Effect::Gate,
        "receipt" => Effect::Receipt,
        "mutation" => Effect::Mutation,
        "delete" => Effect::Delete,
        "external_interface" => Effect::ExternalInterface,
        "security_integrity" => Effect::SecurityIntegrity,
        "history" => Effect::History,
        "migration" => Effect::Migration,
        "packaging" => Effect::Packaging,
        "runtime" => Effect::Runtime,
        "error" => Effect::Error,
        "eligibility" => Effect::Eligibility,
        _ => return Err(shape("unknown WorkPackage behavior effect")),
    })
}

fn source(value: &Value) -> Result<WorkPackageBehaviorSourceV1, ModelError> {
    let object = exact_object(value, &["source_id", "applicability"])?;
    Ok(WorkPackageBehaviorSourceV1 {
        source_id: field(object, "source_id", digest)?,
        applicability: field(object, "applicability", applicability)?,
    })
}

fn non_applicability(value: &Value) -> Result<WorkPackageNonApplicabilityV1, ModelError> {
    let object = exact_object(value, &["rationale", "basis", "witness_scenario_ids"])?;
    Ok(WorkPackageNonApplicabilityV1 {
        rationale: field(object, "rationale", text)?,
        basis: field(object, "basis", |v| list(v, basis_ref))?,
        witness_scenario_ids: field(object, "witness_scenario_ids", |v| list(v, text))?,
    })
}

fn justification(value: &Value) -> Result<WorkPackageNonApplicabilityV1, ModelError> {
    let object = exact_object(value, &["kind", "justification"])?;
    field(object, "justification", non_applicability)
}

fn applicability(value: &Value) -> Result<WorkPackageSourceApplicabilityV1, ModelError> {
    Ok(match tag(value)? {
        "applicable" => {
            let object = exact_object(value, &["kind", "scenario_ids"])?;
            WorkPackageSourceApplicabilityV1::Applicable {
                scenario_ids: field(object, "scenario_ids", |v| list(v, text))?,
            }
        }
        "not_applicable" => WorkPackageSourceApplicabilityV1::NotApplicable {
            justification: justification(value)?,
        },
        _ => return Err(unknown_tag()),
    })
}

fn decisions(value: &Value) -> Result<WorkPackageBehaviorDecisionsV1, ModelError> {
    Ok(match tag(value)? {
        "applicable" => {
            let object = exact_object(value, &["kind", "decisions"])?;
            WorkPackageBehaviorDecisionsV1::Applicable {
                decisions: field(object, "decisions", |v| list(v, decision))?,
            }
        }
        "not_applicable" => WorkPackageBehaviorDecisionsV1::NotApplicable {
            justification: justification(value)?,
        },
        _ => return Err(unknown_tag()),
    })
}

fn decision(value: &Value) -> Result<WorkPackageBehaviorDecisionV1, ModelError> {
    let object = exact_object(value, &["id", "statement", "partitions"])?;
    Ok(WorkPackageBehaviorDecisionV1 {
        id: field(object, "id", |v| SemanticDecisionId::new(string(v)?))?,
        statement: field(object, "statement", text)?,
        partitions: field(object, "partitions", |v| list(v, partition))?,
    })
}

fn partition(value: &Value) -> Result<WorkPackageBehaviorPartitionV1, ModelError> {
    let object = exact_object(value, &["id", "statement", "scenario_ids"])?;
    Ok(WorkPackageBehaviorPartitionV1 {
        id: field(object, "id", partition_id)?,
        statement: field(object, "statement", text)?,
        scenario_ids: field(object, "scenario_ids", |v| list(v, text))?,
    })
}

fn interactions(value: &Value) -> Result<WorkPackageBehaviorInteractionsV1, ModelError> {
    Ok(match tag(value)? {
        "applicable" => {
            let object = exact_object(value, &["kind", "interactions", "selection_rationale"])?;
            WorkPackageBehaviorInteractionsV1::Applicable {
                interactions: field(object, "interactions", |v| list(v, interaction))?,
                selection_rationale: field(object, "selection_rationale", text)?,
            }
        }
        "not_applicable" => WorkPackageBehaviorInteractionsV1::NotApplicable {
            justification: justification(value)?,
        },
        _ => return Err(unknown_tag()),
    })
}

fn interaction(value: &Value) -> Result<WorkPackageBehaviorInteractionV1, ModelError> {
    let object = exact_object(
        value,
        &[
            "id",
            "statement",
            "participant_partition_ids",
            "scenario_ids",
            "verification_ids",
        ],
    )?;
    Ok(WorkPackageBehaviorInteractionV1 {
        id: field(object, "id", |v| SemanticInteractionId::new(string(v)?))?,
        statement: field(object, "statement", text)?,
        participant_partition_ids: field(object, "participant_partition_ids", |v| {
            list(v, partition_id)
        })?,
        scenario_ids: field(object, "scenario_ids", |v| list(v, text))?,
        verification_ids: field(object, "verification_ids", |v| list(v, verification_id))?,
    })
}

fn external_basis(value: &Value) -> Result<WorkPackageExternalBasisV1, ModelError> {
    let object = exact_object(
        value,
        &[
            "id",
            "url",
            "observed_on",
            "applicable_version",
            "excerpt",
            "excerpt_digest",
            "full_document_digest",
        ],
    )?;
    Ok(WorkPackageExternalBasisV1 {
        id: field(object, "id", text)?,
        url: field(object, "url", text)?,
        observed_on: field(object, "observed_on", text)?,
        applicable_version: field(object, "applicable_version", text)?,
        excerpt: field(object, "excerpt", |v| Ok(string(v)?.to_owned()))?,
        excerpt_digest: field(object, "excerpt_digest", digest)?,
        full_document_digest: field(object, "full_document_digest", |v| {
            if v.is_null() {
                Ok(None)
            } else {
                digest(v).map(Some)
            }
        })?,
    })
}

fn existing_basis(value: &Value) -> Result<WorkPackageExistingBehaviorBasisV1, ModelError> {
    let object = exact_object(
        value,
        &[
            "id",
            "source_reference",
            "statement",
            "original_text",
            "original_digest",
        ],
    )?;
    Ok(WorkPackageExistingBehaviorBasisV1 {
        id: field(object, "id", text)?,
        source_reference: field(object, "source_reference", text)?,
        statement: field(object, "statement", text)?,
        original_text: field(object, "original_text", |v| Ok(string(v)?.to_owned()))?,
        original_digest: field(object, "original_digest", digest)?,
    })
}

fn method_limit(value: &Value) -> Result<WorkPackageMethodLimitV1, ModelError> {
    let object = exact_object(value, &["out_of_scope", "basis"])?;
    Ok(WorkPackageMethodLimitV1 {
        out_of_scope: field(object, "out_of_scope", text)?,
        basis: field(object, "basis", |v| list(v, basis_ref))?,
    })
}

fn unfinished(value: &Value) -> Result<WorkPackageUnfinishedCapabilityV1, ModelError> {
    let object = exact_object(
        value,
        &[
            "statement",
            "source_ids",
            "stop_conditions",
            "acceptance_ids",
        ],
    )?;
    Ok(WorkPackageUnfinishedCapabilityV1 {
        statement: field(object, "statement", text)?,
        source_ids: field(object, "source_ids", |v| list(v, digest))?,
        stop_conditions: field(object, "stop_conditions", |v| list(v, text))?,
        acceptance_ids: field(object, "acceptance_ids", |v| list(v, acceptance_id))?,
    })
}

// These helpers are local wire-shape decoding, not a domain validation registry.
fn exact_object<'a>(
    value: &'a Value,
    fields: &[&str],
) -> Result<&'a Map<String, Value>, ModelError> {
    let object = value.as_object().ok_or_else(|| shape("expected object"))?;
    for name in object.keys() {
        if !fields.contains(&name.as_str()) {
            return Err(shape("unknown field").prefix(JsonPointer::field(name)));
        }
    }
    for name in fields {
        if !object.contains_key(*name) {
            return Err(shape("missing required field").prefix(JsonPointer::field(name)));
        }
    }
    Ok(object)
}

fn field<T>(
    object: &Map<String, Value>,
    name: &str,
    decode: impl FnOnce(&Value) -> Result<T, ModelError>,
) -> Result<T, ModelError> {
    decode(&object[name]).map_err(|error| error.prefix(JsonPointer::field(name)))
}

fn list<T>(
    value: &Value,
    mut decode: impl FnMut(&Value) -> Result<T, ModelError>,
) -> Result<Vec<T>, ModelError> {
    value
        .as_array()
        .ok_or_else(|| shape("expected array"))?
        .iter()
        .enumerate()
        .map(|(index, value)| {
            decode(value).map_err(|error| error.prefix(JsonPointer::index(index)))
        })
        .collect()
}

fn string(value: &Value) -> Result<&str, ModelError> {
    value.as_str().ok_or_else(|| shape("expected string"))
}

fn text(value: &Value) -> Result<ValidatedText, ModelError> {
    ValidatedText::new(string(value)?)
}
fn digest(value: &Value) -> Result<Sha256Digest, ModelError> {
    Sha256Digest::new(string(value)?)
}
fn acceptance_id(value: &Value) -> Result<AcceptanceId, ModelError> {
    AcceptanceId::new(string(value)?)
}
fn verification_id(value: &Value) -> Result<VerificationId, ModelError> {
    VerificationId::new(string(value)?)
}
fn partition_id(value: &Value) -> Result<SemanticPartitionId, ModelError> {
    SemanticPartitionId::new(string(value)?)
}

fn tag(value: &Value) -> Result<&str, ModelError> {
    value
        .get("kind")
        .ok_or_else(|| shape("missing required tag"))
        .and_then(string)
        .map_err(|error| error.prefix(JsonPointer::field("kind")))
}

fn unknown_tag() -> ModelError {
    shape("unknown WorkPackage behavior tag").prefix(JsonPointer::field("kind"))
}
fn shape(detail: &str) -> ModelError {
    ModelError::new(ErrorCode::InvalidWireShape, detail)
}
