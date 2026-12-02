//! Resolve declared assessment support against the actual WP and its canonical materials.
use crate::error::AppError;
use keelume_engine::work_package_spec::live::{
    WorkPackageAssessmentSubjectV1, WorkPackageCandidateRequestV1,
};
use keelume_git::{PhysicalRoots, WorkspaceAuthority};
use keelume_model::materials::MaterialKindV1;
use keelume_model::{
    Sha256Digest, WorkPackageAssessmentMaterialV1, WorkPackageAssessmentSupportV1,
    WorkPackageAssessmentTextV1,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn invalid(detail: &str) -> AppError {
    AppError::cli("work_package_assessment_inapplicable", detail)
}

fn method_digest(method: &Value) -> Result<Sha256Digest, AppError> {
    let documents = method["documents"]
        .as_array()
        .filter(|x| !x.is_empty())
        .ok_or_else(|| invalid("the selected assessment method originals are unavailable"))?;
    if !matches!(method["status"].as_str(), Some("original" | "selected"))
        || !method["choice"].is_object()
        || !method["version"].is_string()
    {
        return Err(invalid(
            "the assessment method has no observed selection and version",
        ));
    }
    // Digest only the source selection, version and ordered original bindings. Presentation and navigation can vary by operation.
    let originals = documents
        .iter()
        .map(|d| {
            let binding = Sha256Digest::new(d["digest"].as_str().unwrap_or_default())?;
            let path = d["path"]
                .as_str()
                .ok_or_else(|| invalid("assessment method original has no source path"))?;
            Ok(json!({"path":path,"digest":binding}))
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    let input = keelume_model::canonicalize_json_value_v1(
        &json!({"algorithm":"keelume.work_package.assessment-method.v1","choice":method["choice"],"version":method["version"],"documents":originals}),
    )?;
    Ok(Sha256Digest::new(format!(
        "sha256:{:x}",
        Sha256::digest(input)
    ))?)
}

pub(crate) fn observe(
    authority: &WorkspaceAuthority,
    subject: &WorkPackageAssessmentSubjectV1,
    method: &Value,
) -> Result<Value, AppError> {
    let method_digest = method_digest(method)?;
    let binding = json!({"subject_digest":subject.digest(),"method_digest":method_digest});
    let Some(support) = subject
        .support_for_method(&method_digest)
        .map_err(invalid)?
    else {
        return Ok(
            json!({"status":"missing","subject":binding,"required_input":{
            "candidate_field":"behavior_contract.assessment_support","report":"Existing assessment author's complete create-only Report and its returned material path and content digest, declared author and original source", "disposition":"Main author's complete named disposition or the exact existing material containing it", "applicability":"For reused research, state applicability to the returned subject"},"report_entry":{"group":"materials","action":"write","required_action":"create"}}),
        );
    };
    let mut observation = read_support(authority, support)?;
    observation["subject"] = binding;
    observation["use"] = json!("declared_for_current_subject");
    Ok(observation)
}

pub(crate) fn read_recorded(
    authority: &WorkspaceAuthority,
    subject: &WorkPackageAssessmentSubjectV1,
) -> Result<Value, AppError> {
    if !subject.unchanged_formal_support() {
        return Err(invalid(
            "new or changed assessment support requires current subject, authors and source checks",
        ));
    }
    let support = subject
        .support()
        .ok_or_else(|| invalid("current candidate has no recorded support"))?;
    // Reusing the same declaration does not carry its applicability across a
    // different fixed subject. The original method stays with the declaration.
    subject
        .support_for_method(&support.report.method_digest)
        .map_err(invalid)?;
    let mut original = read_support(authority, support)?;
    original["use"] = json!("unchanged_formal_support");
    Ok(original)
}

fn read_selected_report(
    roots: &PhysicalRoots,
    report: &keelume_model::WorkPackageAssessmentReportV1,
) -> Result<Value, AppError> {
    let bytes = read_material(roots, &report.material, true)?;
    let mut row = json!({"author_reference":report.author_reference,"source":report.source,"material":report.material});
    if report
        .material
        .path
        .as_str()
        .starts_with(&format!("{RESULT_ROOT}/"))
    {
        let published = published_report(roots, &report.material.path, &bytes)?;
        if published["reference"] != json!(report) {
            return Err(invalid(
                "the selected Report differs from its published declaration",
            ));
        }
        row["text"] = published["text"].clone();
        row["original"] = published["original"].clone();
        row["origin"] = published["origin"].clone();
        row["decision"] = published["decision"].clone();
        row["method"] = published["method"].clone();
    } else {
        row["text"] = json!(bytes);
    }
    Ok(row)
}

pub(crate) fn read_support(
    authority: &WorkspaceAuthority,
    support: &WorkPackageAssessmentSupportV1,
) -> Result<Value, AppError> {
    let roots = material_roots(authority)?;
    let mut seen = std::collections::BTreeSet::new();
    let mut assessments = Vec::new();
    for report in support.reports() {
        if !seen.insert(&report.material.path) {
            return Err(invalid("a selected Report occurs twice"));
        }
        assessments.push(read_selected_report(&roots, report)?);
    }
    let disposition = match &support.disposition.content {
        WorkPackageAssessmentTextV1::Inline { original_text } => original_text.clone(),
        WorkPackageAssessmentTextV1::Material { material } => {
            if seen.contains(&material.path)
                || assessments
                    .iter()
                    .any(|a| a.pointer("/original/path") == Some(&json!(&material.path)))
            {
                return Err(invalid(
                    "the independent Report cannot serve as the main author's own disposition",
                ));
            }
            read_material(&roots, material, false)?
        }
    };
    let mut rows = assessments.into_iter();
    let mut observation = json!({"status":"available","assessment":rows.next(),"disposition":{"author_reference":support.disposition.author_reference,"text":disposition},"applicability":support.applicability,"identity_basis":"declared"});
    if !support.additional_reports.is_empty() {
        observation["additional_assessments"] = json!(rows.collect::<Vec<_>>());
    }
    Ok(observation)
}

fn material_roots(authority: &WorkspaceAuthority) -> Result<PhysicalRoots, AppError> {
    let roots =
        PhysicalRoots::observe(authority.canonical_root(), authority.implementation_root())?;
    if roots.canonical_root_identity() != authority.canonical_root_identity()
        || roots.implementation_root_identity() != authority.implementation_root_identity()
        || roots.repository() != authority.repository()
    {
        return Err(invalid(
            "the selected material root differs from the checked WorkPackage root",
        ));
    }
    Ok(roots)
}

fn read_material(
    roots: &PhysicalRoots,
    material: &WorkPackageAssessmentMaterialV1,
    report: bool,
) -> Result<String, AppError> {
    let (kind, _, text) = crate::materials::text::read_text_in_roots(
        roots,
        &material.path,
        Some(&material.content_sha256),
    )?;
    if (report && kind != MaterialKindV1::Report)
        || (!report && !matches!(kind, MaterialKindV1::Work | MaterialKindV1::Report))
    {
        return Err(invalid(
            "assessment must select a Report; referenced disposition must select a Work or Report original",
        ));
    }
    if text.trim().is_empty() {
        return Err(invalid("assessment or disposition original is empty"));
    }
    Ok(text)
}

pub(crate) fn require_current_assessment(
    authority: &WorkspaceAuthority,
    request: &WorkPackageCandidateRequestV1,
    subject: &WorkPackageAssessmentSubjectV1,
) -> Result<(), AppError> {
    if request.assessment_method().is_some() || request.assessment_invocation().is_some() {
        return Err(invalid(
            "the selected assessment invocation or method is retired",
        ));
    }
    if subject.unchanged_formal_support() {
        read_recorded(authority, subject)?;
    } else if subject.has_support() {
        // A new declaration is meaningful only for its actual subject, author,
        // Report and method. Read the Project's pinned original without launching work.
        let (_, preferences) = crate::project_preferences::work_package_preferences(authority);
        let preferences = preferences?;
        let method = preferences.assessment_method.as_ref().ok_or_else(|| {
            invalid("a new declaration requires its Project's fixed method original")
        })?;
        let observed = crate::assessment_method::method_report(method, "project");
        observe(authority, subject, &observed)?;
    }
    Ok(())
}

const RESULT_ROOT: &str = ".keelume/materials/reports/wp-assessments";

fn result_hash(bytes: &[u8]) -> Result<Sha256Digest, AppError> {
    Ok(Sha256Digest::new(format!(
        "sha256:{:x}",
        Sha256::digest(bytes)
    ))?)
}

fn result_directory(subject: &Sha256Digest) -> String {
    format!(
        "{RESULT_ROOT}/{}",
        subject.as_str().trim_start_matches("sha256:")
    )
}
fn published_path(subject: &Sha256Digest, content: &Sha256Digest) -> String {
    format!(
        "{}/{}.md",
        result_directory(subject),
        content.as_str().trim_start_matches("sha256:")
    )
}

fn shareable_declaration(named: &keelume_model::AssessmentDeclarationV1) -> Value {
    json!({"decided_by":named.decided_by,"source_locator":named.source_locator,"original_text":named.original_text})
}

fn portable_decision(decision: &Value) -> Value {
    let mut result = decision.clone();
    result["scope"] = json!({"project_id":decision["scope"]["project_id"],"generation_id":decision["scope"]["generation_id"]});
    result
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectReport {
    schema_version: u64,
    decision: Value,
    method_digest: String,
    method_version: String,
    material: WorkPackageAssessmentMaterialV1,
    applicability: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_notice: Option<crate::materials::project_work::DecisionNotice>,
}
impl ProjectReport {
    fn reading(
        &self,
        roots: &PhysicalRoots,
        path: &keelume_model::RepoRelativePath,
        content: &Sha256Digest,
    ) -> Result<Value, AppError> {
        let method = Sha256Digest::new(&self.method_digest)?;
        let subject =
            Sha256Digest::new(self.decision["subject_digest"].as_str().unwrap_or_default())?;
        if path.as_str() != published_path(&subject, content)
            || self.decision != portable_decision(&self.decision)
            || self
                .material
                .path
                .as_str()
                .starts_with(&format!("{RESULT_ROOT}/"))
        {
            return Err(invalid(
                "the published Project Report has a different decision, address or material",
            ));
        }
        let named = keelume_model::AssessmentDeclarationV1::from_value(&self.applicability)?;
        let text = read_material(roots, &self.material, true)?;
        let mut row = json!({"reference":{"material":{"path":path,"content_sha256":content},"author_reference":named.decided_by,"source":self.material.path,
            "subject_digest":subject,"method_digest":method},"decision":self.decision,"method":{"digest":method,"version":self.method_version},
            "origin":{"kind":"project_report_applicability","declaration":shareable_declaration(&named)},"original":self.material,"text":text});
        if let Some(notice) = &self.source_notice {
            row["origin"]["source_notice"] = json!(notice);
        }
        Ok(row)
    }
}
// Only this projection is written to the shared material. The full return
// and its checked host evidence stay with the publishing installation.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum PublicOrigin {
    Commissioned {
        source_digest: String,
    },
    ExternalAuthorApplicability {
        declaration: Value,
        source_digest: String,
    },
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum PublicOriginal {
    Inline {
        original_text: String,
    },
    Material {
        material: WorkPackageAssessmentMaterialV1,
    },
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum PublicMethodSource {
    Git {
        commit: String,
        documents: Vec<WorkPackageAssessmentMaterialV1>,
    },
    Installed {
        binary_digest: String,
        method_digest: String,
        operations_digest: String,
    },
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicAssessment {
    schema_version: u64,
    method_source: PublicMethodSource,
    decision: Value,
    method_digest: String,
    method_version: String,
    author_reference: String,
    source: String,
    origin: PublicOrigin,
    original: PublicOriginal,
}

impl PublicAssessment {
    fn reading(
        &self,
        roots: &PhysicalRoots,
        path: &keelume_model::RepoRelativePath,
        content: &Sha256Digest,
    ) -> Result<Value, AppError> {
        let subject =
            Sha256Digest::new(self.decision["subject_digest"].as_str().unwrap_or_default())?;
        if path.as_str() != published_path(&subject, content)
            || self.decision != portable_decision(&self.decision)
        {
            return Err(invalid(
                "the published Assessment differs from its decision or content address",
            ));
        }
        Sha256Digest::new(&self.method_digest)?;
        keelume_model::DeclaredRef::new(&self.author_reference)?;
        keelume_model::OpaqueLocator::new(&self.source)?;
        let (text, original) = match &self.original {
            PublicOriginal::Inline { original_text }
                if !original_text.trim().is_empty() && !original_text.contains('\0') =>
            {
                (original_text.clone(), Value::Null)
            }
            PublicOriginal::Material { material }
                if !material
                    .path
                    .as_str()
                    .starts_with(&format!("{RESULT_ROOT}/")) =>
            {
                (read_material(roots, material, true)?, json!(material))
            }
            _ => return Err(invalid("select the original researcher's complete Report")),
        };
        match &self.origin {
            PublicOrigin::Commissioned { source_digest } => {
                Sha256Digest::new(source_digest)?;
                let public_source = original["path"].as_str().unwrap_or(source_digest.as_str());
                if self.source != public_source {
                    return Err(invalid(
                        "the commissioned Assessment names another public source",
                    ));
                }
            }
            PublicOrigin::ExternalAuthorApplicability {
                declaration,
                source_digest,
            } => {
                Sha256Digest::new(source_digest)?;
                let named =
                    keelume_model::AssessmentDeclarationV1::from_value(&json!(declaration))?;
                if named.decided_by.as_str() != self.author_reference
                    || shareable_declaration(&named) != *declaration
                {
                    return Err(invalid(
                        "select the researcher’s shareable declaration of applicability",
                    ));
                }
            }
        }
        Ok(
            json!({"reference":{"material":{"path":path,"content_sha256":content},"author_reference":self.author_reference,
            "source":self.source,"subject_digest":subject,"method_digest":self.method_digest},"decision":self.decision,
            "method":{"digest":self.method_digest,"version":self.method_version,"source":self.method_source},"origin":self.origin,"original":original,"text":text}),
        )
    }
}
fn published_report(
    roots: &PhysicalRoots,
    path: &keelume_model::RepoRelativePath,
    bytes: &str,
) -> Result<Value, AppError> {
    let raw = keelume_model::canonical::parse_json_strict(bytes.as_bytes())?;
    if raw["schema_version"] == 2 {
        let record: ProjectReport =
            serde_json::from_value(raw).map_err(|e| invalid(&e.to_string()))?;
        return record.reading(roots, path, &result_hash(bytes.as_bytes())?);
    }
    if raw["schema_version"] != 1 || raw.get("method").is_some() {
        return Err(invalid(
            "unsupported Assessment format; return to the original installation for an in-flight result or publish through the current decision opening",
        ));
    }
    let record: PublicAssessment =
        serde_json::from_value(raw).map_err(|e| invalid(&e.to_string()))?;
    record.reading(roots, path, &result_hash(bytes.as_bytes())?)
}
