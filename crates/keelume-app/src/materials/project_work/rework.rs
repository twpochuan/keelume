//! Render a local Work, selected Report or disposition from acquired material originals.
use crate::{AppOutput, OpenRequest, error::AppError};
use keelume_model::{NG_PROTOCOL, canonical::parse_json_strict};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Selection {
    protocol: String,
    schema_version: u64,
    pub(crate) signal_id: String,
    pub(crate) candidate_commit: String,
    pub(crate) report: Option<ReportChange>,
    pub(crate) disposition: Option<Disposition>,
}

impl Selection {
    pub(crate) fn decode(raw: serde_json::Value) -> Result<Self, AppError> {
        let request: Self = serde_json::from_value(raw).map_err(super::invalid_shape)?;
        if request.protocol != NG_PROTOCOL
            || request.schema_version != 2
            || (request.report.is_some() && request.disposition.is_some())
        {
            return Err(super::invalid(
                "select one local Work, Report or disposition with schema 2",
            ));
        }
        Ok(request)
    }
}

pub(crate) fn render_work(
    project: &keelume_model::ProjectId,
    signal: &serde_json::Value,
) -> Result<AppOutput, AppError> {
    let (reason, attribution) = if signal["kind"] == "workset_boundary_recurrence" {
        (
            "Two distinct Attempt preparations encountered the same verified runner output at the Git workset boundary.",
            json!({"producer":"managed-architecture-driver","limit":"The observed link and the producer's recorded build select the same physical driver in both refused operations. The build original records the driver compilation."}),
        )
    } else {
        (
            "The same candidate and full verification inputs were requested again.",
            json!({"producer":"managed-node-runner/1","limit":"The runner observed the selected local verification and its repeat."}),
        )
    };
    let work = json!({
        "kind":"local_rework","project_id":project,"generation_id":signal["generation_id"],
        "candidate_commit":signal["candidate_commit"],"reason":reason,
        "source":signal,
        "attribution":attribution,
        "decision":{"state":"pending","question":signal["decision"]},
        "evidence_limits":signal["evidence_limits"]
    });
    let content = serde_json::to_string_pretty(&work).map_err(super::invalid_shape)?;
    Ok(AppOutput::new(json!({
        "protocol":NG_PROTOCOL,"schema_version":2,"kind":"prepared_local_work",
        "work":work,"material":{"path":signal["work_path"],"text":content,
            "content_sha256":crate::materials::text::digest(content.as_bytes())},
        "write_authorized":false,"executed":false,"canonical_receipt":false
    })))
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ReportChange {
    Select {
        read: serde_json::Value,
        author: String,
        purpose: String,
        applicability: String,
    },
    Import {
        selection: serde_json::Value,
        read: serde_json::Value,
    },
}

pub(crate) fn report(
    open: &OpenRequest,
    signal: &serde_json::Value,
    change: ReportChange,
    original: &serde_json::Value,
) -> Result<AppOutput, AppError> {
    use keelume_model::canonical::canonicalize_json_value_v1;
    let (read, author, purpose, applicability, held) = match change {
        ReportChange::Select {
            read,
            author,
            purpose,
            applicability,
        } => (read, author, purpose, applicability, None),
        ReportChange::Import { selection, read } => {
            let text = |key: &str| selection[key].as_str().unwrap_or_default().to_string();
            (
                read,
                text("declared_author"),
                text("purpose"),
                text("applicability"),
                Some(selection),
            )
        }
    };
    keelume_model::DeclaredRef::new(author.as_str())?;
    if purpose.trim().is_empty() || applicability.trim().is_empty() {
        return Err(super::invalid("name the local Report's purpose and scope"));
    }

    let fixed = &original["next_requests"]["read"];
    if original["material_kind"] != "report" || original["generation_id"] != signal["generation_id"]
    {
        return Err(super::invalid("select a Report owned by this generation"));
    }
    let selection = json!({
        "kind":"local_report_selection","read":fixed,"declared_author":author,
        "purpose":purpose,"applicability":applicability,"candidate_commit":signal["candidate_commit"],
        "signal_id":signal["signal_id"],
        "attribution_limit":"The local operator declared this attribution for the exact selected source."
    });
    if let Some(held) = held {
        if held != selection || read != *fixed {
            return Err(AppError::cli(
                "report_original_mismatch",
                "the supplied original differs from the selected source or applicability",
            ));
        }
        let digest = crate::materials::text::digest(&canonicalize_json_value_v1(&selection)?);
        let path = format!(
            ".keelume/materials/reports/rework/{}.md",
            &digest.as_str()[7..]
        );
        return Ok(AppOutput::new(json!({
            "kind":"prepared_local_report","source_reads":[fixed],"selection":selection,"material":{
                "path":path,"text":original["text"],"content_sha256":fixed["expected_content_sha256"]
            },
            "decision":{"state":"pending"},"write_authorized":false,"executed":false,"canonical_receipt":false
        })));
    }
    Ok(AppOutput::new(json!({
        "kind":"selected_local_report","selection":selection,
        "next_requests":{"prepare_import":{"protocol":NG_PROTOCOL,"schema_version":2,
            "signal_id":signal["signal_id"],"candidate_commit":signal["candidate_commit"],
            "report":{"kind":"import","selection":selection,"read":fixed}}},
        "next_request_commands":{"prepare_import":["--project-root",open.canonical_root,"--implementation-root",open.implementation_root,"materials","work-prepare"]},
        "decision":{"state":"pending"},"write_authorized":false,"executed":false,"canonical_receipt":false
    })))
}

impl ReportChange {
    pub(crate) fn read(&self) -> &serde_json::Value {
        match self {
            Self::Select { read, .. } | Self::Import { read, .. } => read,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OriginalMaterial {
    pub(crate) operation_id: String,
    pub(crate) request_digest: String,
    pub(crate) read: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Disposition {
    pub(crate) work: OriginalMaterial,
    pub(crate) report: OriginalMaterial,
    pub(crate) decided_by: String,
    pub(crate) basis: String,
    pub(crate) next_action: String,
}

pub(crate) fn render_decision(
    signal: &serde_json::Value,
    d: &Disposition,
    pending: &serde_json::Value,
    report: &serde_json::Value,
    report_original: &serde_json::Value,
) -> Result<AppOutput, AppError> {
    keelume_model::DeclaredRef::new(&d.decided_by)?;
    let mut work = parse_json_strict(pending["text"].as_str().unwrap_or_default().as_bytes())?;
    if work["kind"] != "local_rework"
        || work["source"] != *signal
        || work["candidate_commit"] != signal["candidate_commit"]
        || work["generation_id"] != signal["generation_id"]
        || work["project_id"] != pending["project_id"]
        || work["decision"]["state"] != "pending"
        || pending["next_requests"]["read"]["path"] != signal["work_path"]
        || d.next_action.trim().is_empty()
        || d.basis.trim().is_empty()
    {
        return Err(super::invalid(
            "select a pending Work, a decision basis and its next action",
        ));
    }
    let selected = &report_original["source"]["report"]["selection"];
    let decision = json!({
        "state":"decided","decided_by":d.decided_by,"basis":d.basis,"next_action":d.next_action,
        "work_publication":{"operation_id":d.work.operation_id,"request_digest":d.work.request_digest},
        "report":{"operation_id":d.report.operation_id,"request_digest":d.report.request_digest,
            "path":d.report.read["path"],"content_sha256":d.report.read["expected_content_sha256"],
            "source_path":selected["read"]["path"],"declared_author":selected["declared_author"],
            "purpose":selected["purpose"],"applicability":selected["applicability"],
            "attribution_limit":selected["attribution_limit"]},
        "effect_limit":"The recorded decision names its next action. Its publication does not perform that action."
    });
    work["decision"] = decision.clone();
    let content = serde_json::to_string_pretty(&work).map_err(super::invalid_shape)?;
    Ok(AppOutput::new(json!({
        "kind":"prepared_local_disposition","work":work,"decision":decision,
        "material":{"path":signal["work_path"],"text":content,"content_sha256":crate::materials::text::digest(content.as_bytes()),
            "expected_content_sha256":d.work.read["expected_content_sha256"]},
        "source_reads":[selected["read"],report["next_requests"]["read"],pending["next_requests"]["read"]],
        "write_authorized":false,"executed":false,"canonical_receipt":false
    })))
}
