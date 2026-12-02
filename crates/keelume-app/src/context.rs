//! Context projections and handoffs; typed capsules remain private to Application.
use keelume_model::AttemptId;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{AppOutput, OpenRequest, error::AppError};

#[derive(Clone, Copy, Debug)]
pub enum ContextActionV1 {
    Capsule,
    Section,
    ExecutionHandoff,
    ReviewHandoff,
    SourceReference,
}

/// Opaque request; parsed domain and capsule types stay behind Application.
pub struct ContextRequestV1 {
    body: ContextRequestBody,
}

enum ContextRequestBody {
    CurrentImplementationReview {
        request: crate::read_view::ImplementationReviewReadV1,
    },
    CurrentPostreview {
        request: crate::read_view::CurrentPostreviewReadSelectorV2,
        projection: CurrentExecutionProjection,
    },
    CurrentExecution {
        request: CurrentCapsuleRequest,
        projection: CurrentExecutionProjection,
    },
    DeclaredWorkPackageHandoff {
        input: Vec<u8>,
    },
    DeclaredPlanHandoff {
        input: crate::review::input::DeclaredPlanReadInput,
    },
    RetiredSourceReference,
}

/// A selector, never a deserialized eligibility or runtime capability.
type CurrentCapsuleRequest = crate::read_view::CurrentExecutionReadSelectorV1;

enum CurrentExecutionProjection {
    Capsule,
    Handoff,
    Overview,
    Sections(Vec<String>),
    FindingSections(Vec<String>),
}

impl ContextRequestV1 {
    fn postreview_v2(action: ContextActionV1, value: Value) -> Result<Self, AppError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            protocol: String,
            schema_version: u64,
            generation_id: String,
            project_id: String,
            actor_reference: String,
            attempt_id: String,
            mode: String,
            role: String,
            projection: Option<String>,
            selectors: Option<Vec<String>>,
            expected_read_prefix: Option<Value>,
        }
        // Optional deserialization erases explicit null. Check forbidden-field
        // presence first so each public action accepts only its own wire shape.
        let forbidden: &[&str] = match action {
            ContextActionV1::Capsule | ContextActionV1::ExecutionHandoff => {
                &["projection", "selectors", "expected_read_prefix"]
            }
            ContextActionV1::Section if value["projection"] == "overview" => {
                &["selectors", "expected_read_prefix"]
            }
            _ => &[],
        };
        if let Some(field) = forbidden.iter().find(|field| value.get(**field).is_some()) {
            return Err(AppError::cli(
                "invalid_request",
                format!("postreview action forbids {field}, including null"),
            ));
        }
        let input: Input = serde_json::from_value(value)
            .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
        if input.protocol != keelume_model::NG_PROTOCOL
            || input.schema_version != 2
            || input.mode != "postreview"
            || input.role != "observer"
        {
            return Err(AppError::cli(
                "invalid_request",
                "postreview requires keelume/1 v2, postreview mode and observer role",
            ));
        }
        let projection = match action {
            ContextActionV1::Section => match (input.projection.as_deref(), input.selectors) {
                (Some("overview"), None) => CurrentExecutionProjection::Overview,
                (Some("sections"), Some(selectors))
                    if !selectors.is_empty()
                        && input
                            .expected_read_prefix
                            .as_ref()
                            .is_some_and(Value::is_object) =>
                {
                    CurrentExecutionProjection::Sections(selectors)
                }
                _ => {
                    return Err(AppError::cli(
                        "invalid_request",
                        "sections requires selectors and a non-null complete canonical expected_read_prefix; overview forbids selectors",
                    ));
                }
            },
            ContextActionV1::Capsule | ContextActionV1::ExecutionHandoff
                if input.projection.is_none() && input.selectors.is_none() =>
            {
                if matches!(action, ContextActionV1::Capsule) {
                    CurrentExecutionProjection::Capsule
                } else {
                    CurrentExecutionProjection::Handoff
                }
            }
            _ => {
                return Err(AppError::cli(
                    "invalid_request",
                    "invalid postreview projection",
                ));
            }
        };
        Ok(Self {
            body: ContextRequestBody::CurrentPostreview {
                request: crate::read_view::CurrentPostreviewReadSelectorV2 {
                    generation: keelume_model::GenerationId::new(input.generation_id)?,
                    project: keelume_model::ProjectId::new(input.project_id)?,
                    actor: keelume_model::DeclaredRef::new(input.actor_reference)?,
                    attempt: keelume_model::AttemptId::new(input.attempt_id)?,
                    expected_read_prefix: input.expected_read_prefix,
                },
                projection,
            },
        })
    }
    /// The same selector may be acquired by a long-lived Application. It keeps
    /// only a materialized observation and is explicitly refreshed by callers.
    pub fn read_demand(&self) -> Result<crate::read_view::BatchReadDemand, AppError> {
        if let ContextRequestBody::CurrentPostreview { request, .. } = &self.body {
            return Ok(crate::read_view::BatchReadDemand {
                capsule: Some(crate::read_view::CapsuleReadDemand::CurrentPostreview(
                    request.clone(),
                )),
                ..Default::default()
            });
        }
        let ContextRequestBody::CurrentExecution { request, .. } = &self.body else {
            return Err(AppError::not_yet_migrated("NG-004", "held context family"));
        };
        Ok(crate::read_view::BatchReadDemand {
            capsule: Some(crate::read_view::CapsuleReadDemand::CurrentExecution(
                request.clone(),
            )),
            ..Default::default()
        })
    }

    pub fn from_json_v1(action: ContextActionV1, bytes: &[u8]) -> Result<Self, AppError> {
        if matches!(
            action,
            ContextActionV1::Section | ContextActionV1::Capsule | ContextActionV1::ExecutionHandoff
        ) {
            let value = keelume_model::canonical::parse_json_strict(bytes)?;
            if value["schema_version"] == 2 {
                return Self::postreview_v2(action, value);
            }
        }
        match action {
            ContextActionV1::Section => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    protocol: String,
                    schema_version: u64,
                    generation_id: String,
                    project_id: String,
                    actor_reference: String,
                    attempt_id: String,
                    mode: String,
                    role: String,
                    projection: String,
                    #[serde(default, deserialize_with = "present_context_digest")]
                    expected_context_digest: Option<String>,
                    #[serde(default, deserialize_with = "present_section_selectors")]
                    selectors: Option<Vec<String>>,
                }
                let raw: Input =
                    serde_json::from_value(keelume_model::canonical::parse_json_strict(bytes)?)
                        .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
                if raw.protocol != keelume_model::NG_PROTOCOL || raw.schema_version != 1 {
                    return Err(AppError::cli(
                        "invalid_request",
                        "context section requires keelume/1 schema 1",
                    ));
                }
                if raw.mode != "active" || raw.role != "implementer" {
                    return Err(AppError::not_yet_migrated(
                        "NG-004/NG-006",
                        "only active implementer context sections are connected",
                    ));
                }
                let projection = match (raw.projection.as_str(), raw.selectors) {
                    ("overview", None) => CurrentExecutionProjection::Overview,
                    ("sections", Some(selectors))
                        if !selectors.is_empty() && raw.expected_context_digest.is_some() =>
                    {
                        CurrentExecutionProjection::Sections(selectors)
                    }
                    ("finding_sections", Some(selectors))
                        if !selectors.is_empty() && raw.expected_context_digest.is_some() =>
                    {
                        CurrentExecutionProjection::FindingSections(selectors)
                    }
                    _ => {
                        return Err(AppError::cli(
                            "invalid_request",
                            "overview forbids selectors; sections and finding_sections require a nonempty selector batch and a non-null expected_context_digest",
                        ));
                    }
                };
                Ok(Self {
                    body: ContextRequestBody::CurrentExecution {
                        request: CurrentCapsuleRequest {
                            generation: keelume_model::GenerationId::new(raw.generation_id)?,
                            project: keelume_model::ProjectId::new(raw.project_id)?,
                            actor: keelume_model::DeclaredRef::new(raw.actor_reference)?,
                            attempt: AttemptId::new(raw.attempt_id)?,
                            expected_context_digest: raw
                                .expected_context_digest
                                .map(keelume_model::Sha256Digest::new)
                                .transpose()?,
                        },
                        projection,
                    },
                })
            }
            ContextActionV1::Capsule | ContextActionV1::ExecutionHandoff => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    protocol: String,
                    schema_version: u64,
                    generation_id: String,
                    project_id: String,
                    actor_reference: String,
                    attempt_id: String,
                    mode: String,
                    role: String,
                    #[serde(default, deserialize_with = "present_context_digest")]
                    expected_context_digest: Option<String>,
                }
                let input = keelume_model::canonical::parse_json_strict(bytes)?;
                let raw: Input = serde_json::from_value(input)
                    .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
                if raw.protocol != keelume_model::NG_PROTOCOL || raw.schema_version != 1 {
                    return Err(AppError::cli(
                        "invalid_request",
                        "Capsule requires keelume/1 schema 1",
                    ));
                }
                if raw.mode != "active" || raw.role != "implementer" {
                    return Err(AppError::not_yet_migrated(
                        "NG-004/NG-006",
                        "only active implementer Capsule is connected",
                    ));
                }
                Ok(Self {
                    body: ContextRequestBody::CurrentExecution {
                        request: CurrentCapsuleRequest {
                            generation: keelume_model::GenerationId::new(raw.generation_id)?,
                            project: keelume_model::ProjectId::new(raw.project_id)?,
                            actor: keelume_model::DeclaredRef::new(raw.actor_reference)?,
                            attempt: AttemptId::new(raw.attempt_id)?,
                            expected_context_digest: raw
                                .expected_context_digest
                                .map(keelume_model::Sha256Digest::new)
                                .transpose()?,
                        },
                        projection: if matches!(action, ContextActionV1::ExecutionHandoff) {
                            CurrentExecutionProjection::Handoff
                        } else {
                            CurrentExecutionProjection::Capsule
                        },
                    },
                })
            }
            ContextActionV1::ReviewHandoff => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct DeclaredPlanHandoffInput {
                    protocol: String,
                    schema_version: u64,
                    kind: String,
                    packet_request: Value,
                }
                let value = keelume_model::canonical::parse_json_strict(bytes)?;
                if matches!(value["schema_version"].as_u64(), Some(2 | 3 | 4))
                    && value["kind"] == "implementation"
                {
                    return Ok(Self {
                        body: ContextRequestBody::CurrentImplementationReview {
                            request: crate::read_view::ImplementationReviewReadV1::from_value(
                                value,
                            )?,
                        },
                    });
                }
                let input: DeclaredPlanHandoffInput = serde_json::from_value(value)
                    .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
                if !matches!(input.kind.as_str(), "plan" | "work_package") {
                    return Err(AppError::not_yet_migrated(
                        "NG-003/NG-004/NG-006",
                        "context review-handoff owner",
                    ));
                }
                if input.protocol != keelume_model::NG_PROTOCOL || input.schema_version != 1 {
                    return Err(AppError::cli(
                        "invalid_request",
                        "review handoff requires keelume/1 schema 1",
                    ));
                }
                if input.kind == "work_package" {
                    return Ok(Self {
                        body: ContextRequestBody::DeclaredWorkPackageHandoff {
                            input: keelume_model::canonicalize_json_value_v1(
                                &input.packet_request,
                            )?,
                        },
                    });
                }
                let input = crate::review::input::DeclaredPlanReadInput::from_json(
                    &keelume_model::canonicalize_json_value_v1(&input.packet_request)?,
                )?;
                Ok(Self {
                    body: ContextRequestBody::DeclaredPlanHandoff {
                        input,
                    },
                })
            }
            ContextActionV1::SourceReference => {
                crate::review_source::SourceReferenceRequest::from_bytes(bytes)?;
                Ok(Self {
                    body: ContextRequestBody::RetiredSourceReference,
                })
            }
        }
    }
}

pub fn execute(roots: OpenRequest, request: ContextRequestV1) -> Result<AppOutput, AppError> {
    match request.body {
        ContextRequestBody::CurrentImplementationReview {
            request,
        } => {
            let mut source =
                crate::planning::service::CurrentPlanSourceV2::acquire_for_read(&roots)?;
            let result = (|| {
                source.check_identity(&request.selector.generation, &request.selector.project)?;
                let reading = crate::read_view::release::current_reading_with_review(
                    &source.store,
                    &mut source.view,
                    &source.authority,
                    Some(&request.selector),
                    None,
                    crate::mutation::current_admission_time()?,
                    Some(&request),
                )?;
                let output = reading.implementation_review.ok_or_else(|| {
                    AppError::cli("data_missing", "implementation review reading is absent")
                })?;
                Ok(AppOutput::new(output))
            })();
            source.finish_read(result)
        }
        ContextRequestBody::CurrentPostreview {
            request,
            projection,
        } => {
            let view = crate::read_view::BatchReadView::acquire(
                roots,
                crate::read_view::BatchReadDemand {
                    capsule: Some(crate::read_view::CapsuleReadDemand::CurrentPostreview(
                        request,
                    )),
                    ..Default::default()
                },
            )?;
            let context = view
                .postreview_context()
                .expect("demanded postreview context");
            let output=match projection {
                CurrentExecutionProjection::Capsule=>context.capsule_output(),
                CurrentExecutionProjection::Handoff=>context.handoff_output(),
                CurrentExecutionProjection::Overview=>context.overview_output(),
                // Fresh sections use this invocation's full reading and clock.
                // The wire can bind only its canonical prefix, never an old digest.
                CurrentExecutionProjection::Sections(selectors)=>context.sections_output(
                    context.context_digest(),&selectors
                ).map_err(|_|AppError::cli("invalid_section_reference",
                    "every selector must be an exact RFC 6901 pointer in this fresh postreview handoff"))?,
                CurrentExecutionProjection::FindingSections(_)=>return Err(AppError::cli(
                    "invalid_request","finding_sections requires active implementer v1 context")),
            };
            Ok(AppOutput::new(output))
        }
        ContextRequestBody::CurrentExecution {
            request,
            projection,
        } => {
            let expected_context_digest = request.expected_context_digest.clone();
            let view = crate::read_view::BatchReadView::acquire(
                roots.clone(),
                crate::read_view::BatchReadDemand {
                    capsule: Some(crate::read_view::CapsuleReadDemand::CurrentExecution(
                        request,
                    )),
                    ..Default::default()
                },
            )?;
            let context = view
                .execution_context()
                .expect("demanded execution context");
            let output = match projection {
                CurrentExecutionProjection::FindingSections(selectors) => context
                    .finding_sections_output(
                        expected_context_digest.as_ref()
                            .expect("finding sections decoder requires a digest"),
                        &selectors,
                    )
                    .map_err(|error| {
                        use keelume_engine::capsule::current::CurrentExecutionSectionErrorV1;
                        match error {
                            CurrentExecutionSectionErrorV1::ContextStale => AppError::cli(
                                "execution_context_stale",
                                "reacquire the execution context before reading Finding originals",
                            ),
                            CurrentExecutionSectionErrorV1::InvalidSelector => AppError::cli(
                                "invalid_section_reference",
                                "every selector must be an exact RFC 6901 pointer present in the bound Finding originals",
                            ),
                        }
                    })?,
                CurrentExecutionProjection::Capsule => context.capsule_output(),
                CurrentExecutionProjection::Handoff => context.handoff_output(),
                CurrentExecutionProjection::Overview => context.overview_output(),
                CurrentExecutionProjection::Sections(selectors) => context
                    .sections_output(
                        expected_context_digest
                            .as_ref()
                            .expect("sections decoder requires a digest"),
                        &selectors,
                    )
                    .map_err(|error| {
                        use keelume_engine::capsule::current::CurrentExecutionSectionErrorV1;
                        match error {
                            CurrentExecutionSectionErrorV1::ContextStale => AppError::cli(
                                "execution_context_stale",
                                "reacquire the execution context before reading sections",
                            ),
                            CurrentExecutionSectionErrorV1::InvalidSelector => AppError::cli(
                                "invalid_section_reference",
                                "every selector must be an exact RFC 6901 pointer present in the bound execution handoff",
                            ),
                        }
                    })?,
            };
            Ok(AppOutput::new(output))
        }
        ContextRequestBody::DeclaredWorkPackageHandoff {
            input,
        } => {
            let packet = crate::work_package_spec::live::execute_json(
                roots,
                "review-packet",
                &input,
            )?;
            Ok(AppOutput::new(json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
                "kind":"work_package_review_handoff","write_authorized":false,"packet":packet.value})))
        }
        ContextRequestBody::DeclaredPlanHandoff {
            input,
        } => {
            let packet = crate::planning::service::current_plan_read(roots, input)?;
            Ok(AppOutput::new(json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
                "kind":"plan_review_handoff","write_authorized":false,"packet":packet.value})))
        }
        ContextRequestBody::RetiredSourceReference => Err(AppError::not_yet_migrated(
            "NG-004/NG-007",
            "src/context.rs::execute",
        )),
    }
}

fn present_section_selectors<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Vec<String>>, D::Error> {
    Vec::<String>::deserialize(d).map(Some)
}

fn present_context_digest<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}
