use crate::{CoverageErrorV1, ReviewErrorCodeV1, ReviewErrorV1, ReviewObjectKeyV1};

pub(crate) fn local_error(
    code: ReviewErrorCodeV1,
    object: Option<ReviewObjectKeyV1>,
) -> ReviewErrorV1 {
    let object_json = object.as_ref().map_or_else(
        || "null".to_owned(),
        |object| {
            String::from_utf8(object.to_canonical_json_v1())
                .expect("ReviewObjectKeyV1 canonical JSON is UTF-8")
        },
    );
    ReviewErrorV1 {
        code,
        object,
        detail: format!("{}:{object_json}", code.as_str()),
    }
}

pub(crate) fn coverage_error(error: &CoverageErrorV1) -> ReviewErrorV1 {
    let mut result = local_error(
        ReviewErrorCodeV1::CoverageFailure,
        Some(ReviewObjectKeyV1::Candidate),
    );
    result.detail = format!("{}:upstream={}", result.detail, error.code.as_str());
    result
}

pub(crate) fn upstream_error() -> ReviewErrorV1 {
    local_error(ReviewErrorCodeV1::UpstreamContractViolation, None)
}

pub(crate) fn canonical_min(
    values: impl IntoIterator<Item = ReviewObjectKeyV1>,
) -> Option<ReviewObjectKeyV1> {
    values
        .into_iter()
        .min_by_key(ReviewObjectKeyV1::to_canonical_json_v1)
}
