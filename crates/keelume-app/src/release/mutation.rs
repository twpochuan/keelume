//! Current Release reconciliation through the one shared transaction shell.
use crate::{AppOutput, OpenRequest, error::AppError};

pub struct ReleaseReconcileRequestV1 {
    request: keelume_engine::release::live::ReleaseReconcileRequestV1,
}

impl ReleaseReconcileRequestV1 {
    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        Ok(Self {
            request: keelume_engine::release::live::ReleaseReconcileRequestV1::from_json(bytes)?,
        })
    }
}

pub fn execute(
    roots: OpenRequest,
    request: ReleaseReconcileRequestV1,
) -> Result<AppOutput, AppError> {
    crate::mutation::execute_current_plan(
        roots,
        crate::mutation::CurrentPlanMutationRequestV2::Release(request.request),
    )
}
