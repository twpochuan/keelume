//! The closed set of shared V1 declaration payloads.

use crate::{PlanRevision, Project, SurveyDraftRevision, WorkPackageSpecRevision};

/// The four declaration types admitted by the V1 store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeclarationPayload {
    Project(Project),
    Survey(SurveyDraftRevision),
    Plan(PlanRevision),
    WorkPackageSpec(WorkPackageSpecRevision),
}
