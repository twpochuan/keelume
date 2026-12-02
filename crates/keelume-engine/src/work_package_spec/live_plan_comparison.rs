//! A fixed selection's original comparison, represented by exact endpoints.
use super::live_applicability::{WorkPackagePlanBasisV2, WorkPackageResponsibilityWorkV2};
use super::live_codec::{digest, object, string};
use super::live_plan_facts::WorkPackagePlanFactsTableV4;
use super::{WorkPackageSpecErrorCodeV1 as Code, WorkPackageSpecErrorV1 as Error};
use keelume_model::{GenerationId, ProjectId, Sha256Digest, WorkPackageId};
use serde_json::{Value, json};

#[derive(Clone, Debug)]
pub(super) struct WorkPackagePlanComparisonV3 {
    pub(super) before: WorkPackagePlanBasisV2,
    pub(super) after: WorkPackagePlanBasisV2,
    pub(super) status: String,
    reason: String,
    root: Sha256Digest,
}
impl WorkPackagePlanComparisonV3 {
    pub(super) fn new(
        before: WorkPackagePlanBasisV2,
        after: WorkPackagePlanBasisV2,
        work_package: &WorkPackageId,
    ) -> Result<Self, Error> {
        Self::new_in(
            before,
            after,
            work_package,
            &mut WorkPackageResponsibilityWorkV2::default(),
        )
    }
    pub(super) fn new_in(
        before: WorkPackagePlanBasisV2,
        after: WorkPackagePlanBasisV2,
        work_package: &WorkPackageId,
        work: &mut WorkPackageResponsibilityWorkV2,
    ) -> Result<Self, Error> {
        let value = work.compare(&before, &after, work_package)?;
        Ok(Self {
            before,
            after,
            status: string(&value["status"])?.to_owned(),
            reason: string(&value["reason"])?.to_owned(),
            root: digest(&value["root"])?,
        })
    }
    pub(super) fn current_value(&self) -> Value {
        json!({"algorithm":"keelume.work_package.responsibility-comparison.v3","work_package_id":self.before.work_package_id,
            "status":self.status,"reason":self.reason,"root":self.root,
            "before":self.before.current_value(),"after":self.after.current_value()})
    }
    pub(super) fn root(&self) -> &Sha256Digest {
        &self.root
    }
    pub(super) fn from_value_in(
        value: &Value,
        table: &WorkPackagePlanFactsTableV4,
        project: &ProjectId,
        generation: &GenerationId,
        work_package: &WorkPackageId,
        work: &mut WorkPackageResponsibilityWorkV2,
    ) -> Result<Self, Error> {
        let row = object(
            value,
            &[
                "algorithm",
                "work_package_id",
                "status",
                "reason",
                "root",
                "before",
                "after",
            ],
        )?;
        let before = WorkPackagePlanBasisV2::from_current_value(
            &row["before"],
            table,
            project,
            generation,
            work_package,
        )?;
        let after = WorkPackagePlanBasisV2::from_current_value(
            &row["after"],
            table,
            project,
            generation,
            work_package,
        )?;
        let result = Self::new_in(before, after, work_package, work)?;
        if result.current_value() != *value {
            return Err(Error::live(
                Code::PlanProvenanceMismatch,
                "fixed-cut comparison differs from its complete original endpoints",
            ));
        }
        Ok(result)
    }
}
