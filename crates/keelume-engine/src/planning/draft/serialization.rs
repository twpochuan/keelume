use super::{PlanningError, PlanningReceipt, PlanningStateRoot};
use keelume_model::PlanRef;
use serde::{Serialize, Serializer};

// Planning predates the serializable V1 owner errors/receipts. These impls
// expose its already-public fields without changing its owner semantics.
impl Serialize for PlanningReceipt {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct Wire<'a> {
            event: &'a keelume_model::event::EventReceipt,
            artifact: &'a Option<keelume_model::artifact::ArtifactRef>,
            planning_root: &'a PlanningStateRoot,
            selected_plan: &'a Option<PlanRef>,
        }
        Wire {
            event: &self.event,
            artifact: &self.artifact,
            planning_root: &self.planning_root,
            selected_plan: &self.selected_plan,
        }
        .serialize(serializer)
    }
}

impl Serialize for PlanningError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct Wire<'a> {
            code: &'a str,
            detail: &'a str,
        }
        Wire {
            code: self.code.as_str(),
            detail: &self.detail,
        }
        .serialize(serializer)
    }
}
