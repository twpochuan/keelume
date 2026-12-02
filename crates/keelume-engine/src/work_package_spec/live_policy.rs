//! WorkPackage-owned derived behavior coverage, never deserialized as authority.
use super::live_basis::{
    WorkPackageBehaviorBasisV1, WorkPackageBehaviorFactsV1, WorkPackageBehaviorRootsV2,
    WorkPackageComposedRootsV2, WorkPackageFactOutputV2, WorkPackageFactProjectionV1,
    WorkPackageInteractionRootsV1,
};
use super::{
    MilestoneVerificationBindingDraftV1, WorkPackageSpecErrorCodeV1 as Code,
    WorkPackageSpecErrorV1 as Error, WorkPackageSpecMilestoneBindingV1,
    WorkPackageSpecPlanContextV1, WorkPackageSpecReviewObligationV1, WorkPackageSpecReviewSlotV1,
    WorkPackageSpecRiskClassV1, WorkPackageSpecRiskDeclarationV1, WorkPackageSpecRiskFlagV1,
};
use keelume_model::{
    Sha256Digest, ValidatedText, WorkPackageBehaviorBasisRefV1, WorkPackageBehaviorContractV1,
    WorkPackageBehaviorDecisionsV1, WorkPackageBehaviorEffectV1, WorkPackageBehaviorInteractionsV1,
    WorkPackageNonApplicabilityV1, WorkPackageSourceApplicabilityV1, WorkPackageSpecRevision,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct WorkPackageBehaviorObligationV1 {
    pub(super) key: Value,
    pub(super) basis: WorkPackageBehaviorBasisV1,
    pub(super) required_slots: Vec<WorkPackageSpecReviewSlotV1>,
    pub(super) obligation_root: Sha256Digest,
}

/// Common guarantee and full member input remain separately inspectable.
/// Neither root equality is a reviewer judgment of semantic equivalence.
#[derive(Clone, Debug)]
pub struct WorkPackageInteractionBasisV1 {
    pub(super) interaction_id: keelume_model::SemanticInteractionId,
    pub(super) guarantee: WorkPackageBehaviorBasisV1,
    pub(super) guarantee_root: Sha256Digest,
    pub(super) full_basis: WorkPackageBehaviorBasisV1,
    pub(super) full_basis_root: Sha256Digest,
}

#[derive(Clone, Debug)]
pub struct WorkPackageCandidateCoverageV1 {
    pub(super) facts: Arc<WorkPackageBehaviorFactsV1>,
    pub(super) semantic_digest: Sha256Digest,
    pub(super) risk: WorkPackageSpecRiskDeclarationV1,
    pub(super) derived_risk_flags: Vec<WorkPackageSpecRiskFlagV1>,
    pub(super) risk_class: WorkPackageSpecRiskClassV1,
    pub(super) required_slots: Vec<WorkPackageSpecReviewSlotV1>,
    pub(super) milestone_bindings: Vec<WorkPackageSpecMilestoneBindingV1>,
    pub(super) formal_obligations: Vec<WorkPackageSpecReviewObligationV1>,
    pub(super) behavior_obligations: Vec<WorkPackageBehaviorObligationV1>,
    pub(super) interactions: Vec<WorkPackageInteractionBasisV1>,
    pub(super) coverage_root: Sha256Digest,
}
impl WorkPackageCandidateCoverageV1 {
    /// Explicit retained legacy/oracle view. Live outputs use coverage_presentation.
    pub fn legacy_expanded(&self) -> Result<Value, Error> {
        let mut value = coverage_value(self);
        value["behavior_obligations"] = Value::Array(
            self.behavior_obligations
                .iter()
                .map(WorkPackageBehaviorObligationV1::legacy_expanded)
                .collect::<Result<Vec<_>, _>>()?,
        );
        value["interactions"] = Value::Array(
            self.interactions
                .iter()
                .map(WorkPackageInteractionBasisV1::legacy_expanded)
                .collect::<Result<Vec<_>, _>>()?,
        );
        Ok(value)
    }
    pub fn root(&self) -> &Sha256Digest {
        &self.coverage_root
    }
    pub fn required_slots(&self) -> &[WorkPackageSpecReviewSlotV1] {
        &self.required_slots
    }
    pub fn risk_class(&self) -> WorkPackageSpecRiskClassV1 {
        self.risk_class
    }
    pub fn interactions(&self) -> &[WorkPackageInteractionBasisV1] {
        &self.interactions
    }
}

impl WorkPackageBehaviorObligationV1 {
    pub fn legacy_expanded(&self) -> Result<Value, Error> {
        Ok(json!({"key":self.key,"basis":self.basis.legacy_expanded()?,
            "required_slots":self.required_slots,"obligation_root":self.obligation_root}))
    }
}

impl WorkPackageInteractionBasisV1 {
    pub fn legacy_expanded(&self) -> Result<Value, Error> {
        Ok(
            json!({"interaction_id":self.interaction_id,"guarantee":self.guarantee.legacy_expanded()?,
            "guarantee_root":self.guarantee_root,"full_basis":self.full_basis.legacy_expanded()?,
            "full_basis_root":self.full_basis_root}),
        )
    }
}

/// Current storage keeps selectors and admitted roots. Public output uses the
/// finite bundle producer; the old full view is explicitly legacy_expanded.
pub(super) fn coverage_value(row: &WorkPackageCandidateCoverageV1) -> Value {
    let obligations = row.behavior_obligations.iter().map(|row| json!({
        "key":row.key,"required_slots":row.required_slots,"obligation_root":row.obligation_root
    })).collect::<Vec<_>>();
    json!({"semantic_digest":row.semantic_digest,"risk":row.risk,
        "derived_risk_flags":row.derived_risk_flags,"risk_class":row.risk_class,
        "required_slots":row.required_slots,"milestone_bindings":row.milestone_bindings,
        "formal_obligations":row.formal_obligations,"behavior_obligations":obligations,
        "interactions":row.interactions.iter().map(interaction_value).collect::<Vec<_>>(),
        "coverage_root":row.coverage_root})
}

pub(super) fn interaction_value(row: &WorkPackageInteractionBasisV1) -> Value {
    json!({"interaction_id":row.interaction_id,"guarantee_root":row.guarantee_root,
        "full_basis_root":row.full_basis_root})
}

pub(super) fn behavior_presentation(
    row: &WorkPackageBehaviorObligationV1,
    output: &mut WorkPackageFactOutputV2,
) -> Result<Value, Error> {
    Ok(json!({"key":row.key,"basis":output.basis(&row.basis)?,
        "required_slots":row.required_slots,"obligation_root":row.obligation_root}))
}

pub(super) fn interaction_presentation(
    row: &WorkPackageInteractionBasisV1,
    output: &mut WorkPackageFactOutputV2,
) -> Result<Value, Error> {
    let mut value = interaction_value(row);
    value["guarantee"] = output.basis(&row.guarantee)?;
    value["full_basis"] = output.basis(&row.full_basis)?;
    Ok(value)
}

pub(super) fn coverage_presentation(
    row: &WorkPackageCandidateCoverageV1,
    output: &mut WorkPackageFactOutputV2,
) -> Result<Value, Error> {
    let mut value = coverage_value(row);
    value["behavior_obligations"] = Value::Array(
        row.behavior_obligations
            .iter()
            .map(|row| behavior_presentation(row, output))
            .collect::<Result<_, _>>()?,
    );
    value["interactions"] = Value::Array(
        row.interactions
            .iter()
            .map(|row| interaction_presentation(row, output))
            .collect::<Result<_, _>>()?,
    );
    Ok(value)
}

pub(super) fn current_interaction(
    value: &Value,
    facts: Arc<WorkPackageBehaviorFactsV1>,
) -> Result<WorkPackageInteractionBasisV1, Error> {
    use super::live_codec::{digest, object, string};
    let row = object(
        value,
        &["interaction_id", "guarantee_root", "full_basis_root"],
    )?;
    let id = keelume_model::SemanticInteractionId::new(string(&row["interaction_id"])?)
        .map_err(|_| Error::live(Code::InvalidEvent, "invalid current interaction identity"))?;
    let guarantee_root = digest(&row["guarantee_root"])?;
    let full_basis_root = digest(&row["full_basis_root"])?;
    if !facts.interaction_roots.iter().any(|roots| {
        roots.interaction_id == id
            && roots.guarantee_root == guarantee_root
            && roots.full_basis_root == full_basis_root
    }) {
        return Err(Error::live(
            Code::InvalidEvent,
            "interaction roots differ from retained facts",
        ));
    }
    Ok(WorkPackageInteractionBasisV1 {
        guarantee: WorkPackageBehaviorBasisV1::guarantee(Arc::clone(&facts), id.clone())?,
        full_basis: WorkPackageBehaviorBasisV1::full_basis(facts, id.clone())?,
        interaction_id: id,
        guarantee_root,
        full_basis_root,
    })
}

pub(super) fn current_coverage(
    value: &Value,
    facts: Arc<WorkPackageBehaviorFactsV1>,
    evolution: Option<&super::live::WorkPackageEvolutionV1>,
    correspondence: Option<&super::live::WorkPackageEvolutionRequestV1>,
) -> Result<WorkPackageCandidateCoverageV1, Error> {
    use super::live_codec::digest as declared_digest;
    use super::live_codec::{array, object, string};
    let invalid = |detail: &str| Error::live(Code::InvalidEvent, detail);
    let row = object(
        value,
        &[
            "semantic_digest",
            "risk",
            "derived_risk_flags",
            "risk_class",
            "required_slots",
            "milestone_bindings",
            "formal_obligations",
            "behavior_obligations",
            "interactions",
            "coverage_root",
        ],
    )?;
    let slots = |value: &Value| -> Result<Vec<WorkPackageSpecReviewSlotV1>, Error> {
        let values = array(value)?
            .iter()
            .map(super::live_review_wire::slot)
            .collect::<Result<Vec<_>, _>>()?;
        if values.is_empty() || values.iter().collect::<BTreeSet<_>>().len() != values.len() {
            return Err(invalid("current coverage requires unique nonempty slots"));
        }
        Ok(values)
    };
    let required_slots = slots(&row["required_slots"])?;
    let formal_obligations = array(&row["formal_obligations"])?
        .iter()
        .map(|value| {
            let row = object(
                value,
                &["key", "component_root", "required_slots", "obligation_root"],
            )?;
            let key = &row["key"];
            let kind = key
                .get("kind")
                .ok_or_else(|| invalid("formal obligation kind is absent"))?;
            use super::WorkPackageSpecReviewObligationKeyV1 as Key;
            let key = match string(kind)? {
                "review_outcome" => {
                    object(key, &["kind"])?;
                    Key::ReviewOutcome
                }
                "review_scope" => {
                    object(key, &["kind"])?;
                    Key::ReviewScope
                }
                "review_stop_conditions" => {
                    object(key, &["kind"])?;
                    Key::ReviewStopConditions
                }
                "review_risk_declaration" => {
                    object(key, &["kind"])?;
                    Key::ReviewRiskDeclaration
                }
                "review_acceptance" => {
                    let key = object(key, &["kind", "acceptance_id"])?;
                    Key::ReviewAcceptance {
                        acceptance_id: keelume_model::AcceptanceId::new(string(
                            &key["acceptance_id"],
                        )?)
                        .map_err(|_| invalid("invalid current acceptance key"))?,
                    }
                }
                "review_verification" => {
                    let key = object(key, &["kind", "verification_id"])?;
                    Key::ReviewVerification {
                        verification_id: keelume_model::VerificationId::new(string(
                            &key["verification_id"],
                        )?)
                        .map_err(|_| invalid("invalid current verification key"))?,
                    }
                }
                "review_milestone_binding" => {
                    let key = object(key, &["kind", "definition_id"])?;
                    Key::ReviewMilestoneBinding {
                        definition_id: declared_digest(&key["definition_id"])?,
                    }
                }
                _ => return Err(invalid("unsupported formal current WorkPackage obligation")),
            };
            let component_root = declared_digest(&row["component_root"])?;
            let required_slots = slots(&row["required_slots"])?;
            let obligation_root = declared_digest(&row["obligation_root"])?;
            if super::roots::obligation_root(&key, &component_root, &required_slots)?
                != obligation_root
            {
                return Err(invalid("current formal obligation root differs"));
            }
            Ok(WorkPackageSpecReviewObligationV1 {
                key,
                component_root,
                required_slots,
                obligation_root,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let behavior_obligations = array(&row["behavior_obligations"])?
        .iter()
        .map(|value| {
            let row = object(value, &["key", "required_slots", "obligation_root"])?;
            if !row["key"].is_object() {
                return Err(invalid("current behavior obligation key is malformed"));
            }
            // These are admitted derived results, not fresh policy inputs.
            // The anchored WorkPackage root binds both actual basis content and the
            // saved result. New Missing admission still calls obligation().
            let basis = if row["key"] == json!({"kind":"commitment_delta"}) {
                let evolution =
                    evolution.ok_or_else(|| invalid("delta obligation lacks evolution"))?;
                let correspondence = correspondence
                    .ok_or_else(|| invalid("delta obligation lacks correspondence"))?;
                WorkPackageBehaviorBasisV1::CommitmentDelta {
                    lineage_root: evolution.lineage_root.clone(),
                    delta: Arc::new(evolution.commitment_delta.clone()),
                    correspondence: Arc::new(correspondence.clone()),
                }
            } else {
                WorkPackageBehaviorBasisV1::obligation(Arc::clone(&facts), row["key"].clone())?
            };
            Ok(WorkPackageBehaviorObligationV1 {
                key: row["key"].clone(),
                basis,
                required_slots: slots(&row["required_slots"])?,
                obligation_root: declared_digest(&row["obligation_root"])?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let milestone_bindings = array(&row["milestone_bindings"])?
        .iter()
        .map(|value| {
            let row = object(
                value,
                &[
                    "definition_id",
                    "definition_root",
                    "verification_ids",
                    "verification_component_roots",
                    "binding_root",
                ],
            )?;
            Ok(WorkPackageSpecMilestoneBindingV1 {
                definition_id: declared_digest(&row["definition_id"])?,
                definition_root: declared_digest(&row["definition_root"])?,
                verification_ids: array(&row["verification_ids"])?
                    .iter()
                    .map(|value| {
                        keelume_model::VerificationId::new(string(value)?)
                            .map_err(|_| invalid("invalid bound verification ID"))
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                verification_component_roots: array(&row["verification_component_roots"])?
                    .iter()
                    .map(declared_digest)
                    .collect::<Result<Vec<_>, _>>()?,
                binding_root: declared_digest(&row["binding_root"])?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let interactions = array(&row["interactions"])?
        .iter()
        .map(|value| current_interaction(value, Arc::clone(&facts)))
        .collect::<Result<Vec<_>, Error>>()?;
    unique(
        &formal_obligations
            .iter()
            .map(|row| &row.key)
            .collect::<Vec<_>>(),
        "duplicate current formal obligation",
    )?;
    unique(
        &behavior_obligations
            .iter()
            .map(|row| &row.key)
            .collect::<Vec<_>>(),
        "duplicate current behavior obligation",
    )?;
    unique(
        &milestone_bindings
            .iter()
            .map(|row| &row.definition_id)
            .collect::<Vec<_>>(),
        "duplicate current milestone binding",
    )?;
    if formal_obligations.is_empty()
        || formal_obligations
            .iter()
            .flat_map(|row| &row.required_slots)
            .chain(
                behavior_obligations
                    .iter()
                    .flat_map(|row| &row.required_slots),
            )
            .any(|slot| !required_slots.contains(slot))
        || !interactions
            .windows(2)
            .all(|pair| pair[0].interaction_id < pair[1].interaction_id)
        || milestone_bindings
            .iter()
            .any(|row| row.verification_ids.len() != row.verification_component_roots.len())
    {
        return Err(invalid(
            "current WorkPackage coverage topology is malformed",
        ));
    }
    let derived_risk_flags = array(&row["derived_risk_flags"])?
        .iter()
        .map(super::live_codec::risk_flag)
        .collect::<Result<Vec<_>, _>>()?;
    unique(&derived_risk_flags, "duplicate current derived risk flag")?;
    Ok(WorkPackageCandidateCoverageV1 {
        facts,
        semantic_digest: declared_digest(&row["semantic_digest"])?,
        risk: super::live_codec::risk(&row["risk"])?,
        derived_risk_flags,
        risk_class: match string(&row["risk_class"])? {
            "standard" => WorkPackageSpecRiskClassV1::Standard,
            "verification_sensitive" => WorkPackageSpecRiskClassV1::VerificationSensitive,
            "high" => WorkPackageSpecRiskClassV1::High,
            _ => return Err(invalid("unknown current risk class")),
        },
        required_slots,
        milestone_bindings,
        formal_obligations,
        behavior_obligations,
        interactions,
        coverage_root: declared_digest(&row["coverage_root"])?,
    })
}

// Same-thread, operation-local diagnostic only. These finite labels are set by
// the owner at actual preimage boundaries, never inferred from original JSON.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum WorkPackageRootWorkKind {
    Unattributed,
    Behavior,
    RetainedLiteral,
    CommitmentSource,
    SourceSet,
    Lineage,
    Packet,
    PlanFacts,
    PlanSharedSources,
    PlanWorkPackageSources,
    Track,
    ResponsibilitySource,
    ResponsibilityLocal,
    ResponsibilityDocuments,
    ResponsibilityComparison,
}
// Closed Plan-assignment and LP/RC diagnostic events. Exact events count actual
// cache-miss comparisons and visits, not recursive Value leaves or bytes.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum WorkPackageResponsibilityWorkEvent {
    AssignmentDecoded,
    AssignmentValidated,
    AssignmentMembership,
    AssignmentExactComparison,
    PresentationRow,
    PresentationIndex,
    PresentationGroup,
    ExactLocalComparison,
    ExactLocalRowVisit,
    ExactSourceCommonComparison,
    ExactOwnerScopeComparison,
    ExactMembershipComparison,
    ExactDocumentComparison,
    ProviderClosureCall,
    ProviderPendingPop,
    ProviderNodeExpansion,
    ProviderEdgeVisit,
}
#[cfg(test)]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub(super) struct WorkPackageRootWorkCount {
    pub(super) canonical_calls: u64,
    pub(super) canonical_bytes: u64,
    pub(super) hash_starts: u64,
    pub(super) hash_completions: u64,
    pub(super) hash_bytes: u64,
}
#[cfg(test)]
struct WorkPackageRootWorkState {
    family: WorkPackageRootWorkKind,
    counts: BTreeMap<WorkPackageRootWorkKind, WorkPackageRootWorkCount>,
    responsibility_counts: BTreeMap<WorkPackageResponsibilityWorkEvent, u64>,
}
#[cfg(test)]
thread_local! {
    static WORK_PACKAGE_ROOT_WORK: std::cell::RefCell<Option<WorkPackageRootWorkState>> = const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
pub(super) struct WorkPackageRootWorkProbe(std::marker::PhantomData<std::rc::Rc<()>>);
#[cfg(test)]
impl WorkPackageRootWorkProbe {
    pub(super) fn start() -> Self {
        WORK_PACKAGE_ROOT_WORK.with(|active| {
            let mut active = active.borrow_mut();
            assert!(active.is_none(), "nested WorkPackage root work probe");
            *active = Some(WorkPackageRootWorkState {
                family: WorkPackageRootWorkKind::Unattributed,
                counts: BTreeMap::new(),
                responsibility_counts: BTreeMap::new(),
            });
        });
        Self(std::marker::PhantomData)
    }
    pub(super) fn snapshot(&self) -> BTreeMap<WorkPackageRootWorkKind, WorkPackageRootWorkCount> {
        WORK_PACKAGE_ROOT_WORK.with(|active| {
            active
                .borrow()
                .as_ref()
                .expect("active WorkPackage probe")
                .counts
                .clone()
        })
    }

    pub(super) fn responsibility_snapshot(
        &self,
    ) -> BTreeMap<WorkPackageResponsibilityWorkEvent, u64> {
        WORK_PACKAGE_ROOT_WORK.with(|active| {
            active
                .borrow()
                .as_ref()
                .expect("active WorkPackage probe")
                .responsibility_counts
                .clone()
        })
    }
}
#[cfg(test)]
pub(super) fn observe_work_package_responsibility_event(event: WorkPackageResponsibilityWorkEvent) {
    WORK_PACKAGE_ROOT_WORK.with(|active| {
        if let Some(state) = active.borrow_mut().as_mut() {
            *state.responsibility_counts.entry(event).or_default() += 1;
        }
    });
}
#[cfg(test)]
impl Drop for WorkPackageRootWorkProbe {
    fn drop(&mut self) {
        WORK_PACKAGE_ROOT_WORK.with(|active| *active.borrow_mut() = None);
    }
}
#[cfg(test)]
pub(super) struct WorkPackageRootWorkScope {
    previous: Option<WorkPackageRootWorkKind>,
    same_thread: std::marker::PhantomData<std::rc::Rc<()>>,
}
#[cfg(test)]
impl WorkPackageRootWorkScope {
    pub(super) fn enter(family: WorkPackageRootWorkKind) -> Self {
        let previous = WORK_PACKAGE_ROOT_WORK.with(|active| {
            active
                .borrow_mut()
                .as_mut()
                .map(|state| std::mem::replace(&mut state.family, family))
        });
        Self {
            previous,
            same_thread: std::marker::PhantomData,
        }
    }
}
#[cfg(test)]
impl Drop for WorkPackageRootWorkScope {
    fn drop(&mut self) {
        if let Some(previous) = self.previous {
            WORK_PACKAGE_ROOT_WORK.with(|active| {
                if let Some(state) = active.borrow_mut().as_mut() {
                    state.family = previous;
                }
            });
        }
    }
}
#[cfg(test)]
pub(super) fn observe_work_package_canonical(bytes: usize) {
    WORK_PACKAGE_ROOT_WORK.with(|active| {
        if let Some(state) = active.borrow_mut().as_mut() {
            let count = state.counts.entry(state.family).or_default();
            count.canonical_calls += 1;
            count.canonical_bytes += bytes as u64;
        }
    });
}
#[cfg(test)]
pub(super) fn observe_work_package_hash(starts: u64, completions: u64, bytes: usize) {
    WORK_PACKAGE_ROOT_WORK.with(|active| {
        if let Some(state) = active.borrow_mut().as_mut() {
            let count = state.counts.entry(state.family).or_default();
            count.hash_starts += starts;
            count.hash_completions += completions;
            count.hash_bytes += bytes as u64;
        }
    });
}

pub(super) fn digest(value: &Value) -> Result<Sha256Digest, Error> {
    keelume_model::canonicalize_json_value_v1(value)
        .map(|bytes| {
            #[cfg(test)]
            observe_work_package_canonical(bytes.len());
            let root = crate::compile::sha256(&bytes);
            #[cfg(test)]
            observe_work_package_hash(1, 1, bytes.len());
            root
        })
        .map_err(|e| Error::live(Code::CanonicalizationFailure, e.to_string()))
}
fn require(condition: bool, detail: &str) -> Result<(), Error> {
    if condition {
        Ok(())
    } else {
        Err(Error::live(Code::BehaviorContractIncomplete, detail))
    }
}
fn unique<T: Serialize>(values: &[T], detail: &str) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for value in values {
        let bytes = keelume_model::canonicalize_json_value_v1(&json!(value))
            .map_err(|e| Error::live(Code::CanonicalizationFailure, e.to_string()))?;
        require(seen.insert(bytes), detail)?;
    }
    Ok(())
}

/// Complete sources originate in CoverageCompiler. Each unique assignment's
/// membership is computed once; this subset does not expand its originals.
pub(super) fn required_sources(
    context: &WorkPackageSpecPlanContextV1,
    work_package: &keelume_model::WorkPackageId,
) -> Result<Vec<crate::planning::coverage::PlanCommitmentSourceV1>, Error> {
    require(
        context
            .coverage
            .work_packages
            .iter()
            .any(|row| &row.work_package_id == work_package),
        "WorkPackage is absent from the approved Plan",
    )?;
    let facts = super::live_plan_facts::WorkPackagePlanFactsV2::from_context(context)?;
    let sources = super::live_plan_facts::WorkPackagePlanSourcesV4::new(facts, work_package)?;
    Ok(sources.iter().cloned().collect())
}

fn scenario_members(ids: &[ValidatedText], scenarios: &BTreeSet<String>) -> Result<(), Error> {
    require(!ids.is_empty(), "scenario membership must not be empty")?;
    unique(ids, "duplicate scenario reference")?;
    for id in ids {
        if !scenarios.contains(id.as_str()) {
            return Err(Error::live(
                Code::BehaviorReferenceMismatch,
                "unknown scenario reference",
            ));
        }
    }
    Ok(())
}

fn validate_basis_refs(
    basis: &[WorkPackageBehaviorBasisRefV1],
    sources: &[&crate::planning::coverage::PlanCommitmentSourceV1],
    contract: &WorkPackageBehaviorContractV1,
) -> Result<(), Error> {
    require(!basis.is_empty(), "behavior basis must not be empty")?;
    unique(basis, "duplicate behavior basis reference")?;
    for reference in basis {
        let present = match reference {
            WorkPackageBehaviorBasisRefV1::PlanSource { source_id } => {
                sources.iter().any(|row| &row.id == source_id)
            }
            WorkPackageBehaviorBasisRefV1::External { basis_id } => contract
                .external_bases
                .iter()
                .any(|row| &row.id == basis_id),
            WorkPackageBehaviorBasisRefV1::ExistingBehavior { basis_id } => contract
                .existing_behavior_bases
                .iter()
                .any(|row| &row.id == basis_id),
        };
        if !present {
            return Err(Error::live(
                Code::BehaviorReferenceMismatch,
                "unknown or out-of-scope behavior basis",
            ));
        }
    }
    Ok(())
}
fn non_applicability(
    justification: &WorkPackageNonApplicabilityV1,
    sources: &[&crate::planning::coverage::PlanCommitmentSourceV1],
    contract: &WorkPackageBehaviorContractV1,
    scenarios: &BTreeSet<String>,
) -> Result<(), Error> {
    validate_basis_refs(&justification.basis, sources, contract)?;
    scenario_members(&justification.witness_scenario_ids, scenarios)
}

/// Join the already-derived source and formal binding to this scenario's own
/// witness. Independent complete unions cannot prove this local connection.
fn validate_source_witnesses(
    context: &WorkPackageSpecPlanContextV1,
    candidate: &WorkPackageSpecRevision,
    bindings: &[WorkPackageSpecMilestoneBindingV1],
    plan_sources: &super::live_plan_facts::WorkPackagePlanSourcesV4,
    source: &crate::planning::coverage::PlanCommitmentSourceV1,
    scenario_ids: &[ValidatedText],
) -> Result<(), Error> {
    let definition_ids = plan_sources.source_definition_ids(&source.id);
    if definition_ids.is_empty() {
        return Err(Error::live(
            Code::BasisMismatch,
            "derived source has no scoped responsibility definition",
        ));
    }
    // Resolve every exact target, including all normative own/use bindings.
    // A use names only its consumer definition: provider requirement refs do
    // not become the consumer's owned requirement or formal delivery binding.
    let source_bindings = definition_ids
        .iter()
        .map(|id| {
            let definition = context
                .coverage
                .responsibility_definitions
                .iter()
                .flatten()
                .find(|definition| {
                    &definition.id == id && definition.scope.contains(&candidate.work_package_id)
                })
                .ok_or_else(|| {
                    Error::live(
                        Code::BasisMismatch,
                        "derived source has no scoped responsibility definition",
                    )
                })?;
            bindings
                .iter()
                .find(|binding| {
                    binding.definition_id == definition.id
                        && binding.definition_root == definition.root
                })
                .ok_or_else(|| {
                    Error::live(
                        Code::BasisMismatch,
                        "derived source has no exact formal Verification binding",
                    )
                })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    // Preserve the direct owned-requirement edge for ordinary responsibility
    // sources. Uses/purposes need their own exact V->AC chain, not ownership of
    // the provider requirements named inside their bounded original view.
    let required_requirement = if source.key["kind"] == "responsibility_source"
        && source.key["source_ref"]["kind"] == "requirement"
    {
        candidate
            .owned_requirements
            .iter()
            .find(|id| json!(id) == source.key["source_ref"]["requirement_id"])
    } else {
        None
    };
    let contract = candidate.behavior_contract.as_ref().ok_or_else(|| {
        Error::live(
            Code::BehaviorContractIncomplete,
            "live WorkPackage requires behavior_contract",
        )
    })?;
    for id in scenario_ids {
        let scenario = contract
            .scenarios
            .iter()
            .find(|scenario| &scenario.id == id)
            .ok_or_else(|| {
                Error::live(Code::BehaviorReferenceMismatch, "unknown source scenario")
            })?;
        let connected = source_bindings.iter().all(|binding| {
            candidate
                .verifications
                .iter()
                .filter(|verification| {
                    scenario.verification_ids.contains(&verification.id)
                        && binding.verification_ids.contains(&verification.id)
                })
                .any(|verification| {
                    candidate.acceptance.iter().any(|acceptance| {
                        scenario.acceptance_ids.contains(&acceptance.id)
                            && verification.acceptance_ids.contains(&acceptance.id)
                            && required_requirement.is_none_or(|requirement| {
                                acceptance.requirement_ids.contains(requirement)
                            })
                    })
                })
        });
        require(
            connected,
            "applicable source scenario lacks its own bound Verification and AC/requirement witness",
        )?;
    }
    Ok(())
}

pub(super) fn obligation(
    key: Value,
    basis: impl Into<WorkPackageBehaviorBasisV1>,
    slots: &[WorkPackageSpecReviewSlotV1],
) -> Result<WorkPackageBehaviorObligationV1, Error> {
    let basis = basis.into();
    let mut roots = WorkPackageComposedRootsV2::default();
    let root = roots.obligation(&key, &basis, slots)?;
    drop(roots);
    Ok(WorkPackageBehaviorObligationV1 {
        key,
        basis,
        required_slots: slots.to_vec(),
        obligation_root: root,
    })
}
pub(super) fn obligation_root_v2(
    key: &Value,
    basis_root: &Sha256Digest,
    slots: &[WorkPackageSpecReviewSlotV1],
) -> Result<Sha256Digest, Error> {
    digest(&json!({
        "algorithm":"keelume.work_package.behavior-obligation.v2","key":key,
        "basis_root":basis_root,"required_slots":slots
    }))
}
fn derived_risk(
    context: &WorkPackageSpecPlanContextV1,
    candidate: &WorkPackageSpecRevision,
    contract: &WorkPackageBehaviorContractV1,
) -> Vec<WorkPackageSpecRiskFlagV1> {
    use WorkPackageBehaviorEffectV1 as Effect;
    use WorkPackageSpecRiskFlagV1 as Flag;
    let mut flags = BTreeSet::new();
    if context.plan.requirements.iter().any(|row| {
        row.owner_work_package_id == candidate.work_package_id
            && row.kind == keelume_model::RequirementKind::Governance
    }) {
        flags.insert(Flag::Authority);
    }
    if candidate
        .verifications
        .iter()
        .any(|row| row.tier == keelume_model::VerificationTier::Runtime)
    {
        flags.insert(Flag::Runtime);
    }
    for effect in contract.scenarios.iter().flat_map(|row| &row.effects) {
        match effect {
            Effect::Identity | Effect::Authority | Effect::Gate | Effect::Eligibility => {
                flags.insert(Flag::Authority);
            }
            Effect::Delete | Effect::ExternalInterface | Effect::SecurityIntegrity => {
                flags.insert(Flag::SecurityIntegrity);
            }
            Effect::Receipt => {
                flags.insert(Flag::FalseGreen);
            }
            Effect::History | Effect::Migration => {
                flags.insert(Flag::Migration);
            }
            Effect::Packaging => {
                flags.insert(Flag::Packaging);
            }
            Effect::Runtime => {
                flags.insert(Flag::Runtime);
            }
            Effect::Mutation | Effect::Error => {}
        }
    }
    flags.into_iter().collect()
}

pub(super) fn compile(
    context: &WorkPackageSpecPlanContextV1,
    candidate: &WorkPackageSpecRevision,
    risk: &WorkPackageSpecRiskDeclarationV1,
    bindings: &[MilestoneVerificationBindingDraftV1],
    maintenance: Option<&super::context::WorkPackageMaintenancePermitV1>,
    known_plan_facts: Option<&super::live_plan_facts::WorkPackagePlanFactsTableV4>,
) -> Result<WorkPackageCandidateCoverageV1, Error> {
    let contract = candidate.behavior_contract.as_ref().ok_or_else(|| {
        Error::live(
            Code::BehaviorContractIncomplete,
            "live WorkPackage requires behavior_contract",
        )
    })?;
    require(
        candidate.semantic_inventory.is_none(),
        "live WorkPackage rejects semantic_inventory",
    )?;
    let mut checked_workset = candidate.clone();
    super::state::normalize_workset_policy(&mut checked_workset)?;
    if let Some(policy) = &candidate.workset_policy {
        unique(&policy.effective_rules, "duplicate workset selector")?;
    }
    let derived = derived_risk(context, candidate, contract);
    if derived.iter().any(|flag| !risk.flags.contains(flag)) {
        return Err(Error::live(
            Code::RiskUnderdeclared,
            "declared risk omits an objective Plan, effect or Verification lower bound",
        ));
    }
    let formal =
        super::compiler::live_formal_preflight(context, candidate, risk, bindings, maintenance)?;
    // One complete compiler universe feeds admission and retained selectors.
    // Reuse an existing exact original only after complete provenance/content equality.
    require(
        context
            .coverage
            .work_packages
            .iter()
            .any(|row| row.work_package_id == candidate.work_package_id),
        "WorkPackage is absent from the approved Plan",
    )?;
    if context.coverage.responsibility_definitions.is_none() {
        // Preserve the existing unclassified admission refusal and its owner code.
        required_sources(context, &candidate.work_package_id)?;
    }
    let plan_facts = match known_plan_facts {
        Some(known) => known.from_context(context)?,
        None => super::live_plan_facts::WorkPackagePlanFactsV2::from_context(context)?,
    };
    let plan_sources = super::live_plan_facts::WorkPackagePlanSourcesV4::new(
        plan_facts,
        &candidate.work_package_id,
    )?;
    let sources = plan_sources.iter().collect::<Vec<_>>();
    require(
        !sources.is_empty(),
        "WorkPackage has no classified required responsibility source",
    )?;
    unique(
        &contract
            .sources
            .iter()
            .map(|row| &row.source_id)
            .collect::<Vec<_>>(),
        "duplicate Plan source mapping",
    )?;
    let required = sources
        .iter()
        .map(|row| row.id.clone())
        .collect::<BTreeSet<_>>();
    require(
        required
            == contract
                .sources
                .iter()
                .map(|row| row.source_id.clone())
                .collect(),
        "source mappings differ from the owner-derived required set",
    )?;
    unique(
        &contract
            .external_bases
            .iter()
            .map(|row| &row.id)
            .collect::<Vec<_>>(),
        "duplicate external basis ID",
    )?;
    unique(
        &contract
            .existing_behavior_bases
            .iter()
            .map(|row| &row.id)
            .collect::<Vec<_>>(),
        "duplicate existing-behavior basis ID",
    )?;
    for row in &contract.external_bases {
        if row.excerpt.is_empty()
            || crate::compile::sha256(row.excerpt.as_bytes()) != row.excerpt_digest
        {
            return Err(Error::live(
                Code::BehaviorBasisMismatch,
                "external basis requires a nonempty exact excerpt with its matching digest",
            ));
        }
    }
    for row in &contract.existing_behavior_bases {
        if row.original_text.is_empty()
            || crate::compile::sha256(row.original_text.as_bytes()) != row.original_digest
        {
            return Err(Error::live(
                Code::BehaviorBasisMismatch,
                "existing-behavior basis requires a nonempty exact original with its matching digest",
            ));
        }
    }
    require(
        !contract.scenarios.is_empty(),
        "live WorkPackage needs stable behavior scenarios",
    )?;
    unique(
        &contract
            .scenarios
            .iter()
            .map(|row| &row.id)
            .collect::<Vec<_>>(),
        "duplicate scenario ID",
    )?;
    let mut scenarios = BTreeSet::new();
    let mut covered_acceptance = BTreeSet::new();
    let mut covered_verification = BTreeSet::new();
    let mut external_used = BTreeSet::new();
    let mut existing_used = BTreeSet::new();
    for scenario in &contract.scenarios {
        unique(&scenario.preconditions, "duplicate precondition")?;
        unique(&scenario.effects, "duplicate scenario effect")?;
        unique(&scenario.acceptance_ids, "duplicate scenario AC")?;
        unique(
            &scenario.verification_ids,
            "duplicate scenario Verification",
        )?;
        require(
            !scenario.acceptance_ids.is_empty() && !scenario.verification_ids.is_empty(),
            "scenario requires AC and Verification",
        )?;
        let acceptance = scenario
            .acceptance_ids
            .iter()
            .map(|id| {
                candidate
                    .acceptance
                    .iter()
                    .find(|row| &row.id == id)
                    .ok_or_else(|| {
                        Error::live(Code::BehaviorReferenceMismatch, "unknown scenario AC")
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let verification = scenario
            .verification_ids
            .iter()
            .map(|id| {
                candidate
                    .verifications
                    .iter()
                    .find(|row| &row.id == id)
                    .ok_or_else(|| {
                        Error::live(
                            Code::BehaviorReferenceMismatch,
                            "unknown scenario Verification",
                        )
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        require(
            acceptance.iter().all(|ac| {
                verification
                    .iter()
                    .any(|v| v.acceptance_ids.contains(&ac.id))
            }) && verification.iter().all(|v| {
                scenario
                    .acceptance_ids
                    .iter()
                    .any(|id| v.acceptance_ids.contains(id))
            }),
            "scenario AC/Verification witnesses are disconnected",
        )?;
        covered_acceptance.extend(scenario.acceptance_ids.iter().cloned());
        covered_verification.extend(scenario.verification_ids.iter().cloned());
        for basis in &scenario.basis {
            match basis {
                WorkPackageBehaviorBasisRefV1::External { basis_id } => {
                    external_used.insert(basis_id.clone());
                }
                WorkPackageBehaviorBasisRefV1::ExistingBehavior { basis_id } => {
                    existing_used.insert(basis_id.clone());
                }
                _ => {}
            }
        }
        validate_basis_refs(&scenario.basis, &sources, contract)?;
        scenarios.insert(scenario.id.as_str().to_owned());
    }
    require(
        covered_acceptance
            == candidate
                .acceptance
                .iter()
                .map(|row| row.id.clone())
                .collect(),
        "AC absent from behavior scenarios",
    )?;
    require(
        covered_verification
            == candidate
                .verifications
                .iter()
                .map(|row| row.id.clone())
                .collect(),
        "Verification absent from behavior scenarios",
    )?;
    require(
        external_used
            == contract
                .external_bases
                .iter()
                .map(|row| row.id.clone())
                .collect(),
        "external legal-use basis lacks scenario witness",
    )?;
    require(
        existing_used
            == contract
                .existing_behavior_bases
                .iter()
                .map(|row| row.id.clone())
                .collect(),
        "existing legal-use basis lacks scenario witness",
    )?;
    let slots = &formal.required_slots;
    let mut obligation_keys = Vec::new();
    for id in &scenarios {
        obligation_keys.push(json!({"kind":"scenario","id":id}));
    }
    for mapping in &contract.sources {
        let source = sources
            .iter()
            .find(|row| row.id == mapping.source_id)
            .expect("exact source set checked");
        let actual = contract.scenarios.iter().filter(|scenario| scenario.basis.iter().any(|reference|
            matches!(reference,WorkPackageBehaviorBasisRefV1::PlanSource { source_id } if source_id == &mapping.source_id))).map(|row| row.id.clone()).collect::<BTreeSet<_>>();
        match &mapping.applicability {
            WorkPackageSourceApplicabilityV1::Applicable { scenario_ids } => {
                scenario_members(scenario_ids, &scenarios)?;
                require(
                    actual == scenario_ids.iter().cloned().collect(),
                    "source and scenario mappings disagree",
                )?;
                validate_source_witnesses(
                    context,
                    candidate,
                    &formal.bindings,
                    &plan_sources,
                    source,
                    scenario_ids,
                )?;
            }
            WorkPackageSourceApplicabilityV1::NotApplicable { justification } => {
                require(
                    actual.is_empty(),
                    "source cannot be both scenario basis and N/A",
                )?;
                non_applicability(justification, &sources, contract, &scenarios)?;
            }
        }
        // N/A keeps this source obligation and the formal responsibility binding.
        obligation_keys.push(json!({"kind":"plan_source","id":source.id}));
    }
    let mut partitions = BTreeSet::new();
    let mut partition_scenarios = BTreeMap::new();
    let mut partition_decisions = BTreeMap::new();
    let mut decisions_by_id = BTreeSet::new();
    match &contract.decisions {
        WorkPackageBehaviorDecisionsV1::NotApplicable { justification } => {
            non_applicability(justification, &sources, contract, &scenarios)?;
            obligation_keys.push(json!({"kind":"decision_applicability"}));
        }
        WorkPackageBehaviorDecisionsV1::Applicable { decisions } => {
            require(
                !decisions.is_empty(),
                "applicable decisions must not be empty",
            )?;
            unique(
                &decisions.iter().map(|row| &row.id).collect::<Vec<_>>(),
                "duplicate decision ID",
            )?;
            for decision in decisions {
                require(
                    !decision.partitions.is_empty(),
                    "decision requires declared result partitions",
                )?;
                for partition in &decision.partitions {
                    scenario_members(&partition.scenario_ids, &scenarios)?;
                    require(
                        partitions.insert(partition.id.clone()),
                        "partition ID must be globally unique",
                    )?;
                    partition_scenarios
                        .insert(partition.id.clone(), partition.scenario_ids.clone());
                    partition_decisions.insert(partition.id.clone(), decision.id.clone());
                    obligation_keys.push(json!({"kind":"partition","id":partition.id}));
                }
                decisions_by_id.insert(decision.id.clone());
                obligation_keys.push(json!({"kind":"decision","id":decision.id}));
            }
        }
    }
    let mut interactions = Vec::new();
    match &contract.interactions {
        WorkPackageBehaviorInteractionsV1::NotApplicable { justification } => {
            non_applicability(justification, &sources, contract, &scenarios)?;
            obligation_keys.push(json!({"kind":"interaction_applicability"}));
            // No decision disappears behind a global N/A label. Its complete
            // partition inputs retain an explicit applicability obligation.
            for id in &decisions_by_id {
                obligation_keys.push(json!({"kind":"decision_interaction_applicability","id":id}));
            }
        }
        WorkPackageBehaviorInteractionsV1::Applicable {
            interactions: declarations,
            ..
        } => {
            require(
                !declarations.is_empty(),
                "applicable interactions must not be empty",
            )?;
            unique(
                &declarations.iter().map(|row| &row.id).collect::<Vec<_>>(),
                "duplicate interaction ID",
            )?;
            let mut covered_decisions = BTreeSet::new();
            for interaction in declarations {
                unique(
                    &interaction.participant_partition_ids,
                    "duplicate interaction participant",
                )?;
                unique(
                    &interaction.verification_ids,
                    "duplicate interaction Verification",
                )?;
                require(
                    !interaction.participant_partition_ids.is_empty()
                        && !interaction.verification_ids.is_empty(),
                    "interaction requires participant partitions and Verification",
                )?;
                interaction
                    .participant_partition_ids
                    .iter()
                    .map(|id| {
                        partitions.contains(id).then_some(()).ok_or_else(|| {
                            Error::live(
                                Code::BehaviorReferenceMismatch,
                                "unknown interaction partition",
                            )
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                covered_decisions.extend(
                    interaction
                        .participant_partition_ids
                        .iter()
                        .map(|id| partition_decisions[id].clone()),
                );
                scenario_members(&interaction.scenario_ids, &scenarios)?;
                require(
                    interaction.participant_partition_ids.iter().all(|id| {
                        partition_scenarios[id]
                            .iter()
                            .any(|scenario| interaction.scenario_ids.contains(scenario))
                    }),
                    "interaction omits a participant witness",
                )?;
                interaction
                    .verification_ids
                    .iter()
                    .map(|id| {
                        candidate
                            .verifications
                            .iter()
                            .find(|row| &row.id == id)
                            .ok_or_else(|| {
                                Error::live(
                                    Code::BehaviorReferenceMismatch,
                                    "unknown interaction Verification",
                                )
                            })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let rows = contract
                    .scenarios
                    .iter()
                    .filter(|row| interaction.scenario_ids.contains(&row.id))
                    .collect::<Vec<_>>();
                require(
                    rows.iter().all(|row| {
                        row.verification_ids
                            .iter()
                            .any(|id| interaction.verification_ids.contains(id))
                    }) && interaction
                        .verification_ids
                        .iter()
                        .all(|id| rows.iter().any(|row| row.verification_ids.contains(id))),
                    "interaction scenario/Verification members disagree",
                )?;
                obligation_keys.push(json!({"kind":"interaction","id":interaction.id}));
                interactions.push(interaction.id.clone());
            }
            require(
                covered_decisions == decisions_by_id,
                "declared decision has no interaction coverage",
            )?;
            obligation_keys.push(json!({"kind":"interaction_selection"}));
        }
    }
    unique(
        &contract
            .method_limits
            .iter()
            .map(|row| &row.out_of_scope)
            .collect::<Vec<_>>(),
        "duplicate method limit",
    )?;
    for limit in &contract.method_limits {
        require(
            candidate.out_of_scope.contains(&limit.out_of_scope),
            "method limit is absent from formal out_of_scope",
        )?;
        validate_basis_refs(&limit.basis, &sources, contract)?;
        obligation_keys.push(json!({"kind":"method_limit","out_of_scope":limit.out_of_scope}));
    }
    unique(
        &contract
            .unfinished_capabilities
            .iter()
            .map(|row| &row.statement)
            .collect::<Vec<_>>(),
        "duplicate unfinished capability",
    )?;
    for unfinished in &contract.unfinished_capabilities {
        unique(&unfinished.source_ids, "duplicate unfinished source")?;
        unique(&unfinished.stop_conditions, "duplicate unfinished stop")?;
        unique(&unfinished.acceptance_ids, "duplicate unfinished AC")?;
        require(
            !unfinished.source_ids.is_empty()
                && unfinished.source_ids.iter().all(|id| required.contains(id)),
            "unfinished capability requires retained source obligations",
        )?;
        require(
            !unfinished.stop_conditions.is_empty() || !unfinished.acceptance_ids.is_empty(),
            "unfinished capability requires formal stop or AC",
        )?;
        require(
            unfinished
                .stop_conditions
                .iter()
                .all(|stop| candidate.stop_conditions.contains(stop))
                && unfinished
                    .acceptance_ids
                    .iter()
                    .all(|id| covered_acceptance.contains(id)),
            "unfinished capability references missing stop or AC",
        )?;
        obligation_keys
            .push(json!({"kind":"unfinished_capability","statement":unfinished.statement}));
    }
    obligation_keys.push(json!({"kind":"objective_risk"}));
    obligation_keys
        .sort_by_cached_key(|key| serde_json::to_string(key).expect("finite obligation key"));
    interactions.sort();

    // These are checked original inputs for root composition, not a retained
    // authority record. No placeholder interaction root is emitted or trusted.
    let root_inputs = WorkPackageBehaviorFactsV1 {
        candidate: candidate.clone(),
        plan_sources,
        objective_risk: json!({"declared":formal.risk,"derived_flags":derived,"risk_root":formal.risk_root}),
        interaction_roots: Vec::new(),
    };
    let mut roots = WorkPackageBehaviorRootsV2::new(&root_inputs);
    let interaction_roots = interactions
        .into_iter()
        .map(|id| {
            let guarantee_root = roots.projection(
                &WorkPackageFactProjectionV1::InteractionGuarantee(id.clone()),
            )?;
            let full_basis_root = roots.projection(
                &WorkPackageFactProjectionV1::InteractionFullBasis(id.clone()),
            )?;
            Ok(WorkPackageInteractionRootsV1 {
                interaction_id: id,
                guarantee_root,
                full_basis_root,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let obligation_roots = obligation_keys
        .into_iter()
        .map(|key| {
            let basis_root =
                roots.projection(&WorkPackageFactProjectionV1::Obligation(key.clone()))?;
            let root = obligation_root_v2(&key, &basis_root, slots)?;
            Ok((key, root))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    drop(roots);
    let facts = WorkPackageBehaviorFactsV1::new(
        root_inputs.candidate,
        root_inputs.plan_sources,
        root_inputs.objective_risk,
        interaction_roots,
    )?;
    let obligations = obligation_roots
        .into_iter()
        .map(|(key, obligation_root)| {
            Ok(WorkPackageBehaviorObligationV1 {
                basis: WorkPackageBehaviorBasisV1::obligation(Arc::clone(&facts), key.clone())?,
                key,
                required_slots: slots.to_vec(),
                obligation_root,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let interactions = facts
        .interaction_roots
        .iter()
        .map(|row| {
            Ok(WorkPackageInteractionBasisV1 {
                interaction_id: row.interaction_id.clone(),
                guarantee: WorkPackageBehaviorBasisV1::guarantee(
                    Arc::clone(&facts),
                    row.interaction_id.clone(),
                )?,
                guarantee_root: row.guarantee_root.clone(),
                full_basis: WorkPackageBehaviorBasisV1::full_basis(
                    Arc::clone(&facts),
                    row.interaction_id.clone(),
                )?,
                full_basis_root: row.full_basis_root.clone(),
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let behavior_roots = obligations.iter().map(|row| json!({
        "key":row.key,"required_slots":row.required_slots,"obligation_root":row.obligation_root
    })).collect::<Vec<_>>();
    let coverage_root = digest(&json!({
        "algorithm":"keelume.work_package.coverage.v2","plan_provenance":context.provenance,
        "plan_coverage_root":context.coverage.coverage_root,"semantic_digest":formal.semantic_digest,
        "risk":formal.risk,"derived_risk_flags":derived,"risk_class":formal.risk_class,
        "required_slots":formal.required_slots,"milestone_bindings":formal.bindings,
        "formal_obligations":formal.obligations,"behavior_obligations":behavior_roots,
        "interactions":interactions.iter().map(interaction_value).collect::<Vec<_>>()
    }))?;
    Ok(WorkPackageCandidateCoverageV1 {
        facts,
        semantic_digest: formal.semantic_digest,
        risk: formal.risk,
        derived_risk_flags: derived,
        risk_class: formal.risk_class,
        required_slots: formal.required_slots,
        milestone_bindings: formal.bindings,
        formal_obligations: formal.obligations,
        behavior_obligations: obligations,
        interactions,
        coverage_root,
    })
}
