use crate::{
    AttemptStartQuoteV1, AttemptWorkspaceReceiptV1, CapsuleErrorCodeV1, CapsuleErrorV1,
    CapsuleService, Engine, PendingStartCapsuleV1,
};

use super::PlanTransitionProjectionV1;

#[derive(Clone, Copy, Debug, Default)]
pub struct PlanTransitionService;

impl PlanTransitionService {
    /// Assemble a capsule from the same checked effective projection and quote.
    /// This binds their semantic observations, not external freshness or start
    /// eligibility; execution still performs its existing fresh owner gates.
    ///
    /// The lower assembly function cannot bypass this binding from another crate.
    /// ```compile_fail
    /// # fn unchecked(engine: &keelume_engine::Engine,
    /// # workspace: &keelume_engine::AttemptWorkspaceReceiptV1,
    /// # quote: keelume_engine::AttemptStartQuoteV1) {
    /// keelume_engine::CapsuleService::prepare_pending_from_quote(engine, workspace, quote);
    /// # }
    /// ```
    pub fn pending_capsule_from_facts(
        engine: &Engine,
        projection: &PlanTransitionProjectionV1,
        workspace: &AttemptWorkspaceReceiptV1,
        quote: AttemptStartQuoteV1,
    ) -> Result<PendingStartCapsuleV1, CapsuleErrorV1> {
        Self::pending_capsule(engine, projection, workspace, quote, None)
    }

    pub(crate) fn pending_capsule_from_prepared(
        engine: &Engine,
        projection: &PlanTransitionProjectionV1,
        prepared: &crate::attempt::PreparedStartQuote,
    ) -> Result<PendingStartCapsuleV1, CapsuleErrorV1> {
        Self::pending_capsule(
            engine,
            projection,
            &prepared.workspace_receipt,
            prepared.quote.clone(),
            prepared
                .continuation
                .as_ref()
                .map(|basis| basis.base_commit()),
        )
    }

    fn pending_capsule(
        engine: &Engine,
        projection: &PlanTransitionProjectionV1,
        workspace: &AttemptWorkspaceReceiptV1,
        quote: AttemptStartQuoteV1,
        delivery_base: Option<&keelume_model::GitCommitId>,
    ) -> Result<PendingStartCapsuleV1, CapsuleErrorV1> {
        let binding = PendingCapsuleBinding {
            project: projection.project_id(),
            plan: projection.target_plan_ref(),
            active_root: projection.target_active_root(),
            attempt_root: projection.attempt_state_root(),
            rows: projection.rows(),
        };
        let semantic = binding.check(&engine.compiled().active_root, &quote)?;
        let pending =
            CapsuleService::prepare_pending_from_quote(engine, workspace, quote, delivery_base)?;
        check_pending_semantic(pending, semantic)
    }

    pub(crate) fn pending_capsule_from_current_facts(
        compilation: &crate::CurrentCompilation,
        projection: &super::PlanTransitionCurrentV1,
        workspace: &AttemptWorkspaceReceiptV1,
        quote: AttemptStartQuoteV1,
    ) -> Result<PendingStartCapsuleV1, CapsuleErrorV1> {
        let binding = PendingCapsuleBinding {
            project: projection.project_id(),
            plan: projection.target_plan_ref(),
            active_root: projection.target_active_root(),
            attempt_root: projection.attempt_state_root(),
            rows: projection.rows(),
        };
        let semantic = binding.check(compilation.active_root(), &quote)?;
        let pending =
            CapsuleService::prepare_pending_from_current_quote(compilation, workspace, quote)?;
        check_pending_semantic(pending, semantic)
    }
}

/// The same binder for Full and compact presentation; no owner callbacks.
struct PendingCapsuleBinding<'a> {
    project: &'a keelume_model::ProjectId,
    plan: &'a keelume_model::PlanRef,
    active_root: &'a keelume_model::Sha256Digest,
    attempt_root: &'a keelume_model::Sha256Digest,
    rows: &'a [super::EffectiveWorkPackageRowV1],
}
impl<'a> PendingCapsuleBinding<'a> {
    fn check(
        &self,
        active_root: &keelume_model::Sha256Digest,
        quote: &AttemptStartQuoteV1,
    ) -> Result<&'a keelume_model::Sha256Digest, CapsuleErrorV1> {
        let mismatch = || CapsuleErrorV1::local(CapsuleErrorCodeV1::UpstreamAuthority, None);
        let proof = self
            .rows
            .iter()
            .find(|row| row.work_package_id() == &quote.work_package_spec_ref().work_package_id)
            .and_then(|row| row.work_package_spec().as_ref())
            .ok_or_else(mismatch)?;
        if self.project != quote.project_id()
            || self.plan != quote.plan_ref()
            || self.active_root != active_root
            || self.attempt_root != quote.expected_state_root()
            || proof.target_plan_ref() != quote.plan_ref()
            || proof.work_package_spec_ref() != quote.work_package_spec_ref()
            || proof.effective_work_package_spec_root() != quote.work_package_spec_readiness_root()
        {
            return Err(mismatch());
        }
        Ok(proof.work_package_spec_semantic_digest())
    }
}
fn check_pending_semantic(
    pending: PendingStartCapsuleV1,
    semantic: &keelume_model::Sha256Digest,
) -> Result<PendingStartCapsuleV1, CapsuleErrorV1> {
    if pending.capsule().work_package_spec_semantic_digest() != semantic {
        return Err(CapsuleErrorV1::local(
            CapsuleErrorCodeV1::UpstreamAuthority,
            None,
        ));
    }
    Ok(pending)
}
