//! Plain policy inputs only: no ApprovedPlanContext, owner source or event history.
use super::{
    WorkPackageSpecRevisionEdgeV1, WorkPackageSpecRevisionRecordV1,
    WorkPackageSpecRiskDeclarationV1, roots,
};
use keelume_model::{ActorId, ActorRef, WorkPackageSpecRevision};

pub(crate) fn planning_actor() -> ActorRef {
    ActorRef {
        session_id: ActorId::new("session-A").unwrap(),
        agent_id: None,
    }
}
pub(crate) fn digest_number(value: u64) -> keelume_model::Sha256Digest {
    keelume_model::Sha256Digest::new(format!("sha256:{value:064x}")).unwrap()
}
pub(crate) fn artifact_values(
    candidate: &WorkPackageSpecRevision,
) -> keelume_model::artifact::PublishedArtifact {
    let payload =
        keelume_model::declaration::DeclarationPayload::WorkPackageSpec(candidate.clone());
    let semantic = crate::Compiler::semantic_projection(&payload).unwrap();
    keelume_model::artifact::PublishedArtifact {
        work_package_candidate_publication: None,
        plan_candidate_publication: None,
        project_init: None,
        reference: keelume_model::artifact::ArtifactRef {
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            generation_id: keelume_model::GenerationId::new(digest_number(999).as_str()).unwrap(),
            path: format!(
                "work_packages/{}/{}.md",
                candidate.work_package_id.as_str(),
                candidate.revision.get()
            ),
            raw_digest: digest_number(980),
            content_digest: digest_number(981),
            semantic_digest: crate::compile::sha256(&semantic),
        },
        payload,
        semantic_json: keelume_model::canonical::CanonicalJson::new(semantic).unwrap(),
        markdown_body: "# Synthetic WorkPackageSpec policy value\n".into(),
    }
}
pub(crate) fn record_values(
    candidate: &WorkPackageSpecRevision,
    risk: WorkPackageSpecRiskDeclarationV1,
) -> WorkPackageSpecRevisionRecordV1 {
    let artifact = artifact_values(candidate);
    let risk_root =
        roots::risk_root(&risk, &[], super::WorkPackageSpecRiskClassV1::Standard, &[]).unwrap();
    let mut record = WorkPackageSpecRevisionRecordV1 {
        participant_basis: None,
        plan_ref: keelume_model::PlanRef {
            plan_id: keelume_model::PlanId::new("P").unwrap(),
            revision: keelume_model::Revision::new(1).unwrap(),
        },
        work_package_spec_ref: keelume_model::WorkPackageSpecRef {
            work_package_id: candidate.work_package_id.clone(),
            revision: candidate.revision,
        },
        state: candidate.state,
        artifact_ref: artifact.reference,
        semantic_digest: roots::semantic_digest(candidate).unwrap(),
        risk,
        risk_root,
        milestone_bindings: Vec::new(),
        binding_roots: Vec::new(),
        preparer: None,
        correction_authorization_root: None,
        approval_authorization_root: None,
        event_workspace_binding_digest: digest_number(982),
        previous: None,
        revision_edge: WorkPackageSpecRevisionEdgeV1::Create,
        human_confirmation_root: None,
        record_root: keelume_model::Sha256Digest::zero(),
    };
    record.record_root = roots::record_root(&record).unwrap();
    record
}
