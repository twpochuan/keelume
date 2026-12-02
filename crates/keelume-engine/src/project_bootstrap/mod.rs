mod current;
mod error;
mod model;
mod policy;
mod retirement;

pub use current::{BootstrapCurrentV2, OperationEpochStatus};
pub use error::{ProjectBootstrapErrorCodeV1, ProjectBootstrapErrorV1};
pub use model::{BootstrapInitRequest, ProjectBootstrapReceiptV1};
pub use policy::PreparedProjectBootstrapV1;
pub use retirement::{
    BootstrapRetirementReceiptV1, BootstrapRetirementRequestV1, BootstrapRetirementSubjectV1,
    DeclaredBootstrapRetirementV1, PreparedBootstrapRetirementV1,
};

// Shared only by direct Engine owner-boundary tests. These are caller observations,
// not Store-produced bytes, hash-chain validation, a lease, or downstream authority.
#[cfg(test)]
pub(crate) mod test_observation {
    use super::BootstrapInitRequest;
    use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
    use keelume_model::event::{EventReceipt, StoredEvent};
    use keelume_model::{Project, Sha256Digest};
    use std::collections::BTreeMap;

    pub(crate) fn genesis(project_id: &str) -> (Project, StoredEvent) {
        let digest = |value: u64| Sha256Digest::new(format!("sha256:{value:064x}")).unwrap();
        let request = BootstrapInitRequest::from_json(
            &serde_json::to_vec(&serde_json::json!({
                "protocol": keelume_model::NG_PROTOCOL, "schema_version": 2,
                "generation_id": null, "operation_epoch": null,
                "operation_id": digest(1),
                "project": {"schema_version":1, "id":project_id, "name":project_id},
                "actor_reference": "engine-bootstrap-observation",
                "markdown_body": "# Bootstrap owner observation\n",
                "provenance": [],
            }))
            .unwrap(),
        )
        .unwrap();
        let prepared = request.prepare().unwrap();
        let reference = ArtifactRef {
            protocol: prepared.protocol().into(),
            generation_id: prepared.generation_id().clone(),
            path: ".keelume/project.md".into(),
            raw_digest: digest(2),
            content_digest: digest(3),
            semantic_digest: crate::compile::sha256(prepared.semantic_json().as_bytes()),
        };
        let published = PublishedArtifact {
            reference: reference.clone(),
            work_package_candidate_publication: None,
            plan_candidate_publication: None,
            project_init: Some(prepared.project_init()),
            payload: prepared.declaration(),
            semantic_json: prepared.semantic_json().clone(),
            markdown_body: prepared.markdown_body().into(),
        };
        let event = StoredEvent {
            schema_version: 1,
            protocol: prepared.protocol().into(),
            generation_id: prepared.generation_id().clone(),
            sequence: 1,
            previous_digest: None,
            operation_id: prepared.operation_id().clone(),
            draft_digest: digest(4),
            actor: prepared.actor_reference().clone(),
            action: prepared.event_action(),
            subjects: prepared.event_subjects(),
            artifacts: vec![reference.clone()],
            payload: prepared.event_payload().unwrap(),
            event_digest: digest(5),
        };
        // The supported owner must actually complete and match Exact before a
        // downstream empty projection uses this genuine Bootstrap payload.
        let completed = prepared
            .completed_receipt(&event, &prepared.current_payload().unwrap(), &published)
            .unwrap();
        let exact = prepared
            .probe_operation(
                prepared.generation_id(),
                std::slice::from_ref(&event),
                &BTreeMap::from([(reference.path.clone(), reference)]),
                &[],
                &published,
            )
            .unwrap()
            .expect("Bootstrap owner Exact");
        assert_eq!(completed, exact);
        assert_eq!(exact.event(), &EventReceipt::from(&event));
        let keelume_model::declaration::DeclarationPayload::Project(project) =
            prepared.declaration()
        else {
            panic!("Bootstrap produces Project only");
        };
        (project, event)
    }
}
