//! Exact retries bind reloaded observations to a completed historical fold.
use super::{state::*, *};
use keelume_model::artifact::PublishedArtifact;
use keelume_model::event::{EventReceipt, StoredEvent};
use keelume_model::{ActorRef, Sha256Digest};
impl ReplayedWorkPackageSpecEventV1 {
    /// Select the retained event artifact without allowing a caller to select
    /// an unrelated event under this completed historical fold.
    pub fn artifact_reference(
        &self,
        event: &StoredEvent,
    ) -> Result<Option<keelume_model::artifact::ArtifactRef>, WorkPackageSpecErrorV1> {
        if self.event() != event {
            return Err(wire::invalid_event(event));
        }
        wire::event_artifact_reference(event)
    }

    pub fn matches_workspace_header(
        &self,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
        actor: &ActorRef,
        expected: &Sha256Digest,
        binding: &keelume_model::WorkspaceBinding,
    ) -> Result<bool, WorkPackageSpecErrorV1> {
        self.matches_header(
            event,
            artifact,
            actor,
            expected,
            &roots::workspace_binding_digest(binding)?,
        )
    }

    pub fn existing_workspace_receipt(
        &self,
        replay: &WorkPackageSpecReplayV1,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
        binding: &keelume_model::WorkspaceBinding,
        envelope: &WorkPackageSpecCommandEnvelopeV1,
    ) -> Result<Option<WorkPackageSpecCommandReceiptV1>, WorkPackageSpecErrorV1> {
        self.existing_envelope_receipt(
            replay,
            event,
            artifact,
            &roots::workspace_binding_digest(binding)?,
            &envelope.operation_id,
            &envelope.actor,
            &envelope.expected_state_root,
            &envelope.mutation_quote_root,
            envelope.confirmation.as_ref(),
            &envelope.command,
            envelope.modern.as_ref().map(|m| &m.command_intent_digest),
        )
    }

    pub fn historical_workspace_receipt(
        &self,
        replay: &WorkPackageSpecReplayV1,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
        binding: &keelume_model::WorkspaceBinding,
        envelope: &WorkPackageSpecCommandEnvelopeV1,
        quote: &WorkPackageSpecMutationQuoteV1,
    ) -> Result<Option<WorkPackageSpecCommandReceiptV1>, WorkPackageSpecErrorV1> {
        self.historical_receipt(
            replay,
            event,
            artifact,
            &roots::workspace_binding_digest(binding)?,
            envelope,
            quote,
        )
    }
    fn decoded_reloaded(
        &self,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<wire::DecodedEvent, WorkPackageSpecErrorV1> {
        let decoded = wire::decode_event(event, artifact)?;
        if self.event() != event {
            return Err(wire::invalid_event(event));
        }
        Ok(decoded)
    }
    pub fn validate_reloaded(
        &self,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        self.decoded_reloaded(event, artifact)?;
        Ok(())
    }
    pub fn matches_header(
        &self,
        _event: &StoredEvent,
        _artifact: Option<&PublishedArtifact>,
        _actor: &ActorRef,
        _expected: &Sha256Digest,
        _binding: &Sha256Digest,
    ) -> Result<bool, WorkPackageSpecErrorV1> {
        // Retired event binding is not a DeclaredRef conversion or an Exact path.
        Err(wire::not_yet_migrated())
    }
    #[allow(clippy::too_many_arguments)]
    pub fn existing_envelope_receipt(
        &self,
        _replay: &WorkPackageSpecReplayV1,
        _event: &StoredEvent,
        _artifact: Option<&PublishedArtifact>,
        _binding_digest: &Sha256Digest,
        _operation_id: &Sha256Digest,
        _actor: &ActorRef,
        _expected_state_root: &Sha256Digest,
        _mutation_quote_root: &Sha256Digest,
        _confirmation: Option<&WorkPackageSpecHumanConfirmationV1>,
        _command: &WorkPackageSpecCommandV1,
        _command_intent_digest: Option<&Sha256Digest>,
    ) -> Result<Option<WorkPackageSpecCommandReceiptV1>, WorkPackageSpecErrorV1> {
        // Retired event binding is not a DeclaredRef conversion or an Exact path.
        Err(wire::not_yet_migrated())
    }
    pub fn historical_receipt(
        &self,
        replay: &WorkPackageSpecReplayV1,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
        binding: &Sha256Digest,
        envelope: &WorkPackageSpecCommandEnvelopeV1,
        quote: &WorkPackageSpecMutationQuoteV1,
    ) -> Result<Option<WorkPackageSpecCommandReceiptV1>, WorkPackageSpecErrorV1> {
        self.decoded_reloaded(event, artifact)?;
        if replay.retained_event().map(|retained| retained.event()) != Some(self.event()) {
            return Err(WorkPackageSpecErrorV1::upstream("store_operation_index"));
        }
        historical_receipt(
            event,
            artifact,
            binding,
            envelope,
            quote,
            replay.state.stats.clone(),
        )
    }
}

impl super::replay::WorkPackageSpecPublicationSuccessorV1 {
    /// Only a completed original-cut transition can use the shared matcher.
    /// A locator or structural HistoryBasis cannot produce this capability.
    pub fn historical_workspace_receipt(
        &self,
        artifact: Option<&PublishedArtifact>,
        binding: &keelume_model::WorkspaceBinding,
        envelope: &WorkPackageSpecCommandEnvelopeV1,
        quote: &WorkPackageSpecMutationQuoteV1,
    ) -> Result<Option<WorkPackageSpecCommandReceiptV1>, WorkPackageSpecErrorV1> {
        historical_receipt(
            self.event(),
            artifact,
            &roots::workspace_binding_digest(binding)?,
            envelope,
            quote,
            self.stats.clone(),
        )
    }
}

impl super::replay::WorkPackageSpecPublicationBeforeV1 {
    /// Durable observations only. This cannot admit a new operation or prove
    /// today's native source; historical matching still checks the full seal.
    pub fn historical_metadata(
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<Option<WorkPackageSpecModernMetadataV3>, WorkPackageSpecErrorV1> {
        Ok(wire::decode_event(event, artifact)?.modern_metadata())
    }
    /// Decode only: the returned request does not validate a transition.
    pub fn historical_command(
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<WorkPackageSpecCommandV1, WorkPackageSpecErrorV1> {
        Ok(wire::decode_event(event, artifact)?.command)
    }

    /// Header matching is a rejection aid only, not a completed event proof.
    pub fn historical_header_matches(
        _event: &StoredEvent,
        _artifact: Option<&PublishedArtifact>,
        _actor: &ActorRef,
        _expected: &Sha256Digest,
        _binding: &keelume_model::WorkspaceBinding,
    ) -> Result<bool, WorkPackageSpecErrorV1> {
        // Retired event binding is not a DeclaredRef conversion or an Exact path.
        Err(wire::not_yet_migrated())
    }
}

fn historical_receipt(
    _event: &StoredEvent,
    _artifact: Option<&PublishedArtifact>,
    _binding: &Sha256Digest,
    _envelope: &WorkPackageSpecCommandEnvelopeV1,
    _quote: &WorkPackageSpecMutationQuoteV1,
    _stats: WorkPackageSpecStatsV1,
) -> Result<Option<WorkPackageSpecCommandReceiptV1>, WorkPackageSpecErrorV1> {
    // Retired event binding is not a DeclaredRef conversion or an Exact path.
    Err(wire::not_yet_migrated())
}

#[cfg(test)]
mod retired_binding_contract {
    use super::*;

    #[test]
    fn unknown_work_package_spec_namespace_cannot_match_empty_snapshot_source() {
        let (project, genesis) = crate::project_bootstrap::test_observation::genesis("P");
        let facts = || WorkPackageSpecReplayEventFactsV1 {
            event_artifact: None,
            plan_context: None,
            previous_frozen_artifact: None,
            frozen_artifact: None,
        };
        let replay = || {
            WorkPackageSpecReplayV1::new(project.id.clone())
                .unwrap()
                .append_event(&genesis, facts())
                .unwrap()
                .finish()
                .unwrap()
        };
        let semantic = WorkPackageSpecSemanticWitnessProjectionV1::new(replay())
            .finish()
            .unwrap();
        let approval = WorkPackageSpecApprovalProjectionV1::new(replay())
            .finish()
            .unwrap();
        semantic
            .validate_event_source(std::slice::from_ref(&genesis))
            .unwrap();
        approval
            .validate_event_source(std::slice::from_ref(&genesis))
            .unwrap();
        // Raw suffixes exercise owner-scoped source identity, not Store validity.
        let successor = |action: &str| StoredEvent {
            sequence: genesis.sequence + 1,
            previous_digest: Some(genesis.event_digest.clone()),
            operation_id: crate::compile::sha256(
                format!("work_package-source-operation:{action}").as_bytes(),
            ),
            event_digest: crate::compile::sha256(
                format!("work_package-source-event:{action}").as_bytes(),
            ),
            action: keelume_model::ValidatedText::new(action).unwrap(),
            subjects: vec![],
            artifacts: vec![],
            payload: keelume_model::canonical::CanonicalPayload::new(b"{}".to_vec()).unwrap(),
            ..genesis.clone()
        };
        for action in [
            "keelume.work_package_spec.unknown",
            "keelume.work_package_spec.draft.saved.v2",
        ] {
            let event = successor(action);
            assert!(!WorkPackageSpecReplayV1::is_work_package_spec_action(
                action
            ));
            assert!(replay().append_event(&event, facts()).is_err());
            let history = [genesis.clone(), event];
            assert!(semantic.validate_event_source(&history).is_err());
            assert!(approval.validate_event_source(&history).is_err());
        }
        let unrelated = [
            genesis.clone(),
            successor("keelume.work_package_specs.unknown"),
        ];
        semantic.validate_event_source(&unrelated).unwrap();
        approval.validate_event_source(&unrelated).unwrap();
    }

    #[test]
    fn retired_work_package_spec_binding_refuses_decode_replay_historical_and_receipt() {
        use crate::work_package_spec::pure_test_support::{
            artifact_values, digest_number, planning_actor, record_values,
        };
        let (project, genesis) = crate::project_bootstrap::test_observation::genesis("P");
        let facts = || WorkPackageSpecReplayEventFactsV1 {
            event_artifact: None,
            plan_context: None,
            previous_frozen_artifact: None,
            frozen_artifact: None,
        };
        let replay = WorkPackageSpecReplayV1::new(project.id.clone())
            .unwrap()
            .append_event(&genesis, facts())
            .unwrap()
            .finish()
            .unwrap();
        let candidate =
            crate::work_package_spec::tests::candidate(1, keelume_model::DeclarationState::Draft);
        assert!(
            replay
                .state()
                .records(&candidate.work_package_id)
                .is_empty()
        );
        assert!(
            replay
                .state()
                .latest_approved(&candidate.work_package_id)
                .is_none()
        );
        assert_eq!(replay.state().stats().replayed_events, 1);
        let mut artifact = artifact_values(&candidate);
        artifact.reference.generation_id = genesis.generation_id.clone();
        let mut record = record_values(&candidate, crate::work_package_spec::tests::risk());
        record.artifact_ref = artifact.reference.clone();
        record.record_root = roots::record_root(&record).unwrap();
        let command = WorkPackageSpecCommandV1::SaveDraft {
            plan_ref: record.plan_ref.clone(),
            previous: None,
            candidate: candidate.clone(),
            risk: record.risk.clone(),
            milestone_bindings: vec![],
            markdown_body: artifact.markdown_body.clone(),
        };
        // A plain pure quote and record, never an ApprovedPlanContext or a
        // completed publication, retained only as old wire input to denial.
        let quote = crate::work_package_spec::quote::scope_for_candidate(
            candidate.clone(),
            None,
            None,
            WorkPackageSpecStatsV1::default(),
        )
        .unwrap()
        .finish(
            planning_actor(),
            replay.state().state_root().clone(),
            &command,
            None,
            None,
        )
        .unwrap();
        let envelope = WorkPackageSpecCommandEnvelopeV1 {
            modern: None,
            operation_id: digest_number(400),
            actor: planning_actor(),
            expected_state_root: replay.state().state_root().clone(),
            mutation_quote_root: quote.mutation_quote_root.clone(),
            confirmation: None,
            command,
        };
        let mut next = replay.state().clone();
        apply_record(&mut next, record.clone()).unwrap();
        recompute_state_root(&mut next).unwrap();
        let payload = wire::encode_payload(wire::PayloadParts {
            command_intent_digest: None,
            action: wire::SAVE_DRAFT,
            operation_id: &envelope.operation_id,
            actor: &envelope.actor,
            request_digest: &digest_number(401),
            expected_state_root: &envelope.expected_state_root,
            resulting_state_root: next.state_root(),
            event_workspace_binding_digest: &record.event_workspace_binding_digest,
            work_package_spec_ref: &record.work_package_spec_ref,
            artifact_ref: Some(&record.artifact_ref),
            mutation_quote: &quote,
            human_confirmation: None,
            human_confirmation_root: None,
            record: Some(&record),
            review_coverage_root: None,
            review_result: None,
            correction_authorization: None,
            approval_authorization: None,
        })
        .unwrap();
        let event = StoredEvent {
            sequence: 2,
            previous_digest: Some(genesis.event_digest.clone()),
            operation_id: envelope.operation_id.clone(),
            actor: keelume_model::DeclaredRef::new("engine-retired-work_package-spec").unwrap(),
            action: keelume_model::ValidatedText::new(wire::SAVE_DRAFT).unwrap(),
            subjects: vec![keelume_model::ObjectRef::WorkPackageSpecRevision {
                work_package_id: candidate.work_package_id.clone(),
                revision: candidate.revision,
            }],
            artifacts: vec![artifact.reference.clone()],
            payload,
            ..genesis
        };
        let reject = |error: WorkPackageSpecErrorV1| {
            assert_eq!(
                error.code,
                WorkPackageSpecErrorCodeV1::UpstreamContractViolation
            );
            assert!(error.detail.contains("not_yet_migrated:"));
        };
        reject(
            wire::decode_event(&event, Some(&artifact))
                .err()
                .expect("decoder must refuse"),
        );
        reject(
            wire::event_artifact_reference(&event)
                .err()
                .expect("selector must refuse"),
        );
        reject(
            WorkPackageSpecPublicationBeforeV1::historical_metadata(&event, Some(&artifact))
                .err()
                .expect("historical metadata must refuse"),
        );
        reject(
            WorkPackageSpecPublicationBeforeV1::historical_command(&event, Some(&artifact))
                .err()
                .expect("historical command must refuse"),
        );
        let commit = keelume_model::GitCommitId::new("1".repeat(40)).unwrap();
        let binding = keelume_model::WorkspaceBinding {
            project_id: project.id,
            canonical_root: keelume_model::OpaqueLocator::new("/engine/canonical").unwrap(),
            implementation_root: keelume_model::OpaqueLocator::new("/engine/implementation")
                .unwrap(),
            git_common_dir: keelume_model::OpaqueLocator::new("/engine/git").unwrap(),
            head: keelume_model::GitHead::Detached {
                commit: commit.clone(),
            },
            base_commit: commit,
        };
        reject(
            WorkPackageSpecPublicationBeforeV1::historical_header_matches(
                &event,
                Some(&artifact),
                &envelope.actor,
                &envelope.expected_state_root,
                &binding,
            )
            .err()
            .expect("header cannot silently mismatch"),
        );
        reject(
            historical_receipt(
                &event,
                Some(&artifact),
                &record.event_workspace_binding_digest,
                &envelope,
                &quote,
                WorkPackageSpecStatsV1::default(),
            )
            .err()
            .expect("historical receipt is neither Missing nor Exact"),
        );
        wire::retired_binding_contract::assert_retired_request_binding_refused(
            &event, &envelope, &quote, &record,
        );
        crate::work_package_spec::replay::retired_binding_contract::assert_retired_record_bindings_refused(
            &replay, &event, &artifact, &envelope, &quote, &record,
        );
        reject(
            replay
                .append_event(&event, facts())
                .err()
                .expect("old owner event cannot produce an empty replay"),
        );
    }
}
