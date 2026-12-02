//! Claim admission and observation persistence. This module never starts a process.
use super::EvidenceErrorV1 as Error;
use super::live::{
    ContentMap, EvidenceCurrentV1, EvidenceEventReadV1, ManifestReads, Phase, PhaseData,
    PreparedEvidencePhaseV1, ResolvedEvidenceEventV1, VerificationRunV1, capture, profile, root,
    value,
};
use super::live_wire::{
    EvidenceCommandV1, EvidenceInputObservationV1, EvidenceLaunchObservationV1,
    EvidenceNativeObservationV1, EvidenceProcessObservationV1, VerificationManifestV1,
    VerificationResultV1, VerificationRunRequestV1, invalid,
};
use crate::attempt::live::{
    AttemptCurrentCutV1, AttemptEvidenceClaimAdmissionV1, AttemptEvidenceClaimKindV1,
};
use keelume_model::canonical::CanonicalPayload;
use keelume_model::current::profile::{CurrentOwner, CurrentProfile};
use keelume_model::current::{CurrentContentV1, CurrentEventPayload, OwnerDelta, OwnerRoot};
use keelume_model::event::{EventReceipt, OperationAddress, StoredEvent};
use keelume_model::workspace::CapsuleWorkspaceFactsV1;
use keelume_model::{ObjectRef, Sha256Digest};
use serde_json::json;

pub(super) fn launch_matches(
    command: &EvidenceCommandV1,
    launch: &EvidenceLaunchObservationV1,
) -> Result<(), Error> {
    command.validate()?;
    if launch.pid.is_some()
        || launch.spawn_error.is_some()
        || !std::path::Path::new(&launch.executable).is_absolute()
        || !std::path::Path::new(&launch.cwd).is_absolute()
        || launch.argv != command.argv
        || launch.environment != command.environment
        || launch.executable_digest != command.executable_digest
    {
        return Err(invalid(
            "prepared launch differs from its fixed command declaration",
        ));
    }
    Ok(())
}
fn check_admission(
    request: &VerificationRunRequestV1,
    admission: &AttemptEvidenceClaimAdmissionV1<'_>,
    kind: AttemptEvidenceClaimKindV1,
) -> Result<(), Error> {
    if admission.kind() != kind
        || admission.record().id() != &request.attempt_id
        || admission.record().project_id() != &request.project_id
        || admission.record().generation_id() != &request.generation_id
        || admission.record().root() != &request.expected_record_root
        || admission.record().binding_root() != &request.expected_binding_root
        || admission.candidate().root() != &request.expected_fixed_candidate_root
        || admission.record().implementer_reference() != &request.actor_reference
    {
        return Err(invalid(
            "Evidence claim differs from the fresh Attempt-owned admission",
        ));
    }
    Ok(())
}
fn check_prefix(
    p: &CurrentProfile,
    roots: &[OwnerRoot],
    cut: &AttemptCurrentCutV1,
    evidence_root: &Sha256Digest,
) -> Result<(), Error> {
    let actual = AttemptCurrentCutV1::from_roots(p, cut.sequence, cut.event_digest.clone(), roots)
        .map_err(|e| invalid(e.to_string()))?;
    if actual != *cut || root(roots, CurrentOwner::Evidence)? != evidence_root {
        return Err(invalid("Evidence claim uses another current prefix"));
    }
    Ok(())
}
impl EvidenceCurrentV1 {
    /// Only an observed normal process exit with complete capture may start an
    /// adapter. A nonzero exit may still be parsed; timeout, cancellation and
    /// unknown execution keep their actual non-PASS observation without another
    /// launch. This is a capture prerequisite, not fresh Attempt admission.
    pub fn native_allows_adapter_claim(native: &EvidenceNativeObservationV1) -> bool {
        native.process.termination == "exited"
            && native.process.child_reaped
            && native.process.stdout.complete()
            && native.process.stderr.complete()
    }

    /// Read-only observation check shared with the sole applicability policy.
    /// This result is not a claim admission or a process capability.
    pub fn validate_claim_inputs(
        manifest: &VerificationManifestV1,
        observed: &[EvidenceInputObservationV1],
    ) -> Result<(), Error> {
        if !super::live_policy::inputs_match(manifest.read_set(), observed) {
            return Err(invalid(
                "fresh claim inputs differ from the fixed candidate manifest",
            ));
        }
        Ok(())
    }
    /// Caller holds the canonical writer and a freshly guarded workspace. The
    /// result is an intended canonical stage, never a spawn capability.
    pub fn prepare_native_claim(
        &self,
        p: &CurrentProfile,
        before_roots: &[OwnerRoot],
        request: &VerificationRunRequestV1,
        manifest: &VerificationManifestV1,
        admission: &AttemptEvidenceClaimAdmissionV1<'_>,
        workspace: &CapsuleWorkspaceFactsV1,
        current_inputs: &[EvidenceInputObservationV1],
        launch: &EvidenceLaunchObservationV1,
        launch_binding_root: &Sha256Digest,
    ) -> Result<PreparedEvidencePhaseV1, Error> {
        profile(p)?;
        let request = VerificationRunRequestV1::from_value(value(request)?)?;
        check_admission(&request, admission, AttemptEvidenceClaimKindV1::Native)?;
        check_prefix(p, before_roots, admission.cut(), &self.root)?;
        admission
            .validate_workspace(workspace)
            .map_err(|e| invalid(e.to_string()))?;
        if &request.expected != admission.cut()
            || request.expected_evidence_root != self.root
            || self.run(&request.operation_key()).is_some()
            || &request.manifest_digest != manifest.digest()
        {
            return Err(invalid("native claim request is stale or already reserved"));
        }
        launch_matches(manifest.native(), launch)?;
        Self::validate_claim_inputs(manifest, current_inputs)?;
        let request_content = capture(value(&request)?)?;
        let source =
            std::str::from_utf8(manifest.source_bytes()).map_err(|e| invalid(e.to_string()))?;
        let manifest_content =
            capture(json!({"schema_version":1,"kind":"evidence_manifest_source","source":source}))?;
        let phase = Phase {
            schema_version: 1,
            kind: "evidence_phase".into(),
            operation: request.operation_key(),
            sequence: admission
                .cut()
                .sequence
                .checked_add(1)
                .ok_or_else(|| invalid("Evidence sequence overflow"))?,
            previous_phase: None,
            data: PhaseData::NativeClaim {
                request: request_content.reference().clone(),
                manifest: manifest_content.reference().clone(),
                admission_root: admission.root().clone(),
                admission_cut: value(admission.cut())?,
                submission_root: admission.submission().root().clone(),
                obligation_binding_root: admission.obligation_binding_root().clone(),
                candidate_commit: admission.candidate().commit().as_str().to_owned(),
                launch: launch.clone(),
                launch_binding_root: launch_binding_root.clone(),
            },
        };
        let manifests = ManifestReads::generated(&manifest_content, manifest)?;
        self.prepare_phase(
            p,
            before_roots,
            phase,
            vec![request_content, manifest_content],
            manifests,
        )
    }
    /// Saves the native observation and admits a new adapter claim together.
    /// If admission fails the caller saves the true observation via prepare_final.
    pub fn prepare_adapter_claim(
        &self,
        p: &CurrentProfile,
        before_roots: &[OwnerRoot],
        request: &VerificationRunRequestV1,
        expected_phase_root: &Sha256Digest,
        native: &EvidenceNativeObservationV1,
        admission: &AttemptEvidenceClaimAdmissionV1<'_>,
        workspace: &CapsuleWorkspaceFactsV1,
        current_inputs: &[EvidenceInputObservationV1],
        launch: &EvidenceLaunchObservationV1,
        launch_binding_root: &Sha256Digest,
    ) -> Result<PreparedEvidencePhaseV1, Error> {
        profile(p)?;
        check_admission(request, admission, AttemptEvidenceClaimKindV1::Adapter)?;
        check_prefix(p, before_roots, admission.cut(), &self.root)?;
        admission
            .validate_workspace(workspace)
            .map_err(|e| invalid(e.to_string()))?;
        let run = self.match_run(request, expected_phase_root)?;
        if run.phase() != "native_claimed" || run.submission_root() != admission.submission().root()
        {
            return Err(invalid(
                "adapter claim uses another submitted obligation binding",
            ));
        }
        launch_matches(run.manifest().adapter(), launch)?;
        Self::validate_claim_inputs(run.manifest(), current_inputs)?;
        // Native nonzero exit remains a fact an adapter may parse. Unknown or
        // unbounded native execution cannot start another process.
        native.process.validate()?;
        if !Self::native_allows_adapter_claim(native) {
            return Err(invalid("adapter claim requires a completed native capture"));
        }
        let phase = Phase {
            schema_version: 1,
            kind: "evidence_phase".into(),
            operation: request.operation_key(),
            sequence: admission
                .cut()
                .sequence
                .checked_add(1)
                .ok_or_else(|| invalid("Evidence sequence overflow"))?,
            previous_phase: Some(expected_phase_root.clone()),
            data: PhaseData::AdapterClaim {
                admission_root: admission.root().clone(),
                admission_cut: value(admission.cut())?,
                native: native.clone(),
                launch: launch.clone(),
                launch_binding_root: launch_binding_root.clone(),
            },
        };
        self.prepare_phase(p, before_roots, phase, Vec::new(), ManifestReads::default())
    }
    /// Explicit canonical-only save of actual capture. No workspace or original
    /// cut equality is required and no new launch claim is produced here.
    pub fn prepare_final(
        &self,
        p: &CurrentProfile,
        before_roots: &[OwnerRoot],
        current_sequence: u64,
        request: &VerificationRunRequestV1,
        expected_phase_root: &Sha256Digest,
        native: Option<&EvidenceNativeObservationV1>,
        adapter: Option<&EvidenceProcessObservationV1>,
        neutral: Option<&VerificationResultV1>,
        neutral_error: Option<&str>,
        reason: &str,
    ) -> Result<PreparedEvidencePhaseV1, Error> {
        profile(p)?;
        keelume_model::current::check_roots(p, before_roots).map_err(|e| invalid(e.to_string()))?;
        if root(before_roots, CurrentOwner::Evidence)? != &self.root {
            return Err(invalid(
                "canonical-only Evidence save has stale owner roots",
            ));
        }
        self.match_run(request, expected_phase_root)?;
        let phase = Phase {
            schema_version: 1,
            kind: "evidence_phase".into(),
            operation: request.operation_key(),
            sequence: current_sequence
                .checked_add(1)
                .ok_or_else(|| invalid("Evidence sequence overflow"))?,
            previous_phase: Some(expected_phase_root.clone()),
            data: PhaseData::Final {
                native: native.cloned(),
                adapter: adapter.cloned(),
                neutral: neutral.cloned(),
                neutral_error: neutral_error.map(str::to_owned),
                reason: reason.to_owned(),
            },
        };
        self.prepare_phase(p, before_roots, phase, Vec::new(), ManifestReads::default())
    }
    fn match_run(
        &self,
        request: &VerificationRunRequestV1,
        expected_phase_root: &Sha256Digest,
    ) -> Result<&VerificationRunV1, Error> {
        let run = self
            .run(&request.operation_key())
            .ok_or_else(|| invalid("Evidence observation has no canonical native claim"))?;
        if run.request() != request || run.latest_phase_root() != expected_phase_root {
            return Err(invalid(
                "Evidence request or phase binding differs from the retained run",
            ));
        }
        Ok(run)
    }
    pub(super) fn prepare_phase(
        &self,
        p: &CurrentProfile,
        before_roots: &[OwnerRoot],
        phase: Phase,
        mut contents: Vec<CurrentContentV1>,
        mut manifests: ManifestReads,
    ) -> Result<PreparedEvidencePhaseV1, Error> {
        profile(p)?;
        keelume_model::current::check_roots(p, before_roots).map_err(|e| invalid(e.to_string()))?;
        if root(before_roots, CurrentOwner::Evidence)? != &self.root {
            return Err(invalid("Evidence phase preparation has stale roots"));
        }
        let phase_content = capture(value(&phase)?)?;
        let delta=OwnerDelta{owner:CurrentOwner::Evidence,delta_version:1,
            payload:CanonicalPayload::from_value(json!({"schema_version":1,"kind":"evidence_phase_delta","phase":phase_content.reference()})).map_err(|e|invalid(e.to_string()))?};
        contents.push(phase_content.clone());
        let map = ContentMap::verified(&contents);
        let mut next = self.clone();
        next.append_phase(phase.clone(), phase_content.clone(), &map, &mut manifests)?;
        let run = next
            .run(&phase.operation)
            .ok_or_else(|| invalid("prepared Evidence phase was not appended"))?;
        let first_result=CanonicalPayload::from_value(json!({"schema_version":1,"kind":phase.action(),"operation":phase.operation,
            "attempt_id":run.request().attempt_id,"native_claim_sequence":run.native_claim_sequence(),"sequence":phase.sequence,
            "phase_root":phase_content.reference().digest(),"completion":if run.completion_known(){"known"}else{"unknown"},
            "pending":run.pending(),"phase":run.phase(),"request_reference":run.request_content.reference(),
            "manifest_reference":run.manifest_content.reference(),"evidence_verdict":"not_evaluated"})).map_err(|e|invalid(e.to_string()))?;
        Ok(PreparedEvidencePhaseV1 {
            next,
            phase,
            contents,
            delta,
            first_result,
            before_roots: before_roots.to_vec(),
        })
    }
    pub fn apply_current_event(
        &self,
        p: &CurrentProfile,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
        originals: &ResolvedEvidenceEventV1,
        before_roots: &[OwnerRoot],
        admission: Option<&AttemptEvidenceClaimAdmissionV1<'_>>,
    ) -> Result<Self, Error> {
        profile(p)?;
        payload
            .validate_against(p, Some(before_roots))
            .map_err(|e| invalid(e.to_string()))?;
        let read = EvidenceEventReadV1::from_payload(p, payload)?;
        if read.delta != originals.read.delta {
            return Err(invalid("Evidence originals belong to another event"));
        }
        let phase = &originals.phase;
        let map = ContentMap::verified(&originals.contents);
        let request = match &phase.data {
            PhaseData::NativeClaim { request, .. } => VerificationRunRequestV1::from_value(
                map.get(request)?.payload().as_value().clone(),
            )?,
            _ => self
                .run(&phase.operation)
                .ok_or_else(|| invalid("Evidence tail lacks its claimed run"))?
                .request()
                .clone(),
        };
        if event.schema_version != 1
            || event.protocol != keelume_model::NG_PROTOCOL
            || event.generation_id != self.generation_id
            || event.sequence != phase.sequence
            || event.operation_id != request.operation_id
            || event.actor != request.actor_reference
            || event.action.as_str() != phase.action()
            || event.subjects
                != vec![ObjectRef::Attempt {
                    attempt_id: request.attempt_id.clone(),
                }]
            || !event.artifacts.is_empty()
            || payload.route.as_str() != "evidence.run"
            || payload.operation_address != phase.address()
            || payload.request_fingerprint != request.fingerprint()?
        {
            return Err(invalid(
                "Evidence event header differs from its exact run phase",
            ));
        }
        match &phase.data {
            PhaseData::NativeClaim {
                admission_root,
                admission_cut,
                ..
            }
            | PhaseData::AdapterClaim {
                admission_root,
                admission_cut,
                ..
            } => {
                let a = admission.ok_or_else(|| {
                    invalid("claim replay requires fresh prefix-owned Attempt admission")
                })?;
                let kind = if matches!(phase.data, PhaseData::NativeClaim { .. }) {
                    AttemptEvidenceClaimKindV1::Native
                } else {
                    AttemptEvidenceClaimKindV1::Adapter
                };
                check_admission(&request, a, kind)?;
                check_prefix(p, before_roots, a.cut(), &self.root)?;
                if a.root() != admission_root
                    || value(a.cut())? != *admission_cut
                    || a.cut().sequence.checked_add(1) != Some(event.sequence)
                    || event.previous_digest.as_ref() != Some(&a.cut().event_digest)
                {
                    return Err(invalid(
                        "claim replay admission is not the exact prior prefix",
                    ));
                }
            }
            PhaseData::Final { .. } => {
                if admission.is_some() {
                    return Err(invalid("final capture cannot carry a new claim admission"));
                }
            }
        }
        let mut new_contents = Vec::new();
        if let PhaseData::NativeClaim {
            request, manifest, ..
        } = &phase.data
        {
            new_contents.push(map.get(request)?);
            new_contents.push(map.get(manifest)?);
        }
        let prepared = self.prepare_phase(
            p,
            before_roots,
            phase.clone(),
            new_contents,
            ManifestReads::default(),
        )?;
        if prepared.event_payload(p)? != *payload || prepared.delta != read.delta {
            return Err(invalid("Evidence tail is not its exact owner transition"));
        }
        Ok(prepared.next)
    }
    /// Historical Exact uses the located phase and receipt, never current spawn
    /// eligibility. A missing original for a retained stage is data loss.
    pub fn lookup_operation(
        &self,
        p: &CurrentProfile,
        request: &VerificationRunRequestV1,
        address: &OperationAddress,
        located: Option<(&StoredEvent, &CurrentEventPayload, &ResolvedEvidenceEventV1)>,
    ) -> Result<Option<(CanonicalPayload, EventReceipt)>, Error> {
        profile(p)?;
        if address.operation() != &request.operation_key()
            || request.project_id != self.project.id
            || request.generation_id != self.generation_id
        {
            return Err(invalid("Evidence lookup identity mismatch"));
        }
        let Some((event, payload, originals)) = located else {
            if self.run(&request.operation_key()).is_some_and(|r| {
                r.phases
                    .iter()
                    .any(|(phase, _)| &phase.address() == address)
            }) {
                return Err(invalid(
                    "retained Evidence stage lacks its canonical original",
                ));
            }
            return Ok(None);
        };
        let read = EvidenceEventReadV1::from_payload(p, payload)?;
        if &payload.operation_address != address
            || payload.request_fingerprint != request.fingerprint()?
            || read.delta != originals.read.delta
            || originals.phase.operation != request.operation_key()
            || originals.phase.sequence != event.sequence
            || originals.phase.address() != *address
            || event.action.as_str() != originals.phase.action()
            || event.operation_id != request.operation_id
            || event.actor != request.actor_reference
            || event.generation_id != request.generation_id
            || event.protocol != keelume_model::NG_PROTOCOL
            || event.schema_version != 1
            || payload.route.as_str() != "evidence.run"
            || event.subjects
                != vec![ObjectRef::Attempt {
                    attempt_id: request.attempt_id.clone(),
                }]
            || !event.artifacts.is_empty()
        {
            return Err(invalid(
                "Evidence operation conflicts with the located canonical phase",
            ));
        }
        if matches!(originals.phase.data, PhaseData::NativeClaim { .. })
            && originals.request(self)? != *request
        {
            return Err(invalid(
                "located native claim carries a different complete request",
            ));
        }
        Ok(Some((
            payload.first_result.clone(),
            EventReceipt::from(event),
        )))
    }
}
