//! Current controlled Evidence facts. Only this owner appends its phase chain.
use super::EvidenceErrorV1 as Error;
use super::live_wire::{
    self as wire, EvidenceLaunchObservationV1, EvidenceNativeObservationV1,
    EvidenceProcessObservationV1, VerificationManifestV1, VerificationResultV1,
    VerificationRunRequestV1, invalid,
};
use keelume_model::canonical::{CanonicalPayload, ContentRefV1};
use keelume_model::current::profile::{CurrentOwner, CurrentProfile};
use keelume_model::current::{
    BeforeRoots, CurrentContentV1, CurrentEventPayload, OwnerDelta, OwnerRoot, OwnerState,
};
use keelume_model::event::{OperationAddress, OperationKey};
use keelume_model::{GenerationId, Project, Sha256Digest, ValidatedText};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub(super) fn value<T: Serialize>(v: &T) -> Result<Value, Error> {
    serde_json::to_value(v).map_err(|e| invalid(e.to_string()))
}
pub(super) fn hash(v: &Value) -> Result<Sha256Digest, Error> {
    wire::digest(&keelume_model::canonicalize_json_value_v1(v).map_err(|e| invalid(e.to_string()))?)
}
pub(super) fn capture(v: Value) -> Result<CurrentContentV1, Error> {
    let payload = CanonicalPayload::from_value(v).map_err(|e| invalid(e.to_string()))?;
    let reference = ContentRefV1::new(
        wire::digest(payload.as_bytes())?,
        payload.as_bytes().len() as u64,
    )
    .map_err(|e| invalid(e.to_string()))?;
    CurrentContentV1::new(reference, payload).map_err(|e| invalid(e.to_string()))
}
pub(super) fn profile(p: &CurrentProfile) -> Result<(), Error> {
    p.validate().map_err(|e| invalid(e.to_string()))?;
    if p != &CurrentProfile::product() {
        return Err(invalid("Evidence requires the exact product owner profile"));
    }
    Ok(())
}
pub(super) fn root<'a>(
    roots: &'a [OwnerRoot],
    owner: CurrentOwner,
) -> Result<&'a Sha256Digest, Error> {
    roots
        .iter()
        .find(|r| r.owner == owner)
        .map(|r| &r.root)
        .ok_or_else(|| invalid("missing Evidence prerequisite owner root"))
}
fn checked_digest<'de, D: Deserializer<'de>>(d: D) -> Result<Sha256Digest, D::Error> {
    Sha256Digest::new(String::deserialize(d)?).map_err(D::Error::custom)
}
fn optional_digest<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Sha256Digest>, D::Error> {
    Option::<String>::deserialize(d)?
        .map(Sha256Digest::new)
        .transpose()
        .map_err(D::Error::custom)
}
fn checked_key<'de, D: Deserializer<'de>>(d: D) -> Result<OperationKey, D::Error> {
    OperationKey::from_value(Value::deserialize(d)?).map_err(D::Error::custom)
}
fn checked_reference<'de, D: Deserializer<'de>>(d: D) -> Result<ContentRefV1, D::Error> {
    ContentRefV1::from_value(Value::deserialize(d)?).map_err(D::Error::custom)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum PhaseData {
    NativeClaim {
        #[serde(deserialize_with = "checked_reference")]
        request: ContentRefV1,
        #[serde(deserialize_with = "checked_reference")]
        manifest: ContentRefV1,
        #[serde(deserialize_with = "checked_digest")]
        admission_root: Sha256Digest,
        admission_cut: Value,
        #[serde(deserialize_with = "checked_digest")]
        submission_root: Sha256Digest,
        #[serde(deserialize_with = "checked_digest")]
        obligation_binding_root: Sha256Digest,
        candidate_commit: String,
        launch: EvidenceLaunchObservationV1,
        #[serde(deserialize_with = "checked_digest")]
        launch_binding_root: Sha256Digest,
    },
    AdapterClaim {
        #[serde(deserialize_with = "checked_digest")]
        admission_root: Sha256Digest,
        admission_cut: Value,
        native: EvidenceNativeObservationV1,
        launch: EvidenceLaunchObservationV1,
        #[serde(deserialize_with = "checked_digest")]
        launch_binding_root: Sha256Digest,
    },
    Final {
        native: Option<EvidenceNativeObservationV1>,
        adapter: Option<EvidenceProcessObservationV1>,
        neutral: Option<VerificationResultV1>,
        neutral_error: Option<String>,
        reason: String,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Phase {
    pub schema_version: u64,
    pub kind: String,
    #[serde(deserialize_with = "checked_key")]
    pub operation: OperationKey,
    pub sequence: u64,
    #[serde(deserialize_with = "optional_digest")]
    pub previous_phase: Option<Sha256Digest>,
    pub data: PhaseData,
}
impl Phase {
    pub(super) fn decode(content: &CurrentContentV1) -> Result<Self, Error> {
        let phase: Self = serde_json::from_value(content.payload().as_value().clone())
            .map_err(|e| invalid(e.to_string()))?;
        if phase.schema_version != 1 || phase.kind != "evidence_phase" || phase.sequence == 0 {
            return Err(invalid("unsupported Evidence phase encoding"));
        }
        Ok(phase)
    }
    pub(super) fn address(&self) -> OperationAddress {
        match self.data {
            PhaseData::NativeClaim { .. } => {
                OperationAddress::EvidenceNativeClaim(self.operation.clone())
            }
            PhaseData::AdapterClaim { .. } => {
                OperationAddress::EvidenceAdapterClaim(self.operation.clone())
            }
            PhaseData::Final { .. } => OperationAddress::Public(self.operation.clone()),
        }
    }
    pub(super) fn action(&self) -> &'static str {
        match self.data {
            PhaseData::NativeClaim { .. } => "evidence_native_claim",
            PhaseData::AdapterClaim { .. } => "evidence_adapter_claim",
            PhaseData::Final { .. } => "evidence_run_final",
        }
    }
}

/// A checked compact record. Cloning current shares request, manifest and phases.
#[derive(Clone, Debug)]
pub struct VerificationRunV1 {
    pub(super) request: Arc<VerificationRunRequestV1>,
    pub(super) manifest: Arc<VerificationManifestV1>,
    pub(super) request_content: CurrentContentV1,
    pub(super) manifest_content: CurrentContentV1,
    pub(super) phases: Vec<(Arc<Phase>, CurrentContentV1)>,
}
impl VerificationRunV1 {
    fn current_descriptor(&self) -> Value {
        json!({"request":self.request_content.reference(),"manifest":self.manifest_content.reference(),
            "phases":self.phases.iter().map(|(_,content)|content.reference()).collect::<Vec<_>>()})
    }
    pub fn request(&self) -> &VerificationRunRequestV1 {
        &self.request
    }
    pub fn manifest(&self) -> &VerificationManifestV1 {
        &self.manifest
    }
    pub fn native_claim_sequence(&self) -> u64 {
        self.phases[0].0.sequence
    }
    pub fn claim_root(&self) -> &Sha256Digest {
        self.phases[0].1.reference().digest()
    }
    pub fn latest_phase_root(&self) -> &Sha256Digest {
        self.phases
            .last()
            .expect("nonempty phase chain")
            .1
            .reference()
            .digest()
    }
    pub fn latest_sequence(&self) -> u64 {
        self.phases.last().expect("nonempty phase chain").0.sequence
    }
    pub fn phase(&self) -> &'static str {
        match self.phases.last().expect("nonempty phase chain").0.data {
            PhaseData::NativeClaim { .. } => "native_claimed",
            PhaseData::AdapterClaim { .. } => "adapter_claimed",
            PhaseData::Final { .. } => "final",
        }
    }
    pub fn submission_root(&self) -> &Sha256Digest {
        match &self.phases[0].0.data {
            PhaseData::NativeClaim {
                submission_root, ..
            } => submission_root,
            _ => unreachable!("first phase validated"),
        }
    }
    pub fn obligation_binding_root(&self) -> &Sha256Digest {
        match &self.phases[0].0.data {
            PhaseData::NativeClaim {
                obligation_binding_root,
                ..
            } => obligation_binding_root,
            _ => unreachable!("first phase validated"),
        }
    }
    pub fn candidate_commit(&self) -> &str {
        match &self.phases[0].0.data {
            PhaseData::NativeClaim {
                candidate_commit, ..
            } => candidate_commit,
            _ => unreachable!("first phase validated"),
        }
    }
    pub fn native_observation(&self) -> Option<&EvidenceNativeObservationV1> {
        self.phases.iter().find_map(|(p, _)| match &p.data {
            PhaseData::AdapterClaim { native, .. } => Some(native),
            PhaseData::Final { native, .. } => native.as_ref(),
            _ => None,
        })
    }
    pub fn adapter_observation(&self) -> Option<&EvidenceProcessObservationV1> {
        self.phases.iter().find_map(|(p, _)| match &p.data {
            PhaseData::Final { adapter, .. } => adapter.as_ref(),
            _ => None,
        })
    }
    pub fn neutral_observation(&self) -> Option<&VerificationResultV1> {
        self.phases.iter().find_map(|(p, _)| match &p.data {
            PhaseData::Final { neutral, .. } => neutral.as_ref(),
            _ => None,
        })
    }
    pub fn final_reason(&self) -> Option<&str> {
        self.phases.iter().find_map(|(p, _)| match &p.data {
            PhaseData::Final { reason, .. } => Some(reason.as_str()),
            _ => None,
        })
    }
    /// A terminal canonical record alone is not proof that a process stopped.
    pub fn completion_known(&self) -> bool {
        let stopped =
            |p: &EvidenceProcessObservationV1| p.child_reaped || p.termination == "spawn_failed";
        self.phase() == "final"
            && self
                .native_observation()
                .is_some_and(|n| stopped(&n.process))
            && if self
                .phases
                .iter()
                .any(|(p, _)| matches!(p.data, PhaseData::AdapterClaim { .. }))
            {
                self.adapter_observation().is_some_and(stopped)
            } else {
                true
            }
    }
    pub fn pending(&self) -> bool {
        self.phase() != "final" || !self.completion_known()
    }
    pub fn run_binding_root(&self) -> Result<Option<Sha256Digest>, Error> {
        self.native_observation()
            .map(|n| Self::binding_for(self.claim_root(), n))
            .transpose()
    }
    pub fn binding_for(
        claim_root: &Sha256Digest,
        native: &EvidenceNativeObservationV1,
    ) -> Result<Sha256Digest, Error> {
        hash(
            &json!({"domain":"keelume.evidence.adapter-input.v1","native_claim_root":claim_root,"native":native}),
        )
    }
    pub fn as_json(&self) -> Result<Value, Error> {
        Ok(
            json!({"operation":self.request.operation_key(),"attempt_id":self.request.attempt_id,
            "fixed_candidate_root":self.request.expected_fixed_candidate_root,"manifest_digest":self.request.manifest_digest,
            "native_claim_sequence":self.native_claim_sequence(),"phase":self.phase(),"phase_root":self.latest_phase_root(),
            "completion":if self.completion_known(){"known"}else{"unknown"},"pending":self.pending(),
            "native":self.native_observation(),"adapter":self.adapter_observation(),"neutral":self.neutral_observation(),
            "reason":self.final_reason(),"limitations":["Cooperative host capture; not a sandbox or proof of interval immutability.","Direct-child termination does not prove descendant or external effects stopped."]}),
        )
    }
}

/// Borrowed acquisition demand, not an Evidence verdict. Every distinct
/// manifest for the actual current submitted binding remains visible.
pub struct EvidenceCurrentReadSelectionV1<'a> {
    run: &'a VerificationRunV1,
}
impl EvidenceCurrentReadSelectionV1<'_> {
    pub fn manifest_path(&self) -> &keelume_model::RepoRelativePath {
        &self.run.request().manifest_path
    }
    pub fn manifest(&self) -> &VerificationManifestV1 {
        self.run.manifest()
    }
}

#[derive(Clone, Debug)]
pub struct EvidenceCurrentV1 {
    pub(super) project: Project,
    pub(super) generation_id: GenerationId,
    pub(super) runs: BTreeMap<OperationKey, Arc<VerificationRunV1>>,
    pub(super) root: Sha256Digest,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BaseRun {
    request: Value,
    manifest: Value,
    phases: Vec<Value>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Base {
    schema_version: u64,
    kind: String,
    project_id: String,
    generation_id: String,
    runs: Vec<BaseRun>,
}
fn base(state: &OwnerState) -> Result<Base, Error> {
    if state.owner != CurrentOwner::Evidence || state.state_version != 1 {
        return Err(invalid("unsupported Evidence owner state"));
    }
    let b: Base = serde_json::from_value(state.payload.as_value().clone())
        .map_err(|e| invalid(e.to_string()))?;
    if b.schema_version != 1 || b.kind != "evidence_current" {
        return Err(invalid("unsupported Evidence current encoding"));
    }
    Ok(b)
}
pub(super) struct ContentMap<'a>(BTreeMap<Sha256Digest, &'a CurrentContentV1>);
impl<'a> ContentMap<'a> {
    /// Used only for Engine-generated contents or a closed resolved event whose
    /// ingress already verified complete bytes. This is not public admission.
    pub(super) fn verified(contents: &'a [CurrentContentV1]) -> Self {
        Self(
            contents
                .iter()
                .map(|c| (c.reference().digest().clone(), c))
                .collect(),
        )
    }
    pub(super) fn new(contents: &'a [CurrentContentV1]) -> Result<Self, Error> {
        let mut map = BTreeMap::new();
        for c in contents {
            if let Some(prior) = map.get(c.reference().digest()) {
                let prior: &&CurrentContentV1 = prior;
                if prior.reference() != c.reference() || prior.payload() != c.payload() {
                    return Err(invalid("conflicting Evidence content descriptors"));
                }
                continue;
            }
            if c.reference().byte_length() != c.payload().as_bytes().len() as u64
                || c.reference().digest() != &wire::digest(c.payload().as_bytes())?
            {
                return Err(invalid("Evidence content digest or length mismatch"));
            }
            map.insert(c.reference().digest().clone(), c);
        }
        Ok(Self(map))
    }
    pub(super) fn get(&self, reference: &ContentRefV1) -> Result<CurrentContentV1, Error> {
        let c = self
            .0
            .get(reference.digest())
            .ok_or_else(|| invalid("required Evidence content is missing"))?;
        if c.reference() != reference {
            return Err(invalid("Evidence content reference differs"));
        }
        Ok((*c).clone())
    }
}
/// Typed manifest originals shared only within one restore or phase preparation.
/// The content map still resolves every reference before this typed reuse.
#[derive(Default)]
pub(super) struct ManifestReads(BTreeMap<(Sha256Digest, u64), Arc<VerificationManifestV1>>);
impl ManifestReads {
    fn source(content: &CurrentContentV1) -> Result<&str, Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ManifestSource<'a> {
            schema_version: u64,
            kind: &'a str,
            source: &'a str,
        }
        let source = ManifestSource::deserialize(content.payload().as_value())
            .map_err(|e| invalid(e.to_string()))?;
        if source.schema_version != 1 || source.kind != "evidence_manifest_source" {
            return Err(invalid("invalid retained manifest source"));
        }
        Ok(source.source)
    }
    pub(super) fn generated(
        content: &CurrentContentV1,
        manifest: &VerificationManifestV1,
    ) -> Result<Self, Error> {
        if Self::source(content)?.as_bytes() != manifest.source_bytes() {
            return Err(invalid(
                "generated manifest differs from its complete source",
            ));
        }
        let reference = content.reference();
        let mut reads = Self::default();
        reads.0.insert(
            (reference.digest().clone(), reference.byte_length()),
            Arc::new(manifest.clone()),
        );
        Ok(reads)
    }
    fn decode(&mut self, content: &CurrentContentV1) -> Result<Arc<VerificationManifestV1>, Error> {
        let reference = content.reference();
        let key = (reference.digest().clone(), reference.byte_length());
        if let Some(manifest) = self.0.get(&key) {
            return Ok(Arc::clone(manifest));
        }
        let manifest = Arc::new(VerificationManifestV1::from_json(
            Self::source(content)?.as_bytes(),
        )?);
        self.0.insert(key, Arc::clone(&manifest));
        Ok(manifest)
    }
}
impl EvidenceCurrentV1 {
    pub const SUPPORTED_CURRENT_VERSION: u64 = 1;
    pub fn empty(
        p: &CurrentProfile,
        project: Project,
        generation_id: GenerationId,
    ) -> Result<Self, Error> {
        profile(p)?;
        let root = hash(
            &json!({"domain":"keelume.evidence.empty.v1","project_id":project.id,"generation_id":generation_id}),
        )?;
        Ok(Self {
            project,
            generation_id,
            runs: BTreeMap::new(),
            root,
        })
    }
    pub fn project(&self) -> &Project {
        &self.project
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }
    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }
    pub fn run(&self, key: &OperationKey) -> Option<&VerificationRunV1> {
        self.runs.get(key).map(Arc::as_ref)
    }
    pub fn runs(&self) -> impl Iterator<Item = &VerificationRunV1> {
        self.runs.values().map(Arc::as_ref)
    }
    pub fn pending_runs(&self) -> impl Iterator<Item = &VerificationRunV1> {
        self.runs().filter(|r| r.pending())
    }
    /// Stable full-key pagination. An unknown terminal observation remains
    /// pending; a saved phase never implies that a process has stopped.
    pub fn pending_runs_after(
        &self,
        after: Option<&OperationKey>,
        limit: usize,
    ) -> Result<Vec<&VerificationRunV1>, Error> {
        if !(1..=256).contains(&limit)
            || after.is_some_and(|key| key.generation_id != self.generation_id)
        {
            return Err(invalid(
                "pending Evidence cursor generation or limit differs",
            ));
        }
        use std::ops::Bound::{Excluded, Unbounded};
        let lower = after.map_or(Unbounded, Excluded);
        Ok(self
            .runs
            .range::<OperationKey, _>((lower, Unbounded))
            .map(|(_, run)| run.as_ref())
            .filter(|run| run.pending())
            .take(limit)
            .collect())
    }

    pub fn current_read_selections(
        &self,
        attempt: &crate::attempt::live::AttemptCurrentRecordV1,
    ) -> Result<Vec<EvidenceCurrentReadSelectionV1<'_>>, Error> {
        if attempt.generation_id() != &self.generation_id
            || attempt.project_id() != &self.project.id
        {
            return Err(invalid(
                "Evidence read demand belongs to another Attempt generation",
            ));
        }
        let (Some(candidate), Some(submission)) =
            (attempt.fixed_candidate(), attempt.submission_record())
        else {
            return Ok(Vec::new());
        };
        let mut selected: BTreeMap<&Sha256Digest, &VerificationRunV1> = BTreeMap::new();
        for run in self.runs().filter(|run| {
            run.request().attempt_id == *attempt.id()
                && run.request().expected_binding_root == *attempt.binding_root()
                && run.request().expected_fixed_candidate_root == *candidate.root()
                && run.submission_root() == submission.root()
        }) {
            let digest = run.manifest().digest();
            if selected
                .get(digest)
                .is_none_or(|old| old.native_claim_sequence() < run.native_claim_sequence())
            {
                selected.insert(digest, run);
            }
        }
        Ok(selected
            .into_values()
            .map(|run| EvidenceCurrentReadSelectionV1 { run })
            .collect())
    }
    fn state_from_descriptors(&self, runs: Vec<Value>) -> Result<OwnerState, Error> {
        let payload=CanonicalPayload::from_value(json!({"schema_version":1,"kind":"evidence_current","project_id":self.project.id,"generation_id":self.generation_id,"runs":runs})).map_err(|e|invalid(e.to_string()))?;
        Ok(OwnerState {
            owner: CurrentOwner::Evidence,
            state_version: 1,
            root: self.root.clone(),
            payload,
        })
    }
    pub fn owner_state(&self) -> Result<OwnerState, Error> {
        self.state_from_descriptors(
            self.runs()
                .map(VerificationRunV1::current_descriptor)
                .collect(),
        )
    }
    pub fn owner_state_with_contents(&self) -> Result<(OwnerState, Vec<CurrentContentV1>), Error> {
        let mut contents = BTreeMap::new();
        let mut runs = Vec::new();
        for r in self.runs() {
            for c in [&r.request_content, &r.manifest_content]
                .into_iter()
                .chain(r.phases.iter().map(|(_, c)| c))
            {
                contents
                    .entry(c.reference().digest().clone())
                    .or_insert_with(|| c.clone());
            }
            runs.push(r.current_descriptor());
        }
        Ok((
            self.state_from_descriptors(runs)?,
            contents.into_values().collect(),
        ))
    }
    pub fn owner_content_references(state: &OwnerState) -> Result<Vec<ContentRefV1>, Error> {
        let b = base(state)?;
        let mut refs = BTreeMap::new();
        for r in b.runs {
            if r.phases.is_empty() || r.phases.len() > 3 {
                return Err(invalid("invalid retained Evidence phase count"));
            }
            for v in [r.request, r.manifest].into_iter().chain(r.phases) {
                let r = ContentRefV1::from_value(v).map_err(|e| invalid(e.to_string()))?;
                refs.insert(r.digest().clone(), r);
            }
        }
        Ok(refs.into_values().collect())
    }
    pub fn from_owner_state(
        p: &CurrentProfile,
        project: &Project,
        generation: &GenerationId,
        cut: u64,
        state: &OwnerState,
        contents: &[CurrentContentV1],
    ) -> Result<Self, Error> {
        profile(p)?;
        let b = base(state)?;
        if b.project_id != project.id.as_str() || b.generation_id != generation.as_str() || cut == 0
        {
            return Err(invalid("Evidence base identity/cut mismatch"));
        }
        let map = ContentMap::new(contents)?;
        let mut phases = Vec::new();
        let mut named = BTreeSet::new();
        for r in b.runs {
            let request =
                ContentRefV1::from_value(r.request).map_err(|e| invalid(e.to_string()))?;
            let manifest =
                ContentRefV1::from_value(r.manifest).map_err(|e| invalid(e.to_string()))?;
            for (index, v) in r.phases.into_iter().enumerate() {
                let reference = ContentRefV1::from_value(v).map_err(|e| invalid(e.to_string()))?;
                let c = map.get(&reference)?;
                let phase = Phase::decode(&c)?;
                if phase.sequence > cut || !named.insert(phase.sequence) {
                    return Err(invalid("Evidence base repeats or exceeds its source cut"));
                }
                if index == 0
                    && !matches!(&phase.data,PhaseData::NativeClaim{request:r,manifest:m,..} if r==&request && m==&manifest)
                {
                    return Err(invalid(
                        "Evidence base has a false request/manifest closure",
                    ));
                }
                phases.push((phase, c));
            }
        }
        phases.sort_by_key(|(p, _)| p.sequence);
        let mut result = Self::empty(p, project.clone(), generation.clone())?;
        let mut manifests = ManifestReads::default();
        for (phase, content) in phases {
            result.append_phase(phase, content, &map, &mut manifests)?;
        }
        if result.owner_state()? != *state {
            return Err(invalid(
                "Evidence base is not its exact retained phase-chain state",
            ));
        }
        Ok(result)
    }
    pub(super) fn append_phase(
        &mut self,
        phase: Phase,
        content: CurrentContentV1,
        map: &ContentMap<'_>,
        manifests: &mut ManifestReads,
    ) -> Result<(), Error> {
        if phase.operation.generation_id != self.generation_id {
            return Err(invalid("Evidence phase generation mismatch"));
        }
        let key = phase.operation.clone();
        let mut run = if let PhaseData::NativeClaim {
            request,
            manifest,
            admission_cut,
            candidate_commit,
            launch,
            ..
        } = &phase.data
        {
            if self.runs.contains_key(&key) || phase.previous_phase.is_some() {
                return Err(invalid(
                    "Evidence native claim conflicts with an existing run",
                ));
            }
            let request_content = map.get(request)?;
            let request =
                VerificationRunRequestV1::from_value(request_content.payload().as_value().clone())?;
            let manifest_content = map.get(manifest)?;
            let manifest = manifests.decode(&manifest_content)?;
            super::live_run::launch_matches(manifest.native(), launch)?;
            if request.operation_key() != key
                || request.project_id != self.project.id
                || request.manifest_digest != *manifest.digest()
                || request.expected_evidence_root != self.root
                || request.expected.sequence.checked_add(1) != Some(phase.sequence)
                || *admission_cut != value(&request.expected)?
                || keelume_model::GitCommitId::new(candidate_commit).is_err()
                || launch.pid.is_some()
                || launch.spawn_error.is_some()
            {
                return Err(invalid(
                    "native claim request, manifest or admission binding mismatch",
                ));
            }
            if request.selected_verification_ids.iter().any(|id| {
                !manifest
                    .verifications()
                    .iter()
                    .any(|v| &v.verification_id == id)
            }) {
                return Err(invalid(
                    "native claim selects an undefined manifest verification",
                ));
            }
            VerificationRunV1 {
                request: Arc::new(request),
                manifest,
                request_content,
                manifest_content,
                phases: Vec::new(),
            }
        } else {
            let old = self
                .run(&key)
                .ok_or_else(|| invalid("Evidence observation has no native claim"))?;
            if old.phase() == "final"
                || phase.previous_phase.as_ref() != Some(old.latest_phase_root())
                || phase.sequence <= old.latest_sequence()
            {
                return Err(invalid("Evidence phase chain is stale or already final"));
            }
            let mut r = old.clone();
            match &phase.data {
                PhaseData::AdapterClaim {
                    native,
                    admission_cut,
                    launch,
                    ..
                } => {
                    let claim_cut =
                        crate::attempt::live::AttemptCurrentCutV1::from_value(admission_cut)
                            .map_err(|e| invalid(e.to_string()))?;
                    if r.phase() != "native_claimed"
                        || claim_cut.sequence.checked_add(1) != Some(phase.sequence)
                        || launch.pid.is_some()
                        || launch.spawn_error.is_some()
                    {
                        return Err(invalid("adapter claim does not follow its native claim"));
                    }
                    super::live_run::launch_matches(r.manifest().adapter(), launch)?;
                    validate_native(&r, native)?;
                    if !Self::native_allows_adapter_claim(native) {
                        return Err(invalid(
                            "adapter claim requires the completed native capture",
                        ));
                    }
                }
                PhaseData::Final {
                    native,
                    adapter,
                    neutral,
                    neutral_error,
                    reason,
                } => {
                    if reason.trim().is_empty() {
                        return Err(invalid("final observation lacks its actual reason"));
                    }
                    if r.phase() == "adapter_claimed" {
                        if native.is_some() {
                            return Err(invalid(
                                "final repeats the already durable native observation",
                            ));
                        }
                        if let Some(a) = adapter {
                            validate_adapter(&r, a)?;
                        }
                    } else if adapter.is_some() || neutral.is_some() {
                        return Err(invalid(
                            "adapter observation lacks its durable adapter claim",
                        ));
                    }
                    if let Some(n) = native {
                        validate_native(&r, n)?;
                    }
                    if neutral.is_some() && (adapter.is_none() || neutral_error.is_some()) {
                        return Err(invalid("neutral observation has no unique parser outcome"));
                    }
                    if let Some(n) = neutral {
                        n.validate()?;
                    }
                }
                PhaseData::NativeClaim { .. } => unreachable!(),
            }
            // Copying the record only copies shared immutable content handles.
            r.phases.reserve(1);
            r
        };
        let next_root = hash(
            &json!({"domain":"keelume.evidence.append.v1","previous_root":self.root,"operation":key,"sequence":phase.sequence,"phase":content.reference()}),
        )?;
        run.phases.push((Arc::new(phase), content));
        self.runs.insert(key, Arc::new(run));
        self.root = next_root;
        Ok(())
    }
}
fn launch_equal(
    expected: &EvidenceLaunchObservationV1,
    actual: &EvidenceLaunchObservationV1,
) -> bool {
    expected.executable == actual.executable
        && expected.argv == actual.argv
        && expected.cwd == actual.cwd
        && expected.environment == actual.environment
        && expected.executable_digest == actual.executable_digest
}
fn validate_native(
    run: &VerificationRunV1,
    native: &EvidenceNativeObservationV1,
) -> Result<(), Error> {
    native.process.validate()?;
    let PhaseData::NativeClaim { launch, .. } = &run.phases[0].0.data else {
        return Err(invalid("missing native launch"));
    };
    if native.process.role != "native" || !launch_equal(launch, &native.process.launch) {
        return Err(invalid("native capture belongs to another launch"));
    }
    Ok(())
}
fn validate_adapter(
    run: &VerificationRunV1,
    adapter: &EvidenceProcessObservationV1,
) -> Result<(), Error> {
    adapter.validate()?;
    let launch = run
        .phases
        .iter()
        .find_map(|(p, _)| {
            if let PhaseData::AdapterClaim { launch, .. } = &p.data {
                Some(launch)
            } else {
                None
            }
        })
        .ok_or_else(|| invalid("missing adapter launch"))?;
    if adapter.role != "adapter" || !launch_equal(launch, &adapter.launch) {
        return Err(invalid("adapter capture belongs to another launch"));
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct EvidenceEventReadV1 {
    pub(super) delta: OwnerDelta,
    pub(super) phase_reference: ContentRefV1,
}
#[derive(Clone, Debug)]
pub struct ResolvedEvidenceEventV1 {
    pub(super) read: EvidenceEventReadV1,
    pub(super) phase: Phase,
    pub(super) contents: Vec<CurrentContentV1>,
}
impl ResolvedEvidenceEventV1 {
    pub fn request(&self, current: &EvidenceCurrentV1) -> Result<VerificationRunRequestV1, Error> {
        match &self.phase.data {
            PhaseData::NativeClaim { request, .. } => {
                let content = self
                    .contents
                    .iter()
                    .find(|c| c.reference() == request)
                    .ok_or_else(|| invalid("resolved native phase lacks its request"))?;
                VerificationRunRequestV1::from_value(content.payload().as_value().clone())
            }
            _ => current
                .run(&self.phase.operation)
                .map(|r| r.request().clone())
                .ok_or_else(|| invalid("resolved Evidence phase has no retained native claim")),
        }
    }
    pub fn claim_kind(&self) -> Option<crate::attempt::live::AttemptEvidenceClaimKindV1> {
        use crate::attempt::live::AttemptEvidenceClaimKindV1 as Kind;
        match self.phase.data {
            PhaseData::NativeClaim { .. } => Some(Kind::Native),
            PhaseData::AdapterClaim { .. } => Some(Kind::Adapter),
            PhaseData::Final { .. } => None,
        }
    }
}
impl EvidenceEventReadV1 {
    pub fn from_payload(p: &CurrentProfile, payload: &CurrentEventPayload) -> Result<Self, Error> {
        profile(p)?;
        payload.validate().map_err(|e| invalid(e.to_string()))?;
        if payload.profile != *p
            || payload.deltas.len() != 1
            || payload.deltas[0].owner != CurrentOwner::Evidence
            || payload.deltas[0].delta_version != 1
        {
            return Err(invalid("unexpected Evidence delta set"));
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Delta {
            schema_version: u64,
            kind: String,
            phase: Value,
        }
        let d: Delta = serde_json::from_value(payload.deltas[0].payload.as_value().clone())
            .map_err(|e| invalid(e.to_string()))?;
        if d.schema_version != 1 || d.kind != "evidence_phase_delta" {
            return Err(invalid("unsupported Evidence delta encoding"));
        }
        Ok(Self {
            delta: payload.deltas[0].clone(),
            phase_reference: ContentRefV1::from_value(d.phase)
                .map_err(|e| invalid(e.to_string()))?,
        })
    }
    pub fn content_references(&self) -> Vec<ContentRefV1> {
        vec![self.phase_reference.clone()]
    }
    pub fn additional_content_references(
        &self,
        contents: &[CurrentContentV1],
    ) -> Result<Vec<ContentRefV1>, Error> {
        let map = ContentMap::new(contents)?;
        let phase = Phase::decode(&map.get(&self.phase_reference)?)?;
        Ok(match phase.data {
            PhaseData::NativeClaim {
                request, manifest, ..
            } => vec![request, manifest],
            _ => Vec::new(),
        })
    }
    pub fn resolve(&self, contents: &[CurrentContentV1]) -> Result<ResolvedEvidenceEventV1, Error> {
        let map = ContentMap::new(contents)?;
        let phase = Phase::decode(&map.get(&self.phase_reference)?)?;
        if let PhaseData::NativeClaim {
            request, manifest, ..
        } = &phase.data
        {
            map.get(request)?;
            map.get(manifest)?;
        }
        Ok(ResolvedEvidenceEventV1 {
            read: self.clone(),
            phase,
            contents: contents.to_vec(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct PreparedEvidencePhaseV1 {
    pub(super) next: EvidenceCurrentV1,
    pub(super) phase: Phase,
    pub(super) contents: Vec<CurrentContentV1>,
    pub(super) delta: OwnerDelta,
    pub(super) first_result: CanonicalPayload,
    pub(super) before_roots: Vec<OwnerRoot>,
}
impl PreparedEvidencePhaseV1 {
    /// Prepared launch bindings only, never proof of a fresh durable append.
    /// Final phases do not authorize a launch.
    pub fn launch_claim(&self) -> Option<(&OperationKey, &'static str, &Sha256Digest)> {
        match &self.phase.data {
            PhaseData::NativeClaim {
                launch_binding_root,
                ..
            } => Some((&self.phase.operation, "native", launch_binding_root)),
            PhaseData::AdapterClaim {
                launch_binding_root,
                ..
            } => Some((&self.phase.operation, "adapter", launch_binding_root)),
            PhaseData::Final { .. } => None,
        }
    }
    pub fn next(&self) -> &EvidenceCurrentV1 {
        &self.next
    }
    pub fn contents(&self) -> &[CurrentContentV1] {
        &self.contents
    }
    pub fn first_result(&self) -> &CanonicalPayload {
        &self.first_result
    }
    pub fn operation_address(&self) -> OperationAddress {
        self.phase.address()
    }
    pub fn action(&self) -> &'static str {
        self.phase.action()
    }
    pub fn event_payload(&self, p: &CurrentProfile) -> Result<CurrentEventPayload, Error> {
        profile(p)?;
        let request = self
            .next
            .run(&self.phase.operation)
            .ok_or_else(|| invalid("prepared phase lacks its run"))?
            .request();
        let mut after = self.before_roots.clone();
        let target = after
            .iter_mut()
            .find(|r| r.owner == CurrentOwner::Evidence)
            .ok_or_else(|| invalid("Evidence root missing"))?;
        target.root = self.next.root.clone();
        let result = CurrentEventPayload {
            payload_version: 3,
            profile: p.clone(),
            operation_address: self.phase.address(),
            route: ValidatedText::new("evidence.run").map_err(|e| invalid(e.to_string()))?,
            request_fingerprint: request.fingerprint()?,
            before_roots: BeforeRoots::Initialized(self.before_roots.clone()),
            after_roots: after,
            deltas: vec![self.delta.clone()],
            first_result: self.first_result.clone(),
        };
        result
            .validate_against(p, Some(&self.before_roots))
            .map_err(|e| invalid(e.to_string()))?;
        Ok(result)
    }
}
