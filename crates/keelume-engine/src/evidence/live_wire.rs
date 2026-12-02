//! Controlled-run wire data. Parsing observations never establishes satisfaction.

use super::{EvidenceClassV1, EvidenceErrorCodeV1, EvidenceErrorV1};
use keelume_model::canonical::parse_json_strict;
use keelume_model::event::OperationKey;
use keelume_model::{
    AttemptId, DeclaredRef, GenerationId, OperationEpoch, ProjectId, RepoRelativePath,
    Sha256Digest, VerificationId,
};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::sync::Arc;

pub(super) fn invalid(detail: impl Into<String>) -> EvidenceErrorV1 {
    EvidenceErrorV1 {
        code: EvidenceErrorCodeV1::ObservationMismatch,
        detail: detail.into(),
        object: None,
    }
}
fn checked<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: TryFrom<String>,
    T::Error: Display,
{
    T::try_from(String::deserialize(d)?).map_err(D::Error::custom)
}
fn checked_option<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: TryFrom<String>,
    T::Error: Display,
{
    Option::<String>::deserialize(d)?
        .map(T::try_from)
        .transpose()
        .map_err(D::Error::custom)
}
fn checked_generation<'de, D: Deserializer<'de>>(d: D) -> Result<GenerationId, D::Error> {
    GenerationId::new(String::deserialize(d)?).map_err(D::Error::custom)
}
fn checked_ids<'de, D>(d: D) -> Result<Vec<VerificationId>, D::Error>
where
    D: Deserializer<'de>,
{
    Vec::<String>::deserialize(d)?
        .into_iter()
        .map(VerificationId::new)
        .collect::<Result<_, _>>()
        .map_err(D::Error::custom)
}
fn parse<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, EvidenceErrorV1> {
    serde_json::from_value(parse_json_strict(bytes).map_err(|e| invalid(e.to_string()))?)
        .map_err(|e| invalid(e.to_string()))
}
pub(super) fn digest(bytes: &[u8]) -> Result<Sha256Digest, EvidenceErrorV1> {
    Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(bytes)))
        .map_err(|e| invalid(e.to_string()))
}
fn text_ok(value: &str) -> bool {
    !value.trim().is_empty() && !value.contains('\0')
}
fn unique<T: Ord>(items: &[T]) -> bool {
    items.iter().collect::<BTreeSet<_>>().len() == items.len()
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceCommandV1 {
    pub executable: String,
    pub argv: Vec<String>,
    pub cwd: String,
    pub environment: BTreeMap<String, String>,
    #[serde(deserialize_with = "checked")]
    pub executable_digest: Sha256Digest,
    pub declared_version: String,
}
impl EvidenceCommandV1 {
    pub fn validate(&self) -> Result<(), EvidenceErrorV1> {
        if !std::path::Path::new(&self.executable).is_absolute()
            || !text_ok(&self.executable)
            || !text_ok(&self.declared_version)
            || self.argv.iter().any(|v| v.contains('\0'))
            || self
                .environment
                .iter()
                .any(|(k, v)| !text_ok(k) || k.contains('=') || v.contains('\0'))
            || (self.cwd != "." && RepoRelativePath::new(&self.cwd).is_err())
        {
            return Err(invalid(
                "invalid controlled command or explicit environment",
            ));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceCaptureLimitsV1 {
    pub max_stdout_bytes: u64,
    pub max_stderr_bytes: u64,
    pub timeout_ms: u64,
    pub termination_grace_ms: u64,
    pub drain_timeout_ms: u64,
}
impl EvidenceCaptureLimitsV1 {
    pub fn validate(&self) -> Result<(), EvidenceErrorV1> {
        if [
            self.max_stdout_bytes,
            self.max_stderr_bytes,
            self.timeout_ms,
            self.termination_grace_ms,
            self.drain_timeout_ms,
        ]
        .contains(&0)
        {
            return Err(invalid("controlled capture bounds must be nonzero"));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceStreamObservationV1 {
    pub bytes_observed: u64,
    pub bytes_retained: u64,
    pub eof: bool,
    pub capture_error: Option<String>,
    pub limit_exceeded: bool,
    #[serde(deserialize_with = "checked")]
    pub digest: Sha256Digest,
    pub digest_scope: String,
}
impl EvidenceStreamObservationV1 {
    pub fn complete(&self) -> bool {
        self.eof
            && self.capture_error.is_none()
            && !self.limit_exceeded
            && self.bytes_retained == self.bytes_observed
            && self.digest_scope == "complete"
    }
    pub fn validate(&self) -> Result<(), EvidenceErrorV1> {
        if self.bytes_retained > self.bytes_observed
            || !matches!(self.digest_scope.as_str(), "complete" | "retained_prefix")
            || (self.digest_scope == "complete" && !self.complete())
        {
            return Err(invalid(
                "stream digest scope misstates capture completeness",
            ));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceLaunchObservationV1 {
    pub executable: String,
    pub argv: Vec<String>,
    pub cwd: String,
    pub environment: BTreeMap<String, String>,
    #[serde(deserialize_with = "checked")]
    pub executable_digest: Sha256Digest,
    pub pid: Option<u32>,
    pub spawn_error: Option<String>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceProcessObservationV1 {
    pub schema_version: u64,
    pub kind: String,
    pub role: String,
    pub launch: EvidenceLaunchObservationV1,
    pub started_unix_ms: u64,
    pub ended_unix_ms: u64,
    pub elapsed_ms: u64,
    pub termination: String,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub child_reaped: bool,
    pub termination_error: Option<String>,
    pub stdin_complete: bool,
    pub stdout: EvidenceStreamObservationV1,
    pub stderr: EvidenceStreamObservationV1,
}
impl EvidenceProcessObservationV1 {
    pub fn validate(&self) -> Result<(), EvidenceErrorV1> {
        self.stdout.validate()?;
        self.stderr.validate()?;
        if self.schema_version != 1
            || self.kind != "evidence_process_observation"
            || !matches!(self.role.as_str(), "native" | "adapter")
            || !matches!(
                self.termination.as_str(),
                "exited" | "spawn_failed" | "cancelled" | "timed_out" | "capture_error" | "unknown"
            )
            || (self.exit_code.is_some() && self.signal.is_some())
            || ((self.exit_code.is_some() || self.signal.is_some()) && !self.child_reaped)
            || (self.termination == "spawn_failed"
                && (self.launch.pid.is_some()
                    || self.launch.spawn_error.is_none()
                    || self.exit_code.is_some()
                    || self.signal.is_some()))
            || (self.termination == "exited"
                && (!self.child_reaped || (self.exit_code.is_none() && self.signal.is_none())))
        {
            return Err(invalid("invalid actual process observation"));
        }
        Ok(())
    }
    /// Actual execution fact only; this is not an Evidence verdict.
    pub fn successful_exit(&self) -> bool {
        self.termination == "exited"
            && self.exit_code == Some(0)
            && self.signal.is_none()
            && self.child_reaped
            && self.launch.pid.is_some()
            && self.launch.spawn_error.is_none()
            && self.termination_error.is_none()
            && self.stdin_complete
            && self.stdout.complete()
            && self.stderr.complete()
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceInputBindingV1 {
    pub path: String,
    #[serde(deserialize_with = "checked")]
    pub digest: Sha256Digest,
    pub byte_length: u64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceInputObservationV1 {
    pub path: String,
    #[serde(deserialize_with = "checked_option")]
    pub digest: Option<Sha256Digest>,
    pub byte_length: Option<u64>,
    pub error: Option<String>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceNativeObservationV1 {
    pub process: EvidenceProcessObservationV1,
    pub read_set_before: Vec<EvidenceInputObservationV1>,
    pub read_set_after: Vec<EvidenceInputObservationV1>,
}

/// Fixed candidate mapping, independent of the adapter's observed PASS list.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceVerificationSelectionV1 {
    #[serde(deserialize_with = "checked")]
    pub verification_id: VerificationId,
    pub test_ids: Vec<String>,
    pub class: EvidenceClassV1,
    pub max_age_ms: Option<u64>,
    pub resample_after_unix_ms: Option<u64>,
    #[serde(deserialize_with = "checked_ids")]
    pub prerequisites: Vec<VerificationId>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestWire {
    protocol: String,
    schema_version: u64,
    kind: String,
    native: EvidenceCommandV1,
    adapter: EvidenceCommandV1,
    native_limits: EvidenceCaptureLimitsV1,
    adapter_limits: EvidenceCaptureLimitsV1,
    read_set: Vec<EvidenceInputBindingV1>,
    verifications: Vec<EvidenceVerificationSelectionV1>,
}
#[derive(Clone, Debug)]
pub struct VerificationManifestV1 {
    wire: Arc<ManifestWire>,
    source: Arc<[u8]>,
    digest: Sha256Digest,
}
impl VerificationManifestV1 {
    pub fn from_json(bytes: &[u8]) -> Result<Self, EvidenceErrorV1> {
        let wire: ManifestWire = parse(bytes)?;
        if wire.protocol != keelume_model::NG_PROTOCOL
            || wire.schema_version != 1
            || wire.kind != "controlled_verification_manifest"
        {
            return Err(invalid(
                "unsupported controlled manifest protocol or version",
            ));
        }
        wire.native.validate()?;
        wire.adapter.validate()?;
        wire.native_limits.validate()?;
        wire.adapter_limits.validate()?;
        let paths: Vec<_> = wire.read_set.iter().map(|x| &x.path).collect();
        if wire.read_set.is_empty()
            || !unique(&paths)
            || wire
                .read_set
                .iter()
                .any(|r| RepoRelativePath::new(&r.path).is_err())
        {
            return Err(invalid(
                "manifest requires distinct tracked relative read paths",
            ));
        }
        let ids: Vec<_> = wire
            .verifications
            .iter()
            .map(|x| &x.verification_id)
            .collect();
        if ids.is_empty()
            || !unique(&ids)
            || wire.verifications.iter().any(|v| {
                v.test_ids.is_empty()
                    || !unique(&v.test_ids)
                    || v.test_ids.iter().any(|s| !text_ok(s))
                    || v.max_age_ms == Some(0)
                    || !unique(&v.prerequisites)
                    || v.prerequisites.contains(&v.verification_id)
            })
        {
            return Err(invalid("invalid fixed verification selection"));
        }
        Ok(Self {
            wire: Arc::new(wire),
            source: Arc::from(bytes),
            digest: digest(bytes)?,
        })
    }
    pub fn native(&self) -> &EvidenceCommandV1 {
        &self.wire.native
    }
    pub fn adapter(&self) -> &EvidenceCommandV1 {
        &self.wire.adapter
    }
    pub fn native_limits(&self) -> &EvidenceCaptureLimitsV1 {
        &self.wire.native_limits
    }
    pub fn adapter_limits(&self) -> &EvidenceCaptureLimitsV1 {
        &self.wire.adapter_limits
    }
    pub fn read_set(&self) -> &[EvidenceInputBindingV1] {
        &self.wire.read_set
    }
    pub fn verifications(&self) -> &[EvidenceVerificationSelectionV1] {
        &self.wire.verifications
    }
    pub fn source_bytes(&self) -> &[u8] {
        &self.source
    }
    pub fn digest(&self) -> &Sha256Digest {
        &self.digest
    }
}

/// Caller-selected inputs and commands. Optional pins constrain observation;
/// they are never silently replaced. This is not a Submitted manifest.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceInputSelectionV1 {
    pub path: String,
    #[serde(default, deserialize_with = "checked_option")]
    pub digest: Option<Sha256Digest>,
    pub byte_length: Option<u64>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceCommandSelectionV1 {
    pub executable: String,
    pub argv: Vec<String>,
    pub cwd: String,
    pub environment: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "checked_option")]
    pub executable_digest: Option<Sha256Digest>,
    pub declared_version: String,
}
impl EvidenceCommandSelectionV1 {
    fn observed(&self, digest: &Sha256Digest) -> Result<EvidenceCommandV1, EvidenceErrorV1> {
        if self
            .executable_digest
            .as_ref()
            .is_some_and(|pin| pin != digest)
        {
            return Err(invalid("selected executable differs from its digest pin"));
        }
        Ok(EvidenceCommandV1 {
            executable: self.executable.clone(),
            argv: self.argv.clone(),
            cwd: self.cwd.clone(),
            environment: self.environment.clone(),
            executable_digest: digest.clone(),
            declared_version: self.declared_version.clone(),
        })
    }
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationManifestSelectionV1 {
    protocol: String,
    schema_version: u64,
    kind: String,
    pub native: EvidenceCommandSelectionV1,
    pub adapter: EvidenceCommandSelectionV1,
    native_limits: EvidenceCaptureLimitsV1,
    adapter_limits: EvidenceCaptureLimitsV1,
    pub read_set: Vec<EvidenceInputSelectionV1>,
    verifications: Vec<EvidenceVerificationSelectionV1>,
}
impl VerificationManifestSelectionV1 {
    pub fn from_json(bytes: &[u8]) -> Result<Self, EvidenceErrorV1> {
        let selection: Self = parse(bytes)?;
        if selection.protocol != keelume_model::NG_PROTOCOL
            || selection.schema_version != 1
            || selection.kind != "verification_manifest_selection"
        {
            return Err(invalid("unsupported manifest materialization selection"));
        }
        // Decode/validate the same manifest contract before I/O. These temporary
        // placeholders never leave validation and never claim observed bytes.
        let zero = digest(&[])?;
        let inputs = selection
            .read_set
            .iter()
            .map(|input| {
                Ok(EvidenceInputObservationV1 {
                    path: input.path.clone(),
                    digest: Some(input.digest.clone().unwrap_or_else(|| zero.clone())),
                    byte_length: Some(input.byte_length.unwrap_or(0)),
                    error: None,
                })
            })
            .collect::<Result<Vec<_>, EvidenceErrorV1>>()?;
        selection.materialize(
            &inputs,
            selection.native.executable_digest.as_ref().unwrap_or(&zero),
            selection
                .adapter
                .executable_digest
                .as_ref()
                .unwrap_or(&zero),
        )?;
        Ok(selection)
    }
    pub fn materialize(
        &self,
        inputs: &[EvidenceInputObservationV1],
        native_digest: &Sha256Digest,
        adapter_digest: &Sha256Digest,
    ) -> Result<VerificationManifestV1, EvidenceErrorV1> {
        if inputs.len() != self.read_set.len() {
            return Err(invalid(
                "manifest observation must cover the exact selected read set",
            ));
        }
        let observations = inputs
            .iter()
            .map(|input| (input.path.as_str(), input))
            .collect::<BTreeMap<_, _>>();
        if observations.len() != inputs.len() {
            return Err(invalid("input observations repeat a selected path"));
        }
        let read_set = self
            .read_set
            .iter()
            .map(|selected| {
                let path =
                    RepoRelativePath::new(&selected.path).map_err(|e| invalid(e.to_string()))?;
                super::live_policy::input_root(&path)?;
                // Only the new selection excludes administrative contents that
                // cannot become normal Submitted inputs. Existing input_root,
                // manifest parsing and run admission are unchanged.
                if path.as_str().split('/').any(|part| part == ".git") {
                    return Err(invalid(
                        "Git administrative input has no normal Submitted blob",
                    ));
                }
                let observed = observations
                    .get(selected.path.as_str())
                    .ok_or_else(|| invalid("selected input lacks one complete observation"))?;
                let (Some(digest), Some(byte_length), None) =
                    (&observed.digest, observed.byte_length, &observed.error)
                else {
                    return Err(invalid(format!(
                        "{}: selected input observation unavailable: {:?}",
                        selected.path, observed.error
                    )));
                };
                if selected.digest.as_ref().is_some_and(|pin| pin != digest)
                    || selected.byte_length.is_some_and(|pin| pin != byte_length)
                {
                    return Err(invalid(format!(
                        "{}: observed bytes differ from selected pin",
                        selected.path
                    )));
                }
                Ok(EvidenceInputBindingV1 {
                    path: selected.path.clone(),
                    digest: digest.clone(),
                    byte_length,
                })
            })
            .collect::<Result<Vec<_>, EvidenceErrorV1>>()?;
        let wire = ManifestWire {
            protocol: keelume_model::NG_PROTOCOL.into(),
            schema_version: 1,
            kind: "controlled_verification_manifest".into(),
            native: self.native.observed(native_digest)?,
            adapter: self.adapter.observed(adapter_digest)?,
            native_limits: self.native_limits.clone(),
            adapter_limits: self.adapter_limits.clone(),
            read_set,
            verifications: self.verifications.clone(),
        };
        let bytes = serde_json::to_vec(&wire).map_err(|e| invalid(e.to_string()))?;
        VerificationManifestV1::from_json(&bytes)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceVersionObservationV1 {
    pub status: String,
    pub value: Option<String>,
    pub source: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceTestObservationV1 {
    #[serde(deserialize_with = "checked")]
    pub verification_id: VerificationId,
    pub test_id: String,
    pub termination: String,
    pub assertions: u64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationResultV1 {
    pub protocol: String,
    pub schema_version: u64,
    pub kind: String,
    #[serde(deserialize_with = "checked")]
    pub run_binding_root: Sha256Digest,
    #[serde(deserialize_with = "checked")]
    pub native_stdout_digest: Sha256Digest,
    #[serde(deserialize_with = "checked")]
    pub native_stderr_digest: Sha256Digest,
    pub native_version: EvidenceVersionObservationV1,
    pub adapter_version: EvidenceVersionObservationV1,
    pub tests: Vec<EvidenceTestObservationV1>,
    pub limitations: Vec<String>,
}
impl VerificationResultV1 {
    pub fn from_json(bytes: &[u8]) -> Result<Self, EvidenceErrorV1> {
        let value: Self = parse(bytes)?;
        value.validate()?;
        Ok(value)
    }
    pub fn validate(&self) -> Result<(), EvidenceErrorV1> {
        if self.protocol != keelume_model::NG_PROTOCOL
            || self.schema_version != 1
            || self.kind != "neutral_evidence_observation"
            || self.tests.iter().any(|t| {
                !text_ok(&t.test_id)
                    || !matches!(
                        t.termination.as_str(),
                        "passed" | "failed" | "skipped" | "incomplete"
                    )
            })
            || self.limitations.iter().any(|s| !text_ok(s))
        {
            return Err(invalid("invalid neutral observation schema"));
        }
        for version in [&self.native_version, &self.adapter_version] {
            if !text_ok(&version.source)
                || !matches!((version.status.as_str(), version.value.as_deref()), ("observed", Some(v)) if text_ok(v))
                    && !(version.status == "unobserved" && version.value.is_none())
            {
                return Err(invalid("invalid actual version observation"));
            }
        }
        // Missing, repeated and non-PASS tests remain facts for the sole policy.
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct VerificationRunRequestV1 {
    pub protocol: String,
    pub schema_version: u64,
    pub kind: String,
    pub generation_id: GenerationId,
    pub project_id: ProjectId,
    pub operation_epoch: OperationEpoch,
    pub operation_id: Sha256Digest,
    pub actor_reference: DeclaredRef,
    pub attempt_id: AttemptId,
    pub expected: crate::attempt::live::AttemptCurrentCutV1,
    pub expected_evidence_root: Sha256Digest,
    pub expected_record_root: Sha256Digest,
    pub expected_binding_root: Sha256Digest,
    pub expected_fixed_candidate_root: Sha256Digest,
    pub manifest_path: RepoRelativePath,
    pub manifest_digest: Sha256Digest,
    pub selected_verification_ids: Vec<VerificationId>,
}
impl VerificationRunRequestV1 {
    pub fn from_json(bytes: &[u8]) -> Result<Self, EvidenceErrorV1> {
        Self::from_value(parse_json_strict(bytes).map_err(|e| invalid(e.to_string()))?)
    }
    pub fn from_value(value: Value) -> Result<Self, EvidenceErrorV1> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Cut {
            sequence: u64,
            #[serde(deserialize_with = "checked")]
            event_digest: Sha256Digest,
            #[serde(deserialize_with = "checked")]
            planning_root: Sha256Digest,
            #[serde(deserialize_with = "checked")]
            work_package_root: Sha256Digest,
            #[serde(deserialize_with = "checked")]
            attempt_root: Sha256Digest,
            #[serde(deserialize_with = "checked")]
            finding_root: Sha256Digest,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            protocol: String,
            schema_version: u64,
            kind: String,
            #[serde(deserialize_with = "checked_generation")]
            generation_id: GenerationId,
            #[serde(deserialize_with = "checked")]
            project_id: ProjectId,
            operation_epoch: u64,
            #[serde(deserialize_with = "checked")]
            operation_id: Sha256Digest,
            #[serde(deserialize_with = "checked")]
            actor_reference: DeclaredRef,
            #[serde(deserialize_with = "checked")]
            attempt_id: AttemptId,
            expected: Cut,
            #[serde(deserialize_with = "checked")]
            expected_evidence_root: Sha256Digest,
            #[serde(deserialize_with = "checked")]
            expected_record_root: Sha256Digest,
            #[serde(deserialize_with = "checked")]
            expected_binding_root: Sha256Digest,
            #[serde(deserialize_with = "checked")]
            expected_fixed_candidate_root: Sha256Digest,
            #[serde(deserialize_with = "checked")]
            manifest_path: RepoRelativePath,
            #[serde(deserialize_with = "checked")]
            manifest_digest: Sha256Digest,
            #[serde(deserialize_with = "checked_ids")]
            selected_verification_ids: Vec<VerificationId>,
        }
        let r: Raw = serde_json::from_value(value).map_err(|e| invalid(e.to_string()))?;
        if r.protocol != keelume_model::NG_PROTOCOL
            || r.schema_version != 1
            || r.kind != "evidence_run"
            || r.expected.sequence == 0
            || r.selected_verification_ids.is_empty()
            || !unique(&r.selected_verification_ids)
        {
            return Err(invalid("invalid controlled run request"));
        }
        Ok(Self {
            protocol: r.protocol,
            schema_version: r.schema_version,
            kind: r.kind,
            generation_id: r.generation_id,
            project_id: r.project_id,
            operation_epoch: OperationEpoch::new(r.operation_epoch)
                .map_err(|e| invalid(e.to_string()))?,
            operation_id: r.operation_id,
            actor_reference: r.actor_reference,
            attempt_id: r.attempt_id,
            expected: crate::attempt::live::AttemptCurrentCutV1 {
                sequence: r.expected.sequence,
                event_digest: r.expected.event_digest,
                planning_root: r.expected.planning_root,
                work_package_root: r.expected.work_package_root,
                attempt_root: r.expected.attempt_root,
                finding_root: r.expected.finding_root,
            },
            expected_evidence_root: r.expected_evidence_root,
            expected_record_root: r.expected_record_root,
            expected_binding_root: r.expected_binding_root,
            expected_fixed_candidate_root: r.expected_fixed_candidate_root,
            manifest_path: r.manifest_path,
            manifest_digest: r.manifest_digest,
            selected_verification_ids: r.selected_verification_ids,
        })
    }
    pub fn operation_key(&self) -> OperationKey {
        OperationKey {
            generation_id: self.generation_id.clone(),
            operation_epoch: self.operation_epoch,
            operation_id: self.operation_id.clone(),
        }
    }
    pub fn fingerprint(&self) -> Result<Sha256Digest, EvidenceErrorV1> {
        let value = serde_json::to_value(self).map_err(|e| invalid(e.to_string()))?;
        digest(
            &keelume_model::canonicalize_json_value_v1(&value)
                .map_err(|e| invalid(e.to_string()))?,
        )
    }
}
