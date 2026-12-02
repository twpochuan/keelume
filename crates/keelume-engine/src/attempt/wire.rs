use keelume_model::canonical::CanonicalPayload;
use keelume_model::event::StoredEvent;
use keelume_model::workspace::{FileIdentity, FileStamp};
use keelume_model::{
    AttemptId, GitCommitId, GitHead, OpaqueLocator, PlanRef, ProjectId, RepoRelativePath,
    Sha256Digest, WorkPackageSpecRef, WorkspaceBinding, canonicalize_json_value_v1,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use super::{
    AttemptBaselineInventoryV1, AttemptCapsuleAuthorizationV1, AttemptCheckpointReceiptV1,
    AttemptCommandEnvelopeV1, AttemptErrorV1, AttemptLifecycleReceiptV1, AttemptRecordV1,
    AttemptReviewReceiptV1, AttemptStartConfirmationV1, AttemptStartQuoteV1,
    AttemptWorkspaceReceiptV1, FixedDiffV1, roots,
};

pub(crate) fn not_yet_migrated() -> AttemptErrorV1 {
    AttemptErrorV1 {
        schema_version: 1,
        code: super::AttemptErrorCodeV1::CorruptAttemptEvent,
        object: None,
        detail: "not_yet_migrated: Attempt event binding belongs to NG-004".to_owned(),
    }
}

pub(crate) const START_ACTION: &str = "keelume.attempt.start";
pub(crate) const CHECKPOINT_ACTION: &str = "keelume.attempt.checkpoint";
pub(crate) const SUBMIT_ACTION: &str = "keelume.attempt.submit";
pub(crate) const REVIEW_ACTION: &str = "keelume.attempt.review";
pub(crate) const RESUME_ACTION: &str = "keelume.attempt.resume";
pub(crate) const ABORT_ACTION: &str = "keelume.attempt.abort";
pub(crate) const RECOVER_ACTION: &str = "keelume.attempt.recover";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AttemptEventAction {
    Start,
    Checkpoint,
    Submit,
    Review,
    Resume,
    Abort,
    Recover,
}

impl AttemptEventAction {
    pub(crate) const fn event_name(self) -> &'static str {
        match self {
            Self::Start => START_ACTION,
            Self::Checkpoint => CHECKPOINT_ACTION,
            Self::Submit => SUBMIT_ACTION,
            Self::Review => REVIEW_ACTION,
            Self::Resume => RESUME_ACTION,
            Self::Abort => ABORT_ACTION,
            Self::Recover => RECOVER_ACTION,
        }
    }
}

pub(crate) struct EventBodies<'a> {
    pub command_intent_digest: Option<&'a Sha256Digest>,
    pub recovery: Option<&'a super::AttemptRecoveryReceiptV1>,
    pub record: &'a AttemptRecordV1,
    pub start_quote: Option<&'a AttemptStartQuoteV1>,
    pub capsule_authorization: Option<&'a AttemptCapsuleAuthorizationV1>,
    pub confirmation: Option<&'a AttemptStartConfirmationV1>,
    pub checkpoint: Option<&'a AttemptCheckpointReceiptV1>,
    pub fixed_diff: Option<&'a FixedDiffV1>,
    pub review: Option<&'a AttemptReviewReceiptV1>,
    pub lifecycle: Option<&'a AttemptLifecycleReceiptV1>,
}

#[derive(Clone, Debug)]
pub(crate) struct DecodedAttemptEvent {
    pub recovery: Option<super::AttemptRecoveryReceiptV1>,
    pub action: AttemptEventAction,
    pub request_digest: Sha256Digest,
    pub expected_state_root: Sha256Digest,
    pub resulting_state_root: Sha256Digest,
    pub record: AttemptRecordV1,
    pub start_quote: Option<AttemptStartQuoteV1>,
    pub capsule_authorization: Option<AttemptCapsuleAuthorizationV1>,
    pub confirmation: Option<AttemptStartConfirmationV1>,
    pub checkpoint: Option<AttemptCheckpointReceiptV1>,
    pub fixed_diff: Option<FixedDiffV1>,
    pub review: Option<AttemptReviewReceiptV1>,
    pub lifecycle: Option<AttemptLifecycleReceiptV1>,
}

#[derive(Serialize)]
struct Payload<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    command_intent_digest: Option<&'a Sha256Digest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery: Option<&'a super::AttemptRecoveryReceiptV1>,
    schema_version: u64,
    action: &'a str,
    request_digest: &'a Sha256Digest,
    expected_state_root: &'a Sha256Digest,
    resulting_state_root: &'a Sha256Digest,
    record: &'a AttemptRecordV1,
    start_quote: Option<&'a AttemptStartQuoteV1>,
    capsule_authorization: Option<&'a AttemptCapsuleAuthorizationV1>,
    confirmation: Option<&'a AttemptStartConfirmationV1>,
    checkpoint: Option<&'a AttemptCheckpointReceiptV1>,
    fixed_diff: Option<&'a FixedDiffV1>,
    review: Option<&'a AttemptReviewReceiptV1>,
    lifecycle: Option<&'a AttemptLifecycleReceiptV1>,
}

pub(crate) fn encode_payload(
    action: AttemptEventAction,
    request_digest: &Sha256Digest,
    expected_state_root: &Sha256Digest,
    resulting_state_root: &Sha256Digest,
    bodies: EventBodies<'_>,
) -> Result<CanonicalPayload, AttemptErrorV1> {
    let value = serde_json::to_value(Payload {
        command_intent_digest: bodies.command_intent_digest,
        recovery: bodies.recovery,
        schema_version: if bodies.command_intent_digest.is_some() {
            3
        } else if bodies
            .review
            .is_some_and(|review| review.review_identity.is_some())
        {
            2
        } else {
            1
        },
        action: action.event_name(),
        request_digest,
        expected_state_root,
        resulting_state_root,
        record: bodies.record,
        start_quote: bodies.start_quote,
        capsule_authorization: bodies.capsule_authorization,
        confirmation: bodies.confirmation,
        checkpoint: bodies.checkpoint,
        fixed_diff: bodies.fixed_diff,
        review: bodies.review,
        lifecycle: bodies.lifecycle,
    })
    .map_err(|error| AttemptErrorV1::canonicalization(error.to_string()))?;
    let bytes = canonicalize_json_value_v1(&value)
        .map_err(|error| AttemptErrorV1::canonicalization(error.to_string()))?;
    CanonicalPayload::new(bytes).map_err(|error| AttemptErrorV1::upstream(error.code.as_str()))
}

pub(crate) fn is_attempt_action(action: &str) -> bool {
    matches!(
        action,
        START_ACTION
            | CHECKPOINT_ACTION
            | SUBMIT_ACTION
            | REVIEW_ACTION
            | RESUME_ACTION
            | ABORT_ACTION
            | RECOVER_ACTION
    )
}

pub(crate) fn decode_event(_event: &StoredEvent) -> Result<DecodedAttemptEvent, AttemptErrorV1> {
    // Retired event binding is not a DeclaredRef conversion or an Exact path.
    Err(not_yet_migrated())
}

// Header classification only. Nested provenance, roots and transition checks
// remain mandatory in decode/replay before another owner projects this source.
pub(super) fn supports_payload_schema(action: &str, version: u64) -> bool {
    is_attempt_action(action)
        && match version {
            1 => true,
            2 => action == REVIEW_ACTION,
            3 => true,
            _ => false,
        }
}

pub(super) fn envelope_from_event(
    _event: &StoredEvent,
    _decoded: &DecodedAttemptEvent,
) -> Result<AttemptCommandEnvelopeV1, AttemptErrorV1> {
    // Retired event binding is not a DeclaredRef conversion or an Exact path.
    Err(not_yet_migrated())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptWire {
    binding: Value,
    canonical_root_identity: IdentityWire,
    implementation_root_identity: IdentityWire,
    implementation_git_dir: String,
    implementation_git_dir_identity: IdentityWire,
    common_dir_identity: IdentityWire,
    #[serde(default, deserialize_with = "present_non_null")]
    durable_mount: Option<Value>,
    root: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DurableMountWire {
    roots_digest: String,
    common_dir_digest: String,
    #[serde(default, deserialize_with = "present_non_null")]
    canonical_checkout_digest: Option<Value>,
    #[serde(default, deserialize_with = "present_non_null")]
    common_dir_object_digest: Option<Value>,
    #[serde(deserialize_with = "Option::<u64>::deserialize")]
    legacy_device: Option<u64>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityWire {
    device: u64,
    inode: u64,
}

impl From<IdentityWire> for FileIdentity {
    fn from(value: IdentityWire) -> Self {
        Self {
            device: value.device,
            inode: value.inode,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StampWire {
    identity: IdentityWire,
    len: u64,
    modified_ns: u128,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BaselineWire {
    accepted_head: Value,
    index_stamp: StampWire,
    untracked: Vec<String>,
    ignored: Vec<String>,
    root: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FixedWire {
    #[serde(default, deserialize_with = "present_non_null")]
    canonical_projection: Option<Value>,
    #[serde(default, deserialize_with = "present_non_null")]
    participant_basis: Option<Value>,
    attempt_id: String,
    project_id: String,
    plan_ref: Value,
    work_package_spec_ref: Value,
    work_package_spec_readiness_root: String,
    workspace_receipt_root: String,
    base_commit: String,
    implementation_commit: String,
    changed_paths: Vec<String>,
    root: String,
}

pub(super) fn decode_workspace(
    value: Value,
    id: &AttemptId,
) -> Result<AttemptWorkspaceReceiptV1, AttemptErrorV1> {
    let wire: ReceiptWire = from_value(value, id)?;
    let receipt = AttemptWorkspaceReceiptV1 {
        binding: model(
            value_from(wire.binding)?,
            WorkspaceBinding::from_json_v1,
            id,
        )?,
        canonical_root_identity: wire.canonical_root_identity.into(),
        implementation_root_identity: wire.implementation_root_identity.into(),
        implementation_git_dir: OpaqueLocator::new(wire.implementation_git_dir)
            .map_err(|_| corrupt(id))?,
        implementation_git_dir_identity: wire.implementation_git_dir_identity.into(),
        common_dir_identity: wire.common_dir_identity.into(),
        durable_mount: wire
            .durable_mount
            .map(|value| {
                let mount: DurableMountWire = from_value(value, id)?;
                if (mount.canonical_checkout_digest.is_some() && mount.legacy_device.is_some())
                    || (mount.common_dir_object_digest.is_some()
                        && mount.canonical_checkout_digest.is_none())
                {
                    return Err(corrupt(id));
                }
                Ok::<_, AttemptErrorV1>(keelume_model::workspace::AttemptDurableMountV1 {
                    roots_digest: digest(&mount.roots_digest, id)?,
                    common_dir_digest: digest(&mount.common_dir_digest, id)?,
                    canonical_checkout_digest: mount
                        .canonical_checkout_digest
                        .map(|value| digest(value.as_str().ok_or_else(|| corrupt(id))?, id))
                        .transpose()?,
                    common_dir_object_digest: mount
                        .common_dir_object_digest
                        .map(|value| digest(value.as_str().ok_or_else(|| corrupt(id))?, id))
                        .transpose()?,
                    legacy_device: mount.legacy_device,
                })
            })
            .transpose()?,
        root: digest(&wire.root, id)?,
    };
    if roots::workspace_receipt_root(&receipt)? != receipt.root {
        return Err(corrupt(id));
    }
    Ok(receipt)
}

pub(super) fn decode_baseline(
    value: Value,
    id: &AttemptId,
) -> Result<AttemptBaselineInventoryV1, AttemptErrorV1> {
    let wire: BaselineWire = from_value(value, id)?;
    let untracked = paths(wire.untracked, id)?;
    let ignored = paths(wire.ignored, id)?;
    ensure_sorted_unique(&untracked, id)?;
    ensure_sorted_unique(&ignored, id)?;
    let inventory = AttemptBaselineInventoryV1 {
        accepted_head: model(wire.accepted_head, GitHead::from_json_v1, id)?,
        index_stamp: FileStamp {
            identity: wire.index_stamp.identity.into(),
            len: wire.index_stamp.len,
            modified_ns: wire.index_stamp.modified_ns,
        },
        untracked,
        ignored,
        root: digest(&wire.root, id)?,
    };
    if roots::baseline_inventory_root(&inventory)? != inventory.root {
        return Err(corrupt(id));
    }
    Ok(inventory)
}

pub(super) fn decode_fixed_diff(
    value: Value,
    id: &AttemptId,
) -> Result<FixedDiffV1, AttemptErrorV1> {
    let wire: FixedWire = from_value(value, id)?;
    let changed_paths = paths(wire.changed_paths, id)?;
    ensure_sorted_unique(&changed_paths, id)?;
    let fixed = FixedDiffV1 {
        canonical_projection: wire
            .canonical_projection
            .map(|value| decode_canonical_projection(value, id))
            .transpose()?,
        participant_basis: wire
            .participant_basis
            .map(crate::identity::ParticipantBasisV3::from_json)
            .transpose()
            .map_err(|_| corrupt(id))?,
        attempt_id: AttemptId::new(wire.attempt_id).map_err(|_| corrupt(id))?,
        project_id: ProjectId::new(wire.project_id).map_err(|_| corrupt(id))?,
        plan_ref: model(wire.plan_ref, PlanRef::from_json_v1, id)?,
        work_package_spec_ref: model(
            wire.work_package_spec_ref,
            WorkPackageSpecRef::from_json_v1,
            id,
        )?,
        work_package_spec_readiness_root: digest(&wire.work_package_spec_readiness_root, id)?,
        workspace_receipt_root: digest(&wire.workspace_receipt_root, id)?,
        base_commit: GitCommitId::new(wire.base_commit).map_err(|_| corrupt(id))?,
        implementation_commit: GitCommitId::new(wire.implementation_commit)
            .map_err(|_| corrupt(id))?,
        changed_paths,
        root: digest(&wire.root, id)?,
    };
    if roots::fixed_diff_root(&fixed)? != fixed.root {
        return Err(corrupt(id));
    }
    Ok(fixed)
}

// Private wire values do not expose constructors for an authority-bearing
// projection. The reducer checks its exact policy, range and every exclusion.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalPrefixWire {
    sequence: u64,
    event_digest: Option<String>,
    byte_length: u64,
    bytes_digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalSourceWire {
    generation_id: String,
    canonical_root: String,
    head: CanonicalPrefixWire,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalCurrentBaseWire {
    path: String,
    raw_digest: String,
    sequence: u64,
    event_digest: String,
    byte_offset: u64,
    byte_boundary: u64,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum CanonicalContentWire {
    LedgerPrefix {
        prefix: CanonicalPrefixWire,
    },
    ImmutableArtifact {
        raw_digest: String,
    },
    CurrentBase {
        profile: Value,
        coordinate: CanonicalCurrentBaseWire,
    },
    CurrentPointer {
        profile: Value,
        current: CanonicalCurrentBaseWire,
        previous: Value,
        raw_digest: String,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalCutWire {
    sequence: u64,
    event_digest: Option<String>,
    encoded_byte_count: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalSegmentStartWire {
    ordinal: u64,
    before: CanonicalCutWire,
    previous_seal_digest: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalSegmentPrefixWire {
    start: CanonicalSegmentStartWire,
    through: CanonicalCutWire,
    byte_length: u64,
    bytes_digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalSegmentSealWire {
    prefix: CanonicalSegmentPrefixWire,
    raw_digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalSegmentHeadWire {
    active: CanonicalSegmentStartWire,
    raw_digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalSegmentedSourceWire {
    source_format: u64,
    generation_id: String,
    canonical_root: String,
    profile: Value,
    cut: CanonicalCutWire,
    head: CanonicalSegmentHeadWire,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalSegmentRangeWire {
    ordinal: u64,
    byte_offset: u64,
    byte_boundary: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalSegmentPositionWire {
    ordinal: u64,
    byte_boundary: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalSegmentedBaseWire {
    path: String,
    raw_digest: String,
    cut: CanonicalCutWire,
    anchor_range: CanonicalSegmentRangeWire,
    resume_at: CanonicalSegmentPositionWire,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum CanonicalSegmentedContentWire {
    SegmentPrefix {
        prefix: CanonicalSegmentPrefixWire,
    },
    SegmentSeal {
        seal: CanonicalSegmentSealWire,
    },
    SegmentHead {
        head: CanonicalSegmentHeadWire,
    },
    ImmutableArtifact {
        raw_digest: String,
    },
    CurrentBase {
        profile: Value,
        coordinate: CanonicalSegmentedBaseWire,
    },
    CurrentPointer {
        profile: Value,
        current: CanonicalSegmentedBaseWire,
        previous: Value,
        raw_digest: String,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalSegmentStageWire {
    retained_start: CanonicalSegmentStartWire,
    head: CanonicalSegmentHeadWire,
    active_prefix: CanonicalSegmentPrefixWire,
    project_raw_digest: String,
    current: CanonicalSegmentedBaseWire,
    previous: Value,
    pointer_raw_digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalVersionWire {
    mode: u32,
    content: Option<Value>,
    immutable_delivery: Option<CanonicalImmutableDeliveryWire>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalVersionV2Wire {
    mode: u32,
    content: Value,
    byte_length: u64,
    raw_digest: String,
    immutable_delivery: Option<CanonicalImmutableDeliveryWire>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalImmutableDeliveryWire {
    byte_length: u64,
    raw_digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalRetiredKeyWire {
    path: String,
    mode: u32,
    byte_length: u64,
    raw_digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalRetiredFileWire {
    byte_length: u64,
    raw_digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalRetiredPrefixWire {
    start: CanonicalSegmentStartWire,
    through: CanonicalCutWire,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalRetiredVersionWire {
    key: CanonicalRetiredKeyWire,
    role: keelume_model::current::RetiredGitVersionRoleV1,
    retired_file: CanonicalRetiredFileWire,
    segment_prefix: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalRetirementStageWire {
    membership: bool,
    coordinate: CanonicalSegmentedBaseWire,
    source: CanonicalCutWire,
    history_before: CanonicalCutWire,
    history_start: CanonicalSegmentPositionWire,
    plan: Value,
    retired_versions: Value,
    retired_version_rows: Vec<CanonicalRetiredVersionWire>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalPathWire {
    base: Option<Value>,
    head: Option<Value>,
    index: Option<Value>,
    live: Option<Value>,
    renamed: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalProjectionWire {
    version: String,
    source: Value,
    base_commit: String,
    head_commit: String,
    raw_changed_paths: Vec<String>,
    excluded: std::collections::BTreeMap<String, CanonicalPathWire>,
}
fn decode_canonical_prefix(
    wire: CanonicalPrefixWire,
    id: &AttemptId,
) -> Result<keelume_model::CanonicalLedgerPrefixV1, AttemptErrorV1> {
    if (wire.sequence == 0) != wire.event_digest.is_none()
        || (wire.sequence == 0) != (wire.byte_length == 0)
    {
        return Err(corrupt(id));
    }
    Ok(keelume_model::CanonicalLedgerPrefixV1 {
        sequence: wire.sequence,
        event_digest: wire.event_digest.map(|d| digest(&d, id)).transpose()?,
        byte_length: wire.byte_length,
        bytes_digest: digest(&wire.bytes_digest, id)?,
    })
}
fn decode_current_git_profile(
    value: Value,
    id: &AttemptId,
) -> Result<keelume_model::current::profile::CurrentProfile, AttemptErrorV1> {
    let profile = keelume_model::current::profile::CurrentProfile::from_json(
        &serde_json::to_vec(&value).map_err(|_| corrupt(id))?,
    )
    .map_err(|_| corrupt(id))?;
    if !super::workspace::is_current_git_profile(&profile) {
        return Err(corrupt(id));
    }
    Ok(profile)
}
fn decode_current_git_base(
    wire: CanonicalCurrentBaseWire,
    id: &AttemptId,
) -> Result<keelume_model::CanonicalCurrentBaseV2, AttemptErrorV1> {
    let value = keelume_model::CanonicalCurrentBaseV2 {
        path: RepoRelativePath::new(wire.path).map_err(|_| corrupt(id))?,
        raw_digest: digest(&wire.raw_digest, id)?,
        sequence: wire.sequence,
        event_digest: digest(&wire.event_digest, id)?,
        byte_offset: wire.byte_offset,
        byte_boundary: wire.byte_boundary,
    };
    if value.sequence == 0
        || value.byte_offset >= value.byte_boundary
        || value.path.as_str()
            != format!(
                ".keelume/current-v3/base-{}-{}.json",
                value.sequence,
                &value.raw_digest.as_str()[7..]
            )
    {
        return Err(corrupt(id));
    }
    Ok(value)
}

fn decode_legacy_canonical_content(
    value: Value,
    id: &AttemptId,
) -> Result<keelume_model::CanonicalAuthorityContentV1, AttemptErrorV1> {
    use keelume_model::CanonicalAuthorityContentV1 as C;
    let content: CanonicalContentWire = from_value(value, id)?;
    match content {
        CanonicalContentWire::LedgerPrefix { prefix } => {
            decode_canonical_prefix(prefix, id).map(|prefix| C::LedgerPrefix { prefix })
        }
        CanonicalContentWire::CurrentBase {
            profile,
            coordinate,
        } => Ok(C::CurrentBase {
            profile: decode_current_git_profile(profile, id)?,
            coordinate: decode_current_git_base(coordinate, id)?,
        }),
        CanonicalContentWire::CurrentPointer {
            profile,
            current,
            previous,
            raw_digest,
        } => {
            let current = decode_current_git_base(current, id)?;
            let previous = match previous {
                Value::Null => None,
                value => Some(decode_current_git_base(from_value(value, id)?, id)?),
            };
            if previous.as_ref().is_some_and(|value| {
                value.sequence >= current.sequence || value.byte_boundary > current.byte_offset
            }) {
                return Err(corrupt(id));
            }
            Ok(C::CurrentPointer {
                profile: decode_current_git_profile(profile, id)?,
                current,
                previous,
                raw_digest: digest(&raw_digest, id)?,
            })
        }
        CanonicalContentWire::ImmutableArtifact { raw_digest } => {
            digest(&raw_digest, id).map(|raw_digest| C::ImmutableArtifact { raw_digest })
        }
    }
}

fn decode_canonical_cut(
    wire: CanonicalCutWire,
    id: &AttemptId,
) -> Result<keelume_model::CanonicalEventCutV1, AttemptErrorV1> {
    let value = keelume_model::CanonicalEventCutV1 {
        sequence: wire.sequence,
        event_digest: wire
            .event_digest
            .map(|value| digest(&value, id))
            .transpose()?,
        encoded_byte_count: wire.encoded_byte_count,
    };
    if !super::workspace::valid_event_cut(&value) {
        return Err(corrupt(id));
    }
    Ok(value)
}
fn decode_segment_start(
    wire: CanonicalSegmentStartWire,
    id: &AttemptId,
) -> Result<keelume_model::CanonicalSegmentStartV1, AttemptErrorV1> {
    let value = keelume_model::CanonicalSegmentStartV1 {
        ordinal: wire.ordinal,
        before: decode_canonical_cut(wire.before, id)?,
        previous_seal_digest: wire
            .previous_seal_digest
            .map(|value| digest(&value, id))
            .transpose()?,
    };
    if !super::workspace::valid_segment_start(&value) {
        return Err(corrupt(id));
    }
    Ok(value)
}
fn decode_segment_head(
    wire: CanonicalSegmentHeadWire,
    id: &AttemptId,
) -> Result<keelume_model::CanonicalSegmentHeadV1, AttemptErrorV1> {
    Ok(keelume_model::CanonicalSegmentHeadV1 {
        active: decode_segment_start(wire.active, id)?,
        raw_digest: digest(&wire.raw_digest, id)?,
    })
}
fn decode_segment_prefix(
    wire: CanonicalSegmentPrefixWire,
    source: &keelume_model::CanonicalSegmentedSourceV1,
    id: &AttemptId,
) -> Result<keelume_model::CanonicalSegmentPrefixV1, AttemptErrorV1> {
    let value = keelume_model::CanonicalSegmentPrefixV1 {
        start: decode_segment_start(wire.start, id)?,
        through: decode_canonical_cut(wire.through, id)?,
        byte_length: wire.byte_length,
        bytes_digest: digest(&wire.bytes_digest, id)?,
    };
    if !super::workspace::valid_segment_prefix(source, &value) {
        return Err(corrupt(id));
    }
    Ok(value)
}
fn decode_segment_base(
    wire: CanonicalSegmentedBaseWire,
    source: &keelume_model::CanonicalSegmentedSourceV1,
    id: &AttemptId,
) -> Result<keelume_model::CanonicalSegmentedBaseV1, AttemptErrorV1> {
    let value = keelume_model::CanonicalSegmentedBaseV1 {
        path: RepoRelativePath::new(wire.path).map_err(|_| corrupt(id))?,
        raw_digest: digest(&wire.raw_digest, id)?,
        cut: decode_canonical_cut(wire.cut, id)?,
        anchor_range: keelume_model::CanonicalSegmentEventRangeV1 {
            ordinal: wire.anchor_range.ordinal,
            byte_offset: wire.anchor_range.byte_offset,
            byte_boundary: wire.anchor_range.byte_boundary,
        },
        resume_at: keelume_model::CanonicalSegmentPositionV1 {
            ordinal: wire.resume_at.ordinal,
            byte_boundary: wire.resume_at.byte_boundary,
        },
    };
    if if source.source_format == 1 {
        !super::workspace::valid_segmented_base(source, &source.profile, &value)
    } else {
        !super::workspace::valid_segmented_base_coordinates(source, &source.profile, &value)
    } {
        return Err(corrupt(id));
    }
    Ok(value)
}
fn decode_segment_previous(
    value: Value,
    source: &keelume_model::CanonicalSegmentedSourceV1,
    id: &AttemptId,
) -> Result<Option<keelume_model::CanonicalSegmentedBaseV1>, AttemptErrorV1> {
    match value {
        Value::Null => Ok(None),
        value => decode_segment_base(from_value(value, id)?, source, id).map(Some),
    }
}
fn decode_segmented_canonical_content(
    value: Value,
    source: &keelume_model::CanonicalSegmentedSourceV1,
    id: &AttemptId,
) -> Result<keelume_model::CanonicalSegmentedContentV1, AttemptErrorV1> {
    use keelume_model::CanonicalSegmentedContentV1 as C;
    match from_value::<CanonicalSegmentedContentWire>(value, id)? {
        CanonicalSegmentedContentWire::SegmentPrefix { prefix } => Ok(C::SegmentPrefix {
            prefix: decode_segment_prefix(prefix, source, id)?,
        }),
        CanonicalSegmentedContentWire::SegmentSeal { seal } => Ok(C::SegmentSeal {
            seal: keelume_model::CanonicalSegmentSealV1 {
                prefix: decode_segment_prefix(seal.prefix, source, id)?,
                raw_digest: digest(&seal.raw_digest, id)?,
            },
        }),
        CanonicalSegmentedContentWire::SegmentHead { head } => Ok(C::SegmentHead {
            head: decode_segment_head(head, id)?,
        }),
        CanonicalSegmentedContentWire::ImmutableArtifact { raw_digest } => {
            Ok(C::ImmutableArtifact {
                raw_digest: digest(&raw_digest, id)?,
            })
        }
        CanonicalSegmentedContentWire::CurrentBase {
            profile,
            coordinate,
        } => Ok(C::CurrentBase {
            profile: decode_current_git_profile(profile, id)?,
            coordinate: decode_segment_base(coordinate, source, id)?,
        }),
        CanonicalSegmentedContentWire::CurrentPointer {
            profile,
            current,
            previous,
            raw_digest,
        } => Ok(C::CurrentPointer {
            profile: decode_current_git_profile(profile, id)?,
            current: decode_segment_base(current, source, id)?,
            previous: decode_segment_previous(previous, source, id)?,
            raw_digest: digest(&raw_digest, id)?,
        }),
    }
}

fn decode_retirement_stage(
    value: Value,
    source: &keelume_model::CanonicalSegmentedSourceV1,
    id: &AttemptId,
) -> Result<super::workspace::AttemptCanonicalRetirementStageV2, AttemptErrorV1> {
    use keelume_model::current::{
        RetiredGitFileV1, RetiredGitSegmentPrefixV1, RetiredGitVersionKeyV1, RetiredGitVersionV1,
    };
    let wire: CanonicalRetirementStageWire = from_value(value, id)?;
    let rows = wire
        .retired_version_rows
        .into_iter()
        .map(|row| {
            let segment_prefix = if row.segment_prefix.is_null() {
                None
            } else {
                let prefix: CanonicalRetiredPrefixWire = from_value(row.segment_prefix, id)?;
                Some(RetiredGitSegmentPrefixV1 {
                    start: decode_segment_start(prefix.start, id)?,
                    through: decode_canonical_cut(prefix.through, id)?,
                })
            };
            Ok(RetiredGitVersionV1 {
                key: RetiredGitVersionKeyV1 {
                    path: RepoRelativePath::new(row.key.path).map_err(|_| corrupt(id))?,
                    mode: row.key.mode,
                    byte_length: row.key.byte_length,
                    raw_digest: digest(&row.key.raw_digest, id)?,
                },
                role: row.role,
                retired_file: RetiredGitFileV1 {
                    byte_length: row.retired_file.byte_length,
                    raw_digest: digest(&row.retired_file.raw_digest, id)?,
                },
                segment_prefix,
            })
        })
        .collect::<Result<Vec<_>, AttemptErrorV1>>()?;
    Ok(super::workspace::AttemptCanonicalRetirementStageV2 {
        membership: wire.membership,
        coordinate: decode_segment_base(wire.coordinate, source, id)?,
        source: decode_canonical_cut(wire.source, id)?,
        history_before: decode_canonical_cut(wire.history_before, id)?,
        history_start: keelume_model::CanonicalSegmentPositionV1 {
            ordinal: wire.history_start.ordinal,
            byte_boundary: wire.history_start.byte_boundary,
        },
        plan: keelume_model::canonical::ContentRefV1::from_value(wire.plan)
            .map_err(|_| corrupt(id))?,
        retired_versions: if wire.retired_versions.is_null() {
            None
        } else {
            Some(
                keelume_model::canonical::ContentRefV1::from_value(wire.retired_versions)
                    .map_err(|_| corrupt(id))?,
            )
        },
        retired_version_rows: rows,
    })
}

fn decode_physical_canonical_source(
    value: Value,
    expected_format: u64,
    id: &AttemptId,
) -> Result<keelume_model::CanonicalSegmentedSourceV1, AttemptErrorV1> {
    let wire: CanonicalSegmentedSourceWire = from_value(value, id)?;
    let source = keelume_model::CanonicalSegmentedSourceV1 {
        source_format: wire.source_format,
        generation_id: keelume_model::GenerationId::new(wire.generation_id)
            .map_err(|_| corrupt(id))?,
        canonical_root: OpaqueLocator::new(wire.canonical_root).map_err(|_| corrupt(id))?,
        profile: decode_current_git_profile(wire.profile, id)?,
        cut: decode_canonical_cut(wire.cut, id)?,
        head: decode_segment_head(wire.head, id)?,
    };
    if source.source_format != expected_format || !super::workspace::valid_segmented_source(&source)
    {
        return Err(corrupt(id));
    }
    Ok(source)
}

fn decode_canonical_source(
    value: Value,
    id: &AttemptId,
) -> Result<super::workspace::AttemptCanonicalSourceV2, AttemptErrorV1> {
    use super::workspace::AttemptCanonicalSourceV2 as S;
    // No untagged decoding: a malformed/unknown segmented format cannot fall
    // back to legacy, whose exact serialized shape remains unchanged.
    match value.get("source_format") {
        None => {
            let wire: CanonicalSourceWire = from_value(value, id)?;
            Ok(S::Legacy(keelume_model::CanonicalAuthoritySourceV1 {
                generation_id: keelume_model::GenerationId::new(wire.generation_id)
                    .map_err(|_| corrupt(id))?,
                canonical_root: OpaqueLocator::new(wire.canonical_root).map_err(|_| corrupt(id))?,
                head: decode_canonical_prefix(wire.head, id)?,
            }))
        }
        Some(format) if format.as_u64() == Some(1) => {
            decode_physical_canonical_source(value, 1, id).map(S::Segmented)
        }
        Some(format) if format.as_u64() == Some(2) => {
            let mut common = value;
            let project = common
                .as_object_mut()
                .and_then(|value| value.remove("project_id"))
                .and_then(|value| value.as_str().map(str::to_owned))
                .ok_or_else(|| corrupt(id))?;
            Ok(S::Retirement {
                source: decode_physical_canonical_source(common, 2, id)?,
                project_id: keelume_model::ProjectId::new(project).map_err(|_| corrupt(id))?,
            })
        }
        Some(_) => Err(corrupt(id)),
    }
}

fn decode_canonical_version(
    wire: Option<Value>,
    source: &super::workspace::AttemptCanonicalSourceV2,
    id: &AttemptId,
) -> Result<Option<super::workspace::AttemptCanonicalVersionV1>, AttemptErrorV1> {
    use super::workspace::{AttemptCanonicalContentV2 as C, AttemptCanonicalSourceV2 as S};
    wire.map(|value| {
        if matches!(source, S::Legacy(_)) && value.get("immutable_delivery").is_some() {
            return Err(corrupt(id));
        }
        let (mode, content, bytes, immutable_delivery) = if source.retirement_aware() {
            let wire: CanonicalVersionV2Wire = from_value(value, id)?;
            (
                wire.mode,
                (!wire.content.is_null()).then_some(wire.content),
                Some(super::workspace::AttemptCanonicalBytesV2 {
                    byte_length: wire.byte_length,
                    raw_digest: digest(&wire.raw_digest, id)?,
                }),
                wire.immutable_delivery,
            )
        } else {
            let wire: CanonicalVersionWire = from_value(value, id)?;
            (wire.mode, wire.content, None, wire.immutable_delivery)
        };
        let immutable_delivery = immutable_delivery
            .map(|wire| {
                if wire.byte_length == 0 || matches!(source, S::Legacy(_)) {
                    return Err(corrupt(id));
                }
                Ok(super::workspace::AttemptCanonicalBytesV2 {
                    byte_length: wire.byte_length,
                    raw_digest: digest(&wire.raw_digest, id)?,
                })
            })
            .transpose()?;
        Ok(super::workspace::AttemptCanonicalVersionV1 {
            mode,
            bytes,
            immutable_delivery,
            content: content
                .map(|value| match source {
                    S::Legacy(_) => decode_legacy_canonical_content(value, id).map(C::Legacy),
                    S::Segmented(source) | S::Retirement { source, .. } => {
                        decode_segmented_canonical_content(value, source, id).map(C::Segmented)
                    }
                })
                .transpose()?,
        })
    })
    .transpose()
}
fn decode_canonical_paths(
    wire: std::collections::BTreeMap<String, CanonicalPathWire>,
    source: &super::workspace::AttemptCanonicalSourceV2,
    id: &AttemptId,
) -> Result<
    std::collections::BTreeMap<RepoRelativePath, super::workspace::AttemptCanonicalPathFactsV1>,
    AttemptErrorV1,
> {
    wire.into_iter()
        .map(|(path, fact)| {
            Ok((
                RepoRelativePath::new(path).map_err(|_| corrupt(id))?,
                super::workspace::AttemptCanonicalPathFactsV1 {
                    base: decode_canonical_version(fact.base, source, id)?,
                    head: decode_canonical_version(fact.head, source, id)?,
                    index: decode_canonical_version(fact.index, source, id)?,
                    live: decode_canonical_version(fact.live, source, id)?,
                    renamed: fact.renamed,
                },
            ))
        })
        .collect()
}
fn take_segmented_stages(
    value: &mut Value,
    id: &AttemptId,
) -> Result<(Option<[Value; 4]>, bool), AttemptErrorV1> {
    let Some(stages) = value
        .as_object_mut()
        .and_then(|object| object.remove("segmented_stages"))
    else {
        return Ok((None, false));
    };
    let stages = match stages {
        Value::Null => None,
        Value::Array(values) => Some(values.try_into().map_err(|_| corrupt(id))?),
        _ => return Err(corrupt(id)),
    };
    Ok((stages, true))
}

fn decode_segmented_stages(
    wire: Option<[Value; 4]>,
    field_present: bool,
    source: &super::workspace::AttemptCanonicalSourceV2,
    id: &AttemptId,
) -> Result<Option<Box<[super::workspace::AttemptCanonicalSegmentStageV1; 4]>>, AttemptErrorV1> {
    use super::workspace::AttemptCanonicalSourceV2 as S;
    match source {
        S::Legacy(_) if !field_present => Ok(None),
        S::Legacy(_) => Err(corrupt(id)),
        S::Segmented(physical)
        | S::Retirement {
            source: physical, ..
        } => {
            let mut stages = Vec::with_capacity(4);
            for mut value in wire.ok_or_else(|| corrupt(id))? {
                let retirement_present = value.get("retirements").is_some();
                let retirements = if source.retirement_aware() {
                    let Value::Array(rows) = value
                        .as_object_mut()
                        .and_then(|value| value.remove("retirements"))
                        .ok_or_else(|| corrupt(id))?
                    else {
                        return Err(corrupt(id));
                    };
                    let mut decoded = Vec::with_capacity(rows.len());
                    for row in rows {
                        decoded.push(decode_retirement_stage(row, physical, id)?);
                    }
                    Some(decoded)
                } else {
                    if retirement_present {
                        return Err(corrupt(id));
                    }
                    None
                };
                let wire: CanonicalSegmentStageWire = from_value(value, id)?;
                stages.push(super::workspace::AttemptCanonicalSegmentStageV1 {
                    retained_start: decode_segment_start(wire.retained_start, id)?,
                    head: decode_segment_head(wire.head, id)?,
                    active_prefix: decode_segment_prefix(wire.active_prefix, physical, id)?,
                    project_raw_digest: digest(&wire.project_raw_digest, id)?,
                    current: decode_segment_base(wire.current, physical, id)?,
                    previous: decode_segment_previous(wire.previous, physical, id)?,
                    pointer_raw_digest: digest(&wire.pointer_raw_digest, id)?,
                    retirements,
                });
            }
            let stages: Box<[super::workspace::AttemptCanonicalSegmentStageV1; 4]> = stages
                .into_boxed_slice()
                .try_into()
                .map_err(|_| corrupt(id))?;
            if !super::workspace::validate_segmented_stages(physical, &stages) {
                return Err(corrupt(id));
            }
            Ok(Some(stages))
        }
    }
}
pub(super) fn decode_canonical_projection(
    mut value: Value,
    id: &AttemptId,
) -> Result<super::workspace::AttemptCanonicalProjectionV1, AttemptErrorV1> {
    let (stages, stages_present) = take_segmented_stages(&mut value, id)?;
    let wire: CanonicalProjectionWire = from_value(value, id)?;
    if wire.version != "verified-authority-v1" {
        return Err(corrupt(id));
    }
    let source = decode_canonical_source(wire.source, id)?;
    let raw_changed_paths = paths(wire.raw_changed_paths, id)?;
    ensure_sorted_unique(&raw_changed_paths, id)?;
    let excluded = decode_canonical_paths(wire.excluded, &source, id)?;
    let segmented_stages = decode_segmented_stages(stages, stages_present, &source, id)?;
    let proof = super::workspace::AttemptCanonicalProjectionV1 {
        version: keelume_model::CanonicalProjectionV1::VerifiedAuthorityV1,
        source,
        base_commit: GitCommitId::new(wire.base_commit).map_err(|_| corrupt(id))?,
        head_commit: GitCommitId::new(wire.head_commit).map_err(|_| corrupt(id))?,
        raw_changed_paths,
        excluded,
        segmented_stages,
    };
    let has_immutable_delivery = proof.excluded.values().any(|facts| {
        [&facts.base, &facts.head, &facts.index, &facts.live]
            .into_iter()
            .flatten()
            .any(|version| version.immutable_delivery.is_some())
    });
    if (proof.source.retirement_aware() || has_immutable_delivery)
        && !proof.validate(
            &proof.base_commit,
            &proof.head_commit,
            &proof.delivery_paths(),
        )
    {
        return Err(corrupt(id));
    }
    Ok(proof)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalFactsWire {
    source: Value,
    source_revalidated: bool,
    base_commit: String,
    head_commit: String,
    paths: std::collections::BTreeMap<String, CanonicalPathWire>,
}

pub(super) fn decode_canonical_facts(
    mut value: Value,
    id: &AttemptId,
) -> Result<super::live::RecordedCanonicalFactsV1, AttemptErrorV1> {
    let (stages, stages_present) = take_segmented_stages(&mut value, id)?;
    let wire: CanonicalFactsWire = from_value(value, id)?;
    let source = decode_canonical_source(wire.source, id)?;
    let paths = decode_canonical_paths(wire.paths, &source, id)?;
    let segmented_stages = decode_segmented_stages(stages, stages_present, &source, id)?;
    if segmented_stages.is_some() && !paths.is_empty() {
        return Err(corrupt(id));
    }
    Ok(super::live::RecordedCanonicalFactsV1 {
        source,
        source_revalidated: wire.source_revalidated,
        base_commit: GitCommitId::new(wire.base_commit).map_err(|_| corrupt(id))?,
        head_commit: GitCommitId::new(wire.head_commit).map_err(|_| corrupt(id))?,
        paths,
        segmented_stages,
    })
}

fn present_non_null<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Value>, D::Error> {
    let value = Value::deserialize(deserializer)?;
    if value.is_null() {
        return Err(serde::de::Error::custom(
            "omit optional field instead of null",
        ));
    }
    Ok(Some(value))
}

fn model<T>(
    value: Value,
    decoder: fn(&[u8]) -> Result<T, keelume_model::ModelError>,
    id: &AttemptId,
) -> Result<T, AttemptErrorV1> {
    let bytes = canonicalize_json_value_v1(&value).map_err(|_| corrupt(id))?;
    decoder(&bytes).map_err(|_| corrupt(id))
}

fn from_value<T: DeserializeOwned>(value: Value, id: &AttemptId) -> Result<T, AttemptErrorV1> {
    serde_json::from_value(value).map_err(|_| corrupt(id))
}

fn value_from(value: Value) -> Result<Value, AttemptErrorV1> {
    Ok(value)
}

fn digest(value: &str, id: &AttemptId) -> Result<Sha256Digest, AttemptErrorV1> {
    Sha256Digest::new(value).map_err(|_| corrupt(id))
}

fn paths(values: Vec<String>, id: &AttemptId) -> Result<Vec<RepoRelativePath>, AttemptErrorV1> {
    values
        .into_iter()
        .map(|value| RepoRelativePath::new(value).map_err(|_| corrupt(id)))
        .collect()
}

fn ensure_sorted_unique<T: Serialize>(values: &[T], id: &AttemptId) -> Result<(), AttemptErrorV1> {
    let bytes = values
        .iter()
        .map(|value| serde_json::to_value(value).map_err(|_| corrupt(id)))
        .map(|value| {
            value.and_then(|value| canonicalize_json_value_v1(&value).map_err(|_| corrupt(id)))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if bytes.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(corrupt(id));
    }
    Ok(())
}

fn corrupt(id: &AttemptId) -> AttemptErrorV1 {
    super::reducer::corrupt(id)
}
