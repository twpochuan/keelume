use keelume_model::{GenerationId, NG_PROTOCOL, Sha256Digest, canonical::parse_json_strict};
use keelume_store::{
    Store, StoreRoot,
    current_state::{CurrentCutV2, CurrentTailRepairPlanV1},
    recovery::TailRepairOutcome,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{AppOutput, error::AppError};
use std::path::Path;

/// Resume only the existing retirement named by its complete original request.
pub fn retirement(roots: crate::OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    crate::mutation::recover_current_retirement(
        roots,
        keelume_engine::project_bootstrap::BootstrapRetirementRequestV1::from_json(bytes)?,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TailApplyRequest {
    protocol: String,
    generation_id: String,
    active_ordinal: u64,
    head_raw_digest: String,
    active_source_digest: String,
    valid_cut: TailRepairCut,
    original_len: u64,
    truncate_to: u64,
    #[serde(deserialize_with = "required_nullable_digest")]
    prefix_last_digest: Option<Sha256Digest>,
    suffix_digest: String,
    plan_digest: String,
    confirmation: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TailRepairCut {
    generation_id: String,
    last_sequence: u64,
    #[serde(deserialize_with = "required_nullable_digest")]
    last_digest: Option<Sha256Digest>,
    byte_boundary: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheRebuildRequest {
    protocol: String,
    generation_id: String,
    expected_last_sequence: u64,
    #[serde(deserialize_with = "required_nullable_digest")]
    expected_last_digest: Option<Sha256Digest>,
    confirmation: String,
}

/// Recovery intentionally opens only Store, not a full authority-bound project.
/// Keep opening before request-file I/O in CLI, and never expose the handle.
pub struct RecoverySessionV1 {
    store: Store,
}
#[derive(Clone, Copy, Debug)]
pub enum RecoveryMutationV1 {
    TailApply,
    CacheRebuild,
}
impl RecoverySessionV1 {
    pub fn open(root: &Path) -> Result<Self, AppError> {
        let (store, _) = Store::open_current_recovery_v2(
            StoreRoot::new(root.to_path_buf()),
            &crate::read_view::acquisition::current_profile(),
        )?;
        Ok(Self { store })
    }
    pub fn tail_plan(self) -> Result<AppOutput, AppError> {
        let source = self
            .store
            .inspect_current_recovery_v2(&crate::read_view::acquisition::current_profile())?;
        let plan = self
            .store
            .current_tail_repair_plan_v2(&source)?
            .ok_or_else(|| {
                AppError::new(
                    crate::error::AppErrorSource::Store,
                    "recovery_required",
                    Value::Null,
                    "ledger has no truncated suffix to plan",
                )
            })?;
        let mut value = serde_json::to_value(plan)
            .map_err(|error| AppError::cli("output_encoding", error.to_string()))?;
        value["protocol"] = json!(NG_PROTOCOL);
        self.store.check_current_v2(&source)?;
        // Preserve the strict tail-apply round trip: the caller adds only
        // confirmation. Owner diagnostics belong to doctor, not this plan.
        Ok(AppOutput::new(value))
    }
    pub fn execute(self, kind: RecoveryMutationV1, bytes: &[u8]) -> Result<AppOutput, AppError> {
        let value = match kind {
            RecoveryMutationV1::TailApply => tail_apply(&self.store, bytes),
            RecoveryMutationV1::CacheRebuild => cache_rebuild(&self.store, bytes),
        }?;
        Ok(AppOutput::new(value))
    }
}
fn parse<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, AppError> {
    serde_json::from_value(parse_json_strict(bytes)?)
        .map_err(|error| AppError::cli("invalid_request", error.to_string()))
}

// Explicit null is a valid empty-prefix observation; a missing key is not.
// deserialize_with (without default) retains that distinction for Option.
fn required_nullable_digest<'de, D>(deserializer: D) -> Result<Option<Sha256Digest>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)?
        .map(|value| Sha256Digest::new(value).map_err(serde::de::Error::custom))
        .transpose()
}

fn tail_apply(store: &Store, bytes: &[u8]) -> Result<Value, AppError> {
    let raw: TailApplyRequest = parse(bytes)?;
    let generation_id = require_generation(store, &raw.protocol, raw.generation_id)?;
    let plan = CurrentTailRepairPlanV1 {
        generation_id,
        active_ordinal: raw.active_ordinal,
        head_raw_digest: Sha256Digest::new(raw.head_raw_digest)?,
        active_source_digest: Sha256Digest::new(raw.active_source_digest)?,
        valid_cut: CurrentCutV2 {
            generation_id: require_generation(store, &raw.protocol, raw.valid_cut.generation_id)?,
            last_sequence: raw.valid_cut.last_sequence,
            last_digest: raw.valid_cut.last_digest,
            byte_boundary: raw.valid_cut.byte_boundary,
        },
        original_len: raw.original_len,
        truncate_to: raw.truncate_to,
        prefix_last_digest: raw.prefix_last_digest,
        suffix_digest: Sha256Digest::new(raw.suffix_digest)?,
        plan_digest: Sha256Digest::new(raw.plan_digest)?,
    };
    let expected = format!("apply_tail_repair:{}", plan.plan_digest.as_str());
    if raw.confirmation != expected {
        return Err(AppError::cli(
            "confirmation_mismatch",
            "tail repair confirmation does not bind the plan digest",
        ));
    }
    let profile = crate::read_view::acquisition::current_profile();
    let before = store.inspect_current_recovery_v2(&profile)?;
    store.check_current_v2(&before)?;
    let (lease, current) =
        store.acquire_current_recovery_writer_with_source_v2(&profile, Some(&before))?;
    // Store checks the full physical plan under the writer. Semantic owner
    // qualification must not veto removal of only a genuine partial suffix.
    let outcome = store.apply_current_tail_repair_v2(&lease, &current, &plan)?;
    let repaired = store.acquire_current_v2(&profile)?;
    if repaired.cut() != &plan.valid_cut
        || repaired.active_segment_ordinal() != plan.active_ordinal
        || repaired.active_segment_byte_length() != plan.truncate_to
        || repaired.cut().last_digest != plan.prefix_last_digest
        || repaired.cut().last_sequence != current.cut().last_sequence
        || repaired.partial_tail().is_some()
    {
        return Err(AppError::cli(
            "recovery_required",
            "tail repair did not preserve the exact complete-event prefix",
        ));
    }
    store.check_current_v2(&repaired)?;
    Ok(json!({
        "protocol": NG_PROTOCOL,
        "generation_id": plan.generation_id,
        "outcome": match outcome {
            TailRepairOutcome::Applied => "applied",
            TailRepairOutcome::AlreadyApplied => "already_applied",
        },
        "plan_digest": plan.plan_digest,
    }))
}

fn cache_rebuild(store: &Store, bytes: &[u8]) -> Result<Value, AppError> {
    let raw: CacheRebuildRequest = parse(bytes)?;
    require_generation(store, &raw.protocol, raw.generation_id)?;
    if raw.confirmation != "rebuild_cache" {
        return Err(AppError::cli(
            "confirmation_mismatch",
            "cache rebuild confirmation must equal rebuild_cache",
        ));
    }
    let profile = crate::read_view::acquisition::current_profile();
    let source = store.acquire_current_v2(&profile)?;
    if source.cut().last_sequence != raw.expected_last_sequence
        || source.cut().last_digest != raw.expected_last_digest
    {
        return Err(AppError::cli(
            "stale_snapshot",
            "current cut differs from cache rebuild request",
        ));
    }
    store.check_current_v2(&source)?;
    let (lease, current) = store.acquire_current_writer_with_source_v2(&profile, Some(&source))?;
    if current.cut() != source.cut() || current.profile() != source.profile() {
        return Err(AppError::cli(
            "stale_snapshot",
            "current cut changed before writer acquisition",
        ));
    }
    store.check_current_v2(&source)?;
    store.check_current_v2(&current)?;
    let expected_cut = current.cut().clone();
    // The operation locator is derived from the physical event chain. It may
    // need repair before owner restoration can locate necessary Review events.
    if let Err(error) = store.rebuild_current_locator_v2(&lease, &current) {
        return Err(cache_recovery_effects(
            store,
            error.into(),
            &expected_cut,
            "may_have_changed",
            "unchanged",
        ));
    }

    let mut base_effect = "unchanged";
    let result = (|| -> Result<Value, AppError> {
        let qualified = crate::read_view::acquisition::acquire_current(store)?;
        if qualified.source.cut() != &expected_cut {
            return Err(AppError::cli(
                "stale_snapshot",
                "canonical event cut changed after locator rebuilding",
            ));
        }
        qualified.require_settled()?;
        qualified.check(store)?;
        let repair_base = qualified.source.used_previous_base() || qualified.source.rollover_due();
        let repaired = if repair_base {
            let owners = qualified.initialized()?;
            let (states, contents) = owners.owner_states_with_contents()?;
            let dependencies = owners.dependencies(store.project_artifact())?;
            // Once the repair call starts, failure cannot honestly claim that
            // every derived current-base byte remained unchanged.
            base_effect = "may_have_changed";
            let publications =
                crate::read_view::acquisition::publish_current_contents(store, &lease, &contents)?;
            store.check_content_publications_v1(&publications)?;
            let repaired =
                store.repair_current_base_v2(&lease, &qualified.source, &states, &dependencies)?;
            base_effect = if repaired { "repaired" } else { "unchanged" };
            repaired
        } else {
            false
        };
        let reopened = crate::read_view::acquisition::acquire_current(store)?;
        if reopened.source.cut() != &expected_cut {
            return Err(AppError::cli(
                "stale_snapshot",
                "recovery changed the canonical event cut",
            ));
        }
        reopened.require_settled()?;
        reopened.check(store)?;
        Ok(json!({
            "protocol": NG_PROTOCOL,
            "generation_id": store.generation_id(),
            "read_prefix": reopened.source.cut(),
            "locator": "rebuilt",
            "current_base_repaired": repaired,
            "domain_mutation": false,
            "write_authorized": false,
        }))
    })();
    result.map_err(|error| {
        cache_recovery_effects(store, error, &expected_cut, "rebuilt", base_effect)
    })
}

fn cache_recovery_effects(
    store: &Store,
    error: AppError,
    expected_cut: &keelume_store::current_state::CurrentCutV2,
    locator: &str,
    current_base: &str,
) -> AppError {
    // A fresh physical observation is diagnostic, not semantic qualification.
    // Failure to obtain it stays unknown rather than becoming an unchanged cut.
    let observed = (|| -> Result<keelume_store::current_state::CurrentCutV2, AppError> {
        let source = store.acquire_current_v2(&crate::read_view::acquisition::current_profile())?;
        store.check_current_v2(&source)?;
        Ok(source.cut().clone())
    })();
    let (domain_event_cut, observation) = match observed {
        Ok(cut) => (
            if &cut == expected_cut {
                "unchanged"
            } else {
                "changed"
            },
            json!({"read_prefix": cut}),
        ),
        Err(observation) => (
            "unavailable",
            json!({
                "source": observation.source_kind(),
                "code": observation.code(),
                "detail": observation.detail(),
            }),
        ),
    };
    AppError::new(
        error.source_kind(),
        error.code().to_owned(),
        json!({
            "derived_effects": {
                "locator": locator,
                "current_base": current_base,
            },
            "domain_event_cut": domain_event_cut,
            "domain_mutation_requested": false,
            "expected_read_prefix": expected_cut,
            "domain_cut_observation": observation,
            "write_authorized": false,
        }),
        error.detail().to_owned(),
    )
    .with_cause(error)
    .with_stage("cache_recovery_effects")
}

fn require_generation(
    store: &Store,
    protocol: &str,
    value: String,
) -> Result<GenerationId, AppError> {
    if protocol != NG_PROTOCOL {
        return Err(AppError::cli(
            "invalid_request",
            "protocol must be keelume/1",
        ));
    }
    let generation = GenerationId::new(value)?;
    if &generation != store.generation_id() {
        return Err(AppError::cli(
            "generation_mismatch",
            "request belongs to another governance generation",
        ));
    }
    Ok(generation)
}
