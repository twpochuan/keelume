//! Direct pure reducer/root/scope witnesses; no Store/Git history or acquired source.
use keelume_model::path::PathRule;
use keelume_model::workspace::{FileIdentity, FileStamp};
use keelume_model::{
    ActorId, ActorRef, Attempt, AttemptId, AttemptState, GitCommitId, GitHead, ModelSchemaVersion,
    OpaqueLocator, PlanId, PlanRef, ProjectId, RepoRelativePath, ReviewVerdict, Revision,
    Sha256Digest, ValidatedText, WorkPackageId, WorkPackageSpecRef, WorkspaceBinding,
    canonicalize_json_value_v1,
};

use super::{
    AttemptBaselineInventoryV1, AttemptErrorCodeV1, AttemptRecordV1, AttemptReviewReceiptV1,
    AttemptStartQuoteV1, AttemptStatsV1, AttemptWorkspaceReceiptV1, FixedDiffV1, reducer, roots,
    wire,
};

#[test]
fn assert_active_scope_stats() {
    let candidate_rules = [
        PathRule::Tree(RepoRelativePath::new("candidate/a").unwrap()),
        PathRule::Tree(RepoRelativePath::new("candidate/b").unwrap()),
    ];
    let mut stats = AttemptStatsV1::default();
    let mut conflict = None;
    for index in 0..1_000 {
        let current_id = AttemptId::new(format!("ACTIVE-{index:04}")).unwrap();
        let current_paths = [
            RepoRelativePath::new(format!("history/{index:04}/a")).unwrap(),
            RepoRelativePath::new(format!("history/{index:04}/b")).unwrap(),
        ];
        super::start::visit_active_scope(
            &current_id,
            true,
            &current_paths,
            &candidate_rules,
            &mut stats,
            &mut conflict,
        )
        .unwrap();
    }
    stats.finish().unwrap();
    assert_eq!(
        stats,
        AttemptStatsV1 {
            replayed_events: 0,
            records_visited: 1_000,
            operation_lookups: 0,
            dependency_edges_visited: 0,
            active_attempts_visited: 1_000,
            scope_overlap_comparisons: 4_000,
            workset_paths_visited: 0,
            authorized_paths: 0,
            events_emitted: 0,
            work_units: 6_000,
        }
    );
    assert_eq!(conflict, None);
}

#[test]
fn attempt_receipts_span_checked_mounts_and_replay_the_original_root() {
    use super::workspace::{
        same_scope_repository, workspace_identity_difference, workspace_receipt,
    };
    use keelume_model::workspace::{AttemptDurableMountV1, CapsuleWorkspaceFactsV1};
    let state = pure_start_state(None);
    let record = state.records.values().next().unwrap();
    let old = record.effective_workspace_receipt();
    let id = &record.attempt.id;
    let original = serde_json::to_value(old).unwrap();
    assert_eq!(
        old.root.as_str(),
        "sha256:e1ccd0d3c94f57c9067d33fa6961363a822b76785bc06bf468b5d20d801e1c08"
    );
    assert!(original.get("durable_mount").is_none());
    assert_eq!(&wire::decode_workspace(original.clone(), id).unwrap(), old);
    let on_device = |device, mount| CapsuleWorkspaceFactsV1 {
        binding: old.binding.clone(),
        canonical_root_identity: FileIdentity {
            device,
            ..old.canonical_root_identity
        },
        implementation_root_identity: FileIdentity {
            device,
            ..old.implementation_root_identity
        },
        implementation_git_dir: old.implementation_git_dir.as_str().to_owned(),
        implementation_git_dir_identity: FileIdentity {
            device,
            ..old.implementation_git_dir_identity
        },
        common_dir_identity: FileIdentity {
            device,
            ..old.common_dir_identity
        },
        durable_mount: mount,
    };
    let digest = |c: &str| Sha256Digest::new(format!("sha256:{}", c.repeat(64))).unwrap();
    let mount = AttemptDurableMountV1 {
        roots_digest: digest("1"),
        common_dir_digest: digest("2"),
        canonical_checkout_digest: None,
        common_dir_object_digest: None,
        legacy_device: Some(old.common_dir_identity.device),
    };
    let refused = Some(AttemptErrorCodeV1::WorkspaceIdentityMismatch);
    let unbridged = AttemptDurableMountV1 {
        legacy_device: None,
        ..mount.clone()
    };
    assert_eq!(
        workspace_identity_difference(old, &on_device(42, Some(unbridged.clone()))),
        refused
    );
    let moved = on_device(42, Some(mount.clone()));
    assert_eq!(workspace_identity_difference(old, &moved), None);
    let mut wrong_device = old.clone();
    wrong_device.implementation_git_dir_identity.device += 1;
    assert_eq!(
        workspace_identity_difference(&wrong_device, &moved),
        refused
    );
    let current = workspace_receipt(&moved, id).unwrap();
    let retained = serde_json::to_value(&current).unwrap();
    assert_eq!(
        current.root.as_str(),
        "sha256:7907b96970d65105fd56ff8209109d32ba6396b6ab17aebf60b53f9133f0fe53"
    );
    assert_eq!(
        wire::decode_workspace(retained.clone(), id).unwrap(),
        current
    );
    let mut missing = retained.clone();
    missing["durable_mount"]
        .as_object_mut()
        .unwrap()
        .remove("legacy_device");
    assert!(wire::decode_workspace(missing, id).is_err());
    let mut changed = retained;
    changed["durable_mount"]["roots_digest"] = serde_json::json!(digest("3"));
    assert!(wire::decode_workspace(changed, id).is_err());
    let next = on_device(64, Some(unbridged));
    assert_eq!(workspace_identity_difference(&current, &next), None);
    assert_eq!(
        workspace_identity_difference(&current, &on_device(42, None)),
        refused
    );
    let mut replaced = next.clone();
    replaced.durable_mount.as_mut().unwrap().roots_digest = digest("4");
    assert_eq!(workspace_identity_difference(&current, &replaced), refused);
    let mut replaced = moved.clone();
    replaced.common_dir_identity.inode += 1;
    assert_eq!(workspace_identity_difference(old, &replaced), refused);
    let mut relocated = moved;
    relocated.binding.canonical_root = OpaqueLocator::new("/other").unwrap();
    assert_eq!(workspace_identity_difference(old, &relocated), refused);
    let sibling = workspace_receipt(&next, &AttemptId::new("A-2").unwrap()).unwrap();
    let active = super::start::AttemptStartFacts::Full(&state);
    let candidate_scope = |path: &str| {
        active.validate_scope(
            &sibling,
            &[RepoRelativePath::new(path).unwrap()],
            AttemptStatsV1::default(),
        )
    };
    assert_eq!(
        candidate_scope("src/new").unwrap_err().code,
        AttemptErrorCodeV1::PathCollision
    );
    candidate_scope("other/new").unwrap();
    assert!(same_scope_repository(old, &sibling));
    let mut sibling = sibling;
    sibling.durable_mount.as_mut().unwrap().roots_digest = digest("5");
    assert!(same_scope_repository(&current, &sibling));
    sibling.durable_mount.as_mut().unwrap().common_dir_digest = digest("6");
    assert!(!same_scope_repository(&current, &sibling));
    // Stage receipts supply the canonical role independently of a linked receiver.
    let mut stage = next.clone();
    stage
        .durable_mount
        .as_mut()
        .unwrap()
        .canonical_checkout_digest = Some(digest("7"));
    let before = workspace_receipt(&stage, id).unwrap();
    let stage_wire = serde_json::to_value(&before).unwrap();
    assert_eq!(
        before.root.as_str(),
        "sha256:0b6c640b3b0490aa3f91d4f7201ece7b1a4794d5ecc9f1331ddcbea2472b0921"
    );
    assert_eq!(wire::decode_workspace(stage_wire, id).unwrap(), before);
    let mut linked = on_device(91, stage.durable_mount.clone());
    linked.implementation_root_identity.inode += 1;
    linked.durable_mount.as_mut().unwrap().roots_digest = digest("8");
    let handoff = |workspace: &CapsuleWorkspaceFactsV1| {
        super::workspace::same_handoff_repository(
            super::workspace::RepositoryCheck::Admission,
            &before,
            &workspace_receipt(workspace, id).unwrap(),
        )
    };
    assert!(handoff(&linked));
    assert!(!super::workspace::same_handoff_repository(
        super::workspace::RepositoryCheck::Admission,
        old,
        &before
    ));
    linked
        .durable_mount
        .as_mut()
        .unwrap()
        .canonical_checkout_digest = Some(digest("9"));
    assert!(!handoff(&linked));
    assert_eq!(serde_json::to_value(old).unwrap(), original);
}

#[test]
fn active_scope_follows_common_object_independently_of_positive_binding() {
    use super::workspace::RepositoryCheck::{Admission, Recorded};
    use super::workspace::{
        same_handoff_repository, same_scope_repository, workspace_identity_difference,
        workspace_receipt,
    };
    use keelume_model::workspace::{AttemptDurableMountV1, CapsuleWorkspaceFactsV1};

    let mut state = pure_start_state(None);
    let record = state.records.values_mut().next().unwrap();
    let id = record.attempt.id.clone();
    let legacy = record.workspace_receipt.clone();
    let digest =
        |c: char| Sha256Digest::new(format!("sha256:{}", c.to_string().repeat(64))).unwrap();
    let mut facts = CapsuleWorkspaceFactsV1 {
        binding: legacy.binding.clone(),
        canonical_root_identity: legacy.canonical_root_identity,
        implementation_root_identity: legacy.implementation_root_identity,
        implementation_git_dir: legacy.implementation_git_dir.as_str().into(),
        implementation_git_dir_identity: legacy.implementation_git_dir_identity,
        common_dir_identity: legacy.common_dir_identity,
        durable_mount: Some(AttemptDurableMountV1 {
            roots_digest: digest('1'),
            common_dir_digest: digest('2'),
            canonical_checkout_digest: Some(digest('3')),
            common_dir_object_digest: Some(digest('4')),
            legacy_device: None,
        }),
    };
    let active = workspace_receipt(&facts, &id).unwrap();
    let encoded = serde_json::to_value(&active).unwrap();
    assert_eq!(
        wire::decode_workspace(encoded.clone(), &id).unwrap(),
        active
    );
    let mut changed = encoded.clone();
    changed["durable_mount"]["common_dir_object_digest"] = serde_json::json!(digest('5'));
    assert!(wire::decode_workspace(changed, &id).is_err());
    let mut missing = encoded;
    missing["durable_mount"]
        .as_object_mut()
        .unwrap()
        .remove("common_dir_object_digest");
    assert!(wire::decode_workspace(missing, &id).is_err());

    record.workspace_receipt = active.clone();
    record.workspace_receipt_root = active.root.clone();
    let start = super::start::AttemptStartFacts::Full(&state);
    let candidate_id = AttemptId::new("A-2").unwrap();
    let scope = |candidate, path: &str| {
        start.validate_scope(
            candidate,
            &[RepoRelativePath::new(path).unwrap()],
            AttemptStatsV1::default(),
        )
    };

    facts.binding.git_common_dir = OpaqueLocator::new("/renamed/common").unwrap();
    let mount = facts.durable_mount.as_mut().unwrap();
    mount.common_dir_digest = digest('5');
    mount.roots_digest = digest('6');
    let renamed = workspace_receipt(&facts, &candidate_id).unwrap();
    let mut historical = legacy.clone();
    historical.binding.git_common_dir = renamed.binding.git_common_dir.clone();
    assert!(same_handoff_repository(Recorded, &legacy, &historical));
    assert!(!same_handoff_repository(Admission, &legacy, &historical));
    // A recorded pair involving v4 was never admitted by a v1–v3 producer.
    assert!(!same_handoff_repository(Recorded, &legacy, &renamed));
    assert_eq!(
        workspace_identity_difference(&active, &facts),
        Some(AttemptErrorCodeV1::WorkspaceIdentityMismatch)
    );
    assert!(!same_handoff_repository(Admission, &active, &renamed));
    assert!(!same_handoff_repository(Admission, &legacy, &renamed));
    assert_eq!(
        scope(&renamed, "src/nested").unwrap_err().code,
        AttemptErrorCodeV1::PathCollision
    );
    scope(&renamed, "other/file").unwrap();

    facts.common_dir_identity.device += 1;
    let remounted = workspace_receipt(&facts, &candidate_id).unwrap();
    assert_eq!(
        scope(&remounted, "src/nested").unwrap_err().code,
        AttemptErrorCodeV1::PathCollision
    );
    // Wire generations without a location-independent key cannot exclude a
    // moved directory of the same inode on a differently numbered mount.
    assert!(same_scope_repository(&legacy, &remounted));
    for canonical in [None, Some(digest('3'))] {
        let mut previous = active.clone();
        let old = previous.durable_mount.as_mut().unwrap();
        old.common_dir_object_digest = None;
        old.canonical_checkout_digest = canonical;
        previous.root = roots::workspace_receipt_root(&previous).unwrap();
        let retained =
            wire::decode_workspace(serde_json::to_value(previous).unwrap(), &id).unwrap();
        assert!(same_scope_repository(&retained, &remounted));
        assert!(same_scope_repository(&remounted, &retained));
        assert!(Recorded.reserved(&retained, &remounted));
        let mut earlier = retained.clone();
        earlier.binding.git_common_dir = remounted.binding.git_common_dir.clone();
        earlier.common_dir_identity = remounted.common_dir_identity;
        earlier.durable_mount.as_mut().unwrap().common_dir_digest = digest('5');
        assert!(!Recorded.reserved(&retained, &earlier));
        assert!(Admission.reserved(&retained, &earlier));
        assert!(!Recorded.reserved(&legacy, &earlier));
        earlier.binding.git_common_dir = legacy.binding.git_common_dir.clone();
        assert!(Recorded.reserved(&legacy, &earlier));
    }

    facts
        .durable_mount
        .as_mut()
        .unwrap()
        .common_dir_object_digest = Some(digest('7'));
    let other_volume = workspace_receipt(&facts, &candidate_id).unwrap();
    scope(&other_volume, "src/nested").unwrap();
    facts.durable_mount = None;
    facts.common_dir_identity.inode += 1;
    let other_inode = workspace_receipt(&facts, &candidate_id).unwrap();
    assert!(!same_scope_repository(&legacy, &other_inode));
    scope(&other_inode, "src/nested").unwrap();
}

#[test]
fn sealed_wire_catalog_matches_spec_vectors() {
    let zero = digest("sha256:0000000000000000000000000000000000000000000000000000000000000000");
    let mut fixed = FixedDiffV1 {
        canonical_projection: None,
        participant_basis: None,
        attempt_id: AttemptId::new("A-1").unwrap(),
        project_id: ProjectId::new("PJT").unwrap(),
        plan_ref: PlanRef {
            plan_id: PlanId::new("P").unwrap(),
            revision: Revision::new(1).unwrap(),
        },
        work_package_spec_ref: WorkPackageSpecRef {
            work_package_id: WorkPackageId::new("T").unwrap(),
            revision: Revision::new(1).unwrap(),
        },
        work_package_spec_readiness_root: zero.clone(),
        workspace_receipt_root: zero,
        base_commit: GitCommitId::new("0000000000000000000000000000000000000001").unwrap(),
        implementation_commit: GitCommitId::new("0000000000000000000000000000000000000002")
            .unwrap(),
        changed_paths: vec![RepoRelativePath::new("src/lib.rs").unwrap()],
        root: Sha256Digest::zero(),
    };
    fixed.root = roots::fixed_diff_root(&fixed).unwrap();
    assert_eq!(
        fixed.root.as_str(),
        "sha256:16dc5bbe04640b0399edf4234a319638dde84e84c1773840b58d595da27ec14d"
    );
    // New nested proof has a separate root domain; absence preserves the exact
    // unprojected vector above. This is a wire witness, not live Git/source admission.
    {
        use super::workspace::*;
        let prefix = keelume_model::CanonicalLedgerPrefixV1 {
            sequence: 1,
            event_digest: Some(fixed.root.clone()),
            byte_length: 100,
            bytes_digest: fixed.root.clone(),
        };
        let stage = Some(AttemptCanonicalVersionV1 {
            immutable_delivery: None,
            bytes: None,
            mode: 0o100644,
            content: Some(AttemptCanonicalContentV2::Legacy(
                keelume_model::CanonicalAuthorityContentV1::LedgerPrefix {
                    prefix: prefix.clone(),
                },
            )),
        });
        let ledger = RepoRelativePath::new(".keelume/events.jsonl").unwrap();
        let mut projected = fixed.clone();
        projected.canonical_projection = Some(AttemptCanonicalProjectionV1 {
            version: keelume_model::CanonicalProjectionV1::VerifiedAuthorityV1,
            segmented_stages: None,
            source: AttemptCanonicalSourceV2::Legacy(keelume_model::CanonicalAuthoritySourceV1 {
                generation_id: keelume_model::GenerationId::new(format!(
                    "sha256:{}",
                    "1".repeat(64)
                ))
                .unwrap(),
                canonical_root: OpaqueLocator::new("/work").unwrap(),
                head: prefix,
            }),
            base_commit: fixed.base_commit.clone(),
            head_commit: fixed.implementation_commit.clone(),
            raw_changed_paths: vec![ledger.clone(), fixed.changed_paths[0].clone()],
            excluded: [(
                ledger,
                AttemptCanonicalPathFactsV1 {
                    base: None,
                    head: stage.clone(),
                    index: stage.clone(),
                    live: stage,
                    renamed: false,
                },
            )]
            .into_iter()
            .collect(),
        });
        let mut legacy_wire =
            serde_json::to_value(projected.canonical_projection.as_ref().unwrap()).unwrap();
        assert!(
            wire::decode_canonical_projection(legacy_wire.clone(), &projected.attempt_id).is_ok()
        );
        legacy_wire["excluded"][".keelume/events.jsonl"]["head"]["immutable_delivery"] =
            serde_json::Value::Null;
        assert!(wire::decode_canonical_projection(legacy_wire, &projected.attempt_id).is_err());
        projected.root = roots::fixed_diff_root(&projected).unwrap();
        assert_ne!(projected.root, fixed.root);
        let value = serde_json::to_value(&projected).unwrap();
        assert!(
            value["canonical_projection"]["source"]
                .get("source_format")
                .is_none()
        );
        assert!(
            value["canonical_projection"]
                .get("segmented_stages")
                .is_none()
        );
        let mut mixed = value.clone();
        mixed["canonical_projection"]["segmented_stages"] = serde_json::Value::Null;
        assert!(wire::decode_fixed_diff(mixed, &fixed.attempt_id).is_err());
        assert_eq!(
            wire::decode_fixed_diff(value.clone(), &fixed.attempt_id).unwrap(),
            projected
        );
        for replacement in [
            serde_json::Value::Null,
            serde_json::json!({"version":"unknown"}),
        ] {
            let mut bad = value.clone();
            bad["canonical_projection"] = replacement;
            assert!(wire::decode_fixed_diff(bad, &fixed.attempt_id).is_err());
        }
        let mut bad = value;
        bad.as_object_mut().unwrap().remove("canonical_projection");
        assert!(wire::decode_fixed_diff(bad, &fixed.attempt_id).is_err());
    }

    {
        use super::workspace::*;
        use keelume_model::current::profile::{CurrentOwner, CurrentProfile};
        use keelume_model::{CanonicalAuthorityContentV1 as C, CanonicalCurrentBaseV2};
        let profile = CurrentProfile {
            state_format: 3,
            enabled_owners: vec![
                CurrentOwner::Bootstrap,
                CurrentOwner::Planning,
                CurrentOwner::Review,
                CurrentOwner::WorkPackage,
                CurrentOwner::Attempt,
                CurrentOwner::Finding,
                CurrentOwner::Evidence,
                CurrentOwner::Release,
            ],
        };
        let coordinate = CanonicalCurrentBaseV2 {
            path: RepoRelativePath::new(format!(
                ".keelume/current-v3/base-1-{}.json",
                &fixed.root.as_str()[7..]
            ))
            .unwrap(),
            raw_digest: fixed.root.clone(),
            sequence: 1,
            event_digest: fixed.root.clone(),
            byte_offset: 0,
            byte_boundary: 100,
        };
        let pointer = RepoRelativePath::new(".keelume/current-v3/pointer.json").unwrap();
        let stages = |content| {
            let stage = Some(AttemptCanonicalVersionV1 {
                immutable_delivery: None,
                bytes: None,
                mode: 0o100644,
                content: Some(AttemptCanonicalContentV2::Legacy(content)),
            });
            AttemptCanonicalPathFactsV1 {
                base: stage.clone(),
                head: stage.clone(),
                index: stage.clone(),
                live: stage,
                renamed: false,
            }
        };
        let mut current = fixed.clone();
        let mut raw_changed_paths = vec![
            coordinate.path.clone(),
            pointer.clone(),
            fixed.changed_paths[0].clone(),
        ];
        raw_changed_paths.sort();
        current.canonical_projection = Some(AttemptCanonicalProjectionV1 {
            version: keelume_model::CanonicalProjectionV1::VerifiedAuthorityV1,
            segmented_stages: None,
            source: AttemptCanonicalSourceV2::Legacy(keelume_model::CanonicalAuthoritySourceV1 {
                generation_id: keelume_model::GenerationId::new(format!(
                    "sha256:{}",
                    "1".repeat(64)
                ))
                .unwrap(),
                canonical_root: OpaqueLocator::new("/work").unwrap(),
                head: keelume_model::CanonicalLedgerPrefixV1 {
                    sequence: 1,
                    event_digest: Some(fixed.root.clone()),
                    byte_length: 100,
                    bytes_digest: fixed.root.clone(),
                },
            }),
            base_commit: fixed.base_commit.clone(),
            head_commit: fixed.implementation_commit.clone(),
            raw_changed_paths,
            excluded: [
                (
                    coordinate.path.clone(),
                    stages(C::CurrentBase {
                        profile: profile.clone(),
                        coordinate: coordinate.clone(),
                    }),
                ),
                (
                    pointer.clone(),
                    stages(C::CurrentPointer {
                        profile,
                        current: coordinate,
                        previous: None,
                        raw_digest: fixed.root.clone(),
                    }),
                ),
            ]
            .into_iter()
            .collect(),
        });
        let projection = current.canonical_projection.as_ref().unwrap();
        assert!(projection.validate(
            &current.base_commit,
            &current.implementation_commit,
            &current.changed_paths
        ));
        current.root = roots::fixed_diff_root(&current).unwrap();
        let encoded = serde_json::to_value(&current).unwrap();
        assert_eq!(
            wire::decode_fixed_diff(encoded.clone(), &current.attempt_id).unwrap(),
            current
        );
        for path in current
            .canonical_projection
            .as_ref()
            .unwrap()
            .excluded
            .keys()
        {
            let mut incompatible = current.clone();
            let projection = incompatible.canonical_projection.as_mut().unwrap();
            let facts = projection.excluded.get_mut(path).unwrap();
            for stage in [
                &mut facts.base,
                &mut facts.head,
                &mut facts.index,
                &mut facts.live,
            ] {
                match stage.as_mut().unwrap().content.as_mut().unwrap() {
                    AttemptCanonicalContentV2::Legacy(
                        C::CurrentBase { profile, .. } | C::CurrentPointer { profile, .. },
                    ) => {
                        profile.enabled_owners.truncate(4);
                    }
                    _ => unreachable!("current-base/pointer fixture"),
                }
            }
            assert_eq!(
                projection.exclusion_reason(path),
                Some(AttemptCanonicalDispositionV1::UnverifiedContent)
            );
            // Rebind the envelope digest so rejection cannot be explained by
            // a stale fixed-diff root instead of incompatible profile content.
            incompatible.root = roots::fixed_diff_root(&incompatible).unwrap();
            assert!(
                wire::decode_fixed_diff(
                    serde_json::to_value(&incompatible).unwrap(),
                    &incompatible.attempt_id,
                )
                .is_err()
            );
        }
        for missing in ["previous", "profile", "current", "raw_digest"] {
            let mut bad = encoded.clone();
            bad["canonical_projection"]["excluded"][pointer.as_str()]["live"]["content"]
                .as_object_mut()
                .unwrap()
                .remove(missing);
            assert!(
                wire::decode_fixed_diff(bad, &current.attempt_id).is_err(),
                "{missing}"
            );
        }
        let mut unknown = encoded;
        unknown["canonical_projection"]["excluded"][pointer.as_str()]["live"]["content"]["unrecognized"] =
            serde_json::json!(true);
        assert!(wire::decode_fixed_diff(unknown, &current.attempt_id).is_err());
        let mut same_sequence_rewrite = current.canonical_projection.as_ref().unwrap().clone();
        let Some(AttemptCanonicalContentV2::Legacy(C::CurrentPointer { raw_digest, .. })) =
            same_sequence_rewrite
                .excluded
                .get_mut(&pointer)
                .unwrap()
                .live
                .as_mut()
                .unwrap()
                .content
                .as_mut()
        else {
            unreachable!()
        };
        *raw_digest = Sha256Digest::zero();
        assert_eq!(
            same_sequence_rewrite.exclusion_reason(&pointer),
            Some(AttemptCanonicalDispositionV1::CurrentRegression)
        );
        assert!(!same_sequence_rewrite.validate(
            &current.base_commit,
            &current.implementation_commit,
            &current.changed_paths
        ));
    }

    let mut review = AttemptReviewReceiptV1 {
        review_source: None,
        review_identity: None,
        attempt_id: AttemptId::new("A-1").unwrap(),
        sequence: 1,
        reviewer: ActorRef {
            session_id: ActorId::new("REV").unwrap(),
            agent_id: None,
        },
        verdict: ReviewVerdict::Pass,
        fixed_diff_root: fixed.root,
        summary: ValidatedText::new("pass").unwrap(),
        root: Sha256Digest::zero(),
    };
    review.root = roots::review_receipt_root(&review).unwrap();
    assert_eq!(
        review.root.as_str(),
        "sha256:8e8f4a1c4217073291811d72f136e457905d4cf85bcfb1790be9a74b11dd3af7"
    );
}

#[test]
fn workset_policy_uses_each_scan_facts_and_preserves_relevant_changes() {
    use super::workspace::{
        AttemptInventoryFactsV1, AttemptPolicyObservationsV1, AttemptPolicyScanV1,
        AttemptWorksetObservationsV1, require_clean_workset, workset_policy_matches,
    };
    use keelume_model::path::PathTargetKind as Target;
    use keelume_model::{
        WorksetBasenameScopeV1 as Scope, WorksetPolicyV1, WorksetProfileV1,
        WorksetSelectorV1 as Rule,
    };
    use std::collections::{BTreeMap, BTreeSet};
    let path = |value: &str| RepoRelativePath::new(value).unwrap();
    let policy = WorksetPolicyV1 {
        canonical_projection: None,
        version: ModelSchemaVersion::V1,
        profile: WorksetProfileV1::MinimalOsV1,
        effective_rules: vec![
            Rule::Basename {
                scope: Scope::ImplementationNonprotected,
                name: ValidatedText::new(".DS_Store").unwrap(),
            },
            Rule::Suffix {
                directory: path("package"),
                suffix: ValidatedText::new(".pyc").unwrap(),
            },
            Rule::ExactFile {
                path: path("local/state"),
            },
            Rule::Directory {
                path: path("build/cache"),
            },
            Rule::Basename {
                scope: Scope::Directory {
                    path: path("editor"),
                },
                name: ValidatedText::new("state").unwrap(),
            },
        ],
    };
    for (name, matches) in [
        (".DS_Store", true),
        ("nested/.DS_Store", true),
        (".DS_Store.bak", false),
        ("package/a.pyc", true),
        ("package-other/a.pyc", false),
        ("elsewhere/a.pyc", false),
        ("local/state", true),
        ("local/state/child", false),
        ("build/cache/file", true),
        ("build/cache", false),
        ("build/cache2/file", false),
        ("editor/sub/state", true),
        ("editor2/state", false),
    ] {
        assert_eq!(
            workset_policy_matches(&policy, &path(name)),
            matches,
            "{name}"
        );
    }
    let commit = GitCommitId::new("1".repeat(40)).unwrap();
    let binding = WorkspaceBinding {
        project_id: ProjectId::new("P").unwrap(),
        implementation_root: OpaqueLocator::new("/work").unwrap(),
        canonical_root: OpaqueLocator::new("/work/governance").unwrap(),
        git_common_dir: OpaqueLocator::new("/git").unwrap(),
        head: GitHead::Detached {
            commit: commit.clone(),
        },
        base_commit: commit,
    };
    let empty = AttemptInventoryFactsV1 {
        accepted_head: binding.head.clone(),
        index_stamp: FileStamp {
            identity: FileIdentity {
                device: 1,
                inode: 2,
            },
            len: 1,
            modified_ns: 1,
        },
        tracked: BTreeMap::new(),
        untracked: BTreeSet::new(),
        ignored: BTreeSet::new(),
        gitlinks: BTreeSet::new(),
    };
    let scan = AttemptPolicyScanV1 {
        implementation_root: binding.implementation_root.clone(),
        canonical_root: binding.canonical_root.clone(),
        source_revalidated: true,
        paths: BTreeMap::new(),
        reserved_name_cases: BTreeMap::new(),
        owned_cache: BTreeMap::new(),
    };
    let observed = AttemptWorksetObservationsV1 {
        canonical: None,
        initial: empty.clone(),
        final_inventory: empty,
        tracked_changes: vec![],
        policy_observations: Some(AttemptPolicyObservationsV1 {
            initial: scan.clone(),
            final_scan: scan,
            final_tracked_changes: vec![],
        }),
    };
    let id = AttemptId::new("A").unwrap();
    let evaluate = |facts: &AttemptWorksetObservationsV1| {
        facts.workset_with_policy(&id, None, Some(&policy), &binding)
    };
    let clean = evaluate(&observed).unwrap();
    assert_ne!(clean.root(), observed.workset(&id, None).unwrap().root());
    assert_eq!(clean.workset_policy.as_ref(), Some(&policy));
    use super::workspace::AttemptWorksetPathDispositionV1 as Disposition;
    let file = path("package/a.pyc");
    let mut inventory = observed.initial.clone();
    let mut scan = observed
        .policy_observations
        .as_ref()
        .unwrap()
        .initial
        .clone();
    assert_eq!(
        scan.classify_path(&inventory, &policy, &binding, &file),
        Disposition::UnknownMembership
    );
    inventory.untracked.insert(file.clone());
    assert_eq!(
        scan.classify_path(&inventory, &policy, &binding, &file),
        Disposition::MissingPhysicalFacts
    );
    scan.paths
        .insert(file.clone(), (Target::RegularFile, Target::RegularFile));
    assert_eq!(
        scan.classify_path(&inventory, &policy, &binding, &file),
        Disposition::ExcludedAuxiliary
    );
    inventory.gitlinks.insert(path("package"));
    assert_eq!(
        scan.classify_path(&inventory, &policy, &binding, &file),
        Disposition::Gitlink
    );
    inventory.tracked.insert(file.clone(), 0o100644);
    assert_eq!(
        scan.classify_path(&inventory, &policy, &binding, &file),
        Disposition::Tracked
    );
    scan.source_revalidated = false;
    assert_eq!(
        scan.classify_path(&inventory, &policy, &binding, &file),
        Disposition::SourceMismatch
    );
    for initial_only in [false, true] {
        for ignored in [false, true] {
            let mut facts = observed.clone();
            let physical = facts.policy_observations.as_mut().unwrap();
            let (inventory, scan) = if initial_only {
                (&mut facts.initial, &mut physical.initial)
            } else {
                (&mut facts.final_inventory, &mut physical.final_scan)
            };
            let file = path("package/a.pyc");
            if ignored {
                inventory.ignored.insert(file.clone());
            } else {
                inventory.untracked.insert(file.clone());
            }
            scan.paths
                .insert(file.clone(), (Target::RegularFile, Target::RegularFile));
            require_clean_workset(&evaluate(&facts).unwrap(), &id).unwrap();
            // The other scan cannot supply facts for a vanished or new file.
            for value in [
                None,
                Some((Target::Absent, Target::RegularFile)),
                Some((Target::Other, Target::RegularFile)),
                Some((Target::RegularFile, Target::Other)),
            ] {
                let mut bad = facts.clone();
                let physical = bad.policy_observations.as_mut().unwrap();
                let scan = if initial_only {
                    &mut physical.initial
                } else {
                    &mut physical.final_scan
                };
                match value {
                    Some(value) => {
                        scan.paths.insert(file.clone(), value);
                    }
                    None => {
                        scan.paths.remove(&file);
                    }
                }
                assert_eq!(
                    evaluate(&bad).unwrap_err().code,
                    AttemptErrorCodeV1::WorksetChanged
                );
            }
        }
    }
    // Material exclusion uses an explicit directory, the canonical worktree,
    // actual membership and both scans. Delivery and content writes are separate.
    let material_policy = WorksetPolicyV1 {
        canonical_projection: None,
        version: ModelSchemaVersion::V1,
        profile: WorksetProfileV1::None,
        effective_rules: vec![
            Rule::Directory {
                path: path(".keelume/materials/drafts"),
            },
            Rule::Directory {
                path: path(".keelume/materials/evidence/controlled"),
            },
        ],
    };
    let mut same_root = binding.clone();
    same_root.canonical_root = same_root.implementation_root.clone();
    for (name, excluded) in [
        (".keelume/materials/drafts/new.md", true),
        (".keelume/materials/evidence/controlled/native.stdout", true),
        (".keelume/materials/evidence/another/native.stdout", false),
        (".keelume/materials/operations/text-1/owner.json", false),
        (".keelume/materials/work/current.md", false),
    ] {
        let file = path(name);
        let mut material = observed.clone();
        material.initial.untracked.insert(file.clone());
        material.final_inventory.untracked.insert(file.clone());
        let scans = material.policy_observations.as_mut().unwrap();
        for scan in [&mut scans.initial, &mut scans.final_scan] {
            scan.canonical_root = same_root.canonical_root.clone();
            scan.paths
                .insert(file.clone(), (Target::RegularFile, Target::RegularFile));
        }
        let workset = material
            .workset_with_policy(&id, None, Some(&material_policy), &same_root)
            .unwrap();
        assert_eq!(workset.untracked_added.is_empty(), excluded, "{name}");
        if excluded {
            material.initial.untracked.remove(&file);
            material
                .policy_observations
                .as_mut()
                .unwrap()
                .initial
                .paths
                .remove(&file);
            require_clean_workset(
                &material
                    .workset_with_policy(&id, None, Some(&material_policy), &same_root)
                    .unwrap(),
                &id,
            )
            .unwrap();
            material.final_inventory.untracked.remove(&file);
            material.final_inventory.ignored.insert(file.clone());
            require_clean_workset(
                &material
                    .workset_with_policy(&id, None, Some(&material_policy), &same_root)
                    .unwrap(),
                &id,
            )
            .unwrap();
            let scan = &material.policy_observations.as_ref().unwrap().final_scan;
            let mut tracked = material.final_inventory.clone();
            tracked.ignored.remove(&file);
            tracked.tracked.insert(file.clone(), 0o100644);
            assert_eq!(
                scan.classify_path(&tracked, &material_policy, &same_root, &file),
                Disposition::Tracked
            );
            let mut missing = material.clone();
            missing
                .policy_observations
                .as_mut()
                .unwrap()
                .final_scan
                .paths
                .clear();
            assert_eq!(
                missing
                    .workset_with_policy(&id, None, Some(&material_policy), &same_root)
                    .unwrap_err()
                    .code,
                AttemptErrorCodeV1::WorksetChanged
            );
            let mut separate = material
                .policy_observations
                .as_ref()
                .unwrap()
                .final_scan
                .clone();
            separate.canonical_root = binding.canonical_root.clone();
            assert_eq!(
                separate.classify_path(
                    &material.final_inventory,
                    &material_policy,
                    &binding,
                    &file
                ),
                Disposition::Protected
            );
        }
    }

    // Unproven or case-insensitive reserved variants stay visible. The physical
    // target pair is left intact and cannot substitute for a case observation.
    use keelume_model::materials::MaterialReservedNameCaseV1 as Case;
    for name in [
        ".keelume/materials/drafts/.GITIGNORE",
        ".keelume/materials/drafts/.Git/child",
        ".keelume/materials/evidence/controlled/.GITATTRIBUTES",
    ] {
        let file = path(name);
        let mut material = observed.clone();
        material.initial.untracked.insert(file.clone());
        material.final_inventory.untracked.insert(file.clone());
        let scans = material.policy_observations.as_mut().unwrap();
        for scan in [&mut scans.initial, &mut scans.final_scan] {
            scan.canonical_root = same_root.canonical_root.clone();
            scan.paths
                .insert(file.clone(), (Target::RegularFile, Target::RegularFile));
        }
        for case in [
            None,
            Some(Case::NotRequired),
            Some(Case::Unknown),
            Some(Case::Insensitive),
            Some(Case::Sensitive),
        ] {
            let scans = material.policy_observations.as_mut().unwrap();
            for scan in [&mut scans.initial, &mut scans.final_scan] {
                scan.reserved_name_cases.remove(&file);
                if let Some(case) = case {
                    scan.reserved_name_cases.insert(file.clone(), case);
                }
            }
            let scan = &material.policy_observations.as_ref().unwrap().final_scan;
            let expected = if case == Some(Case::Sensitive) {
                Disposition::ExcludedAuxiliary
            } else {
                Disposition::Protected
            };
            assert_eq!(
                scan.classify_path(
                    &material.final_inventory,
                    &material_policy,
                    &same_root,
                    &file
                ),
                expected
            );
            assert_eq!(
                scan.paths[&file],
                (Target::RegularFile, Target::RegularFile)
            );
            let workset = material
                .workset_with_policy(&id, None, Some(&material_policy), &same_root)
                .unwrap();
            assert_eq!(
                workset.untracked_added.contains(&file),
                case != Some(Case::Sensitive)
            );
            let mut tracked = material.final_inventory.clone();
            tracked.untracked.remove(&file);
            tracked.tracked.insert(file.clone(), 0o100644);
            assert_eq!(
                scan.classify_path(&tracked, &material_policy, &same_root, &file),
                Disposition::Tracked
            );
        }
    }
    assert!(!workset_policy_matches(
        &policy,
        &path(".keelume/materials/drafts/.DS_Store")
    ));

    // Stable but disqualified matches remain in the workset, never name-only exclusions.
    for name in [
        ".git/.DS_Store",
        ".keelume/.DS_Store",
        ".runtime/.DS_Store",
        "governance/.DS_Store",
    ] {
        let mut facts = observed.clone();
        let file = path(name);
        facts.initial.untracked.insert(file.clone());
        facts.final_inventory.untracked.insert(file.clone());
        let physical = facts.policy_observations.as_mut().unwrap();
        physical
            .initial
            .paths
            .insert(file.clone(), (Target::RegularFile, Target::RegularFile));
        physical.final_scan.paths = physical.initial.paths.clone();
        assert_eq!(evaluate(&facts).unwrap().untracked_added, vec![file]);
    }
    // Store observations name closed slots, not arbitrary exemptions. The same
    // classifier handles same-root and nested-canonical projects; no user rule
    // is needed for an owned slot, and legacy absence still uses old semantics.
    use keelume_model::{OwnedDerivedCacheMemberV1 as Cache, OwnedDerivedCacheObservationV1};
    let no_auxiliary = WorksetPolicyV1 {
        canonical_projection: None,
        version: ModelSchemaVersion::V1,
        profile: WorksetProfileV1::None,
        effective_rules: vec![],
    };
    for (canonical, prefix) in [("/work", ""), ("/work/governance", "governance/")] {
        let mut bound = binding.clone();
        bound.canonical_root = OpaqueLocator::new(canonical).unwrap();
        for member in [
            Cache::Index,
            Cache::CurrentCheckpoint,
            Cache::CurrentDelta,
            Cache::CurrentManifest,
            Cache::HistoryManifest,
            Cache::HistoryBucket(0),
            Cache::HistorySummaryBucket(0x7f),
            Cache::HistoryArtifactBucket(0xff),
            Cache::OperationsManifest,
            Cache::OperationsBucket(0),
            Cache::OperationsSummaryBucket(0x7f),
            Cache::OperationsArtifactBucket(0xff),
        ] {
            let relative = member.canonical_relative_path();
            let file = path(&format!("{prefix}{relative}"));
            let mut facts = observed.clone();
            let physical = facts.policy_observations.as_mut().unwrap();
            physical.initial.canonical_root = bound.canonical_root.clone();
            physical.final_scan.canonical_root = bound.canonical_root.clone();
            facts.final_inventory.untracked.insert(file.clone());
            physical
                .final_scan
                .paths
                .insert(file.clone(), (Target::RegularFile, Target::RegularFile));
            physical.final_scan.owned_cache.insert(
                file.clone(),
                OwnedDerivedCacheObservationV1 {
                    member,
                    locator: OpaqueLocator::new(format!("{canonical}/{relative}")).unwrap(),
                },
            );
            assert_eq!(
                physical.final_scan.classify_path(
                    &facts.final_inventory,
                    &no_auxiliary,
                    &bound,
                    &file,
                ),
                Disposition::ExcludedOwnedCache
            );
            require_clean_workset(
                &facts
                    .workset_with_policy(&id, None, Some(&no_auxiliary), &bound)
                    .unwrap(),
                &id,
            )
            .unwrap();
            assert_eq!(
                facts.workset(&id, None).unwrap_err().code,
                AttemptErrorCodeV1::WorksetChanged
            );

            // Missing/wrong provenance or physical facts cannot borrow the
            // other scan's valid observation, even for the exact cache name.
            for case in 0..9 {
                let mut bad = facts.clone();
                let scan = &mut bad.policy_observations.as_mut().unwrap().final_scan;
                match case {
                    0 => {
                        scan.owned_cache.clear();
                    }
                    1 => {
                        scan.paths.clear();
                    }
                    2 => {
                        scan.paths
                            .insert(file.clone(), (Target::RegularFile, Target::Other));
                    }
                    3 => {
                        scan.paths
                            .insert(file.clone(), (Target::Absent, Target::RegularFile));
                    }
                    4 => {
                        scan.owned_cache.get_mut(&file).unwrap().locator =
                            OpaqueLocator::new(format!("/other/{relative}")).unwrap();
                    }
                    5 => {
                        bad.final_inventory.tracked.insert(file.clone(), 0o100644);
                    }
                    6 => {
                        bad.final_inventory
                            .gitlinks
                            .insert(path(&format!("{prefix}.keelume")));
                    }
                    7 => {
                        scan.source_revalidated = false;
                    }
                    8 => {
                        scan.paths
                            .insert(file.clone(), (Target::Other, Target::RegularFile));
                    }
                    _ => unreachable!(),
                }
                assert_ne!(
                    scan.classify_path(&bad.final_inventory, &no_auxiliary, &bound, &file),
                    Disposition::ExcludedOwnedCache,
                    "{canonical} {member:?} {case}"
                );
                assert_eq!(
                    bad.workset_with_policy(&id, None, Some(&no_auxiliary), &bound)
                        .unwrap_err()
                        .code,
                    AttemptErrorCodeV1::WorksetChanged
                );
            }
            // A vanished cache has to qualify against its own initial scan.
            std::mem::swap(&mut facts.initial, &mut facts.final_inventory);
            let scans = facts.policy_observations.as_mut().unwrap();
            std::mem::swap(&mut scans.initial, &mut scans.final_scan);
            require_clean_workset(
                &facts
                    .workset_with_policy(&id, None, Some(&no_auxiliary), &bound)
                    .unwrap(),
                &id,
            )
            .unwrap();
        }
    }
    // A true member label attached to another path is not a whitelist. It must
    // name this canonical root's exact slot; user selectors cannot hide these.
    for name in [
        ".keelume/.runtime/index.json", // same name, wrong (implementation) root
        "governance/.keelume/events.jsonl",
        "governance/.keelume/.runtime/codex/bundle.json",
        "governance/.keelume/.runtime/writer.lock",
        "governance/.keelume/.runtime/history-v1/100.jsonl",
        "governance/.keelume/.runtime/current-v1/index.json",
        "governance/.keelume/.runtime/current-v1/manifest.json.tmp",
        "governance/.keelume/.runtime/operations-v2/FF.jsonl",
        "governance/.keelume/.runtime/operations-v2/summary-000.jsonl",
        "governance/.keelume/.runtime/operations-v2/artifact-00.jsonl.tmp",
        "governance/.keelume/.runtime/operations-v2/00.jsonl/extra",
        "governance/.keelume/current-v2/pointer.json",
        "governance/.keelume/current-v2/base-1-candidate.json",
    ] {
        let file = path(name);
        let mut inventory = observed.initial.clone();
        inventory.ignored.insert(file.clone());
        let mut scan = observed
            .policy_observations
            .as_ref()
            .unwrap()
            .initial
            .clone();
        scan.paths
            .insert(file.clone(), (Target::RegularFile, Target::RegularFile));
        scan.owned_cache.insert(
            file.clone(),
            OwnedDerivedCacheObservationV1 {
                member: Cache::Index,
                locator: OpaqueLocator::new(format!("/work/{name}")).unwrap(),
            },
        );
        let force_match = WorksetPolicyV1 {
            effective_rules: vec![Rule::ExactFile { path: file.clone() }],
            ..no_auxiliary.clone()
        };
        assert_eq!(
            scan.classify_path(&inventory, &force_match, &binding, &file),
            Disposition::Protected,
            "{name}"
        );
    }
    let mut force_added = observed.clone();
    let file = path("package/a.pyc");
    force_added.initial.tracked.insert(file.clone(), 0o100644);
    force_added.final_inventory.tracked = force_added.initial.tracked.clone();
    force_added.tracked_changes.push(file.clone());
    force_added
        .policy_observations
        .as_mut()
        .unwrap()
        .final_tracked_changes
        .push(file.clone());
    assert_eq!(evaluate(&force_added).unwrap().tracked_changes, vec![file]);
    for case in 0..8 {
        let mut bad = force_added.clone();
        match case {
            0 => bad.final_inventory.index_stamp.len += 1,
            1 => {
                bad.final_inventory.accepted_head = GitHead::Detached {
                    commit: GitCommitId::new("2".repeat(40)).unwrap(),
                }
            }
            2 => {
                bad.final_inventory
                    .tracked
                    .insert(path("package/a.pyc"), 0o100755);
            }
            3 => {
                bad.final_inventory.gitlinks.insert(path("package"));
            }
            4 => bad
                .policy_observations
                .as_mut()
                .unwrap()
                .final_tracked_changes
                .clear(),
            5 => {
                bad.policy_observations
                    .as_mut()
                    .unwrap()
                    .initial
                    .source_revalidated = false
            }
            6 => {
                bad.policy_observations
                    .as_mut()
                    .unwrap()
                    .final_scan
                    .implementation_root = OpaqueLocator::new("/other").unwrap()
            }
            7 => bad.policy_observations = None,
            _ => unreachable!(),
        }
        assert_eq!(
            evaluate(&bad).unwrap_err().code,
            AttemptErrorCodeV1::WorksetChanged,
            "{case}"
        );
    }
}

#[test]
fn canonical_projection_checks_every_stage_and_never_grants_protected_writes() {
    use super::workspace::*;
    use AttemptCanonicalDispositionV1 as D;
    use keelume_model::{
        CanonicalAuthorityContentV1 as Content, CanonicalLedgerPrefixV1 as Prefix,
    };
    let path = |s: &str| RepoRelativePath::new(s).unwrap();
    let digest = |s| roots::digest(&serde_json::json!(s)).unwrap();
    let commit = GitCommitId::new("1".repeat(40)).unwrap();
    let binding = WorkspaceBinding {
        project_id: ProjectId::new("P").unwrap(),
        implementation_root: OpaqueLocator::new("/work").unwrap(),
        canonical_root: OpaqueLocator::new("/work").unwrap(),
        git_common_dir: OpaqueLocator::new("/git").unwrap(),
        head: GitHead::Detached {
            commit: commit.clone(),
        },
        base_commit: commit,
    };
    let prefix = |n: u64| Prefix {
        sequence: n,
        event_digest: (n != 0).then(|| digest(n)),
        byte_length: n * 100,
        bytes_digest: digest(n + 100),
    };
    let source = AttemptCanonicalSourceV2::Legacy(keelume_model::CanonicalAuthoritySourceV1 {
        generation_id: keelume_model::GenerationId::new(format!("sha256:{}", "1".repeat(64)))
            .unwrap(),
        canonical_root: binding.canonical_root.clone(),
        head: prefix(4),
    });
    let stage = |n| {
        Some(AttemptCanonicalVersionV1 {
            immutable_delivery: None,
            bytes: None,
            mode: 0o100644,
            content: Some(AttemptCanonicalContentV2::Legacy(Content::LedgerPrefix {
                prefix: prefix(n),
            })),
        })
    };
    let ledger = path(".keelume/events.jsonl");
    let facts = AttemptCanonicalPathFactsV1 {
        base: stage(1),
        head: stage(2),
        index: stage(3),
        live: stage(4),
        renamed: false,
    };
    let classify = |value: &AttemptCanonicalPathFactsV1| {
        classify_canonical_path(&source, &binding, &ledger, Some(value))
    };
    assert_eq!(classify(&facts), D::LedgerPrefix);
    let mut added = facts.clone();
    added.base = None;
    added.head = None;
    assert_eq!(classify(&added), D::LedgerPrefix);
    for (stage_index, mode) in [(0, 0o120000), (1, 0o160000), (2, 0o100755), (3, 0o040000)] {
        let mut bad = facts.clone();
        [&mut bad.base, &mut bad.head, &mut bad.index, &mut bad.live][stage_index]
            .as_mut()
            .unwrap()
            .mode = mode;
        assert_eq!(classify(&bad), D::NotRegular);
    }
    for stage_index in 1..4 {
        let mut bad = facts.clone();
        *[&mut bad.base, &mut bad.head, &mut bad.index, &mut bad.live][stage_index] = None;
        assert_eq!(classify(&bad), D::Deleted);
    }
    let mut bad = facts.clone();
    bad.index = stage(1);
    assert_eq!(classify(&bad), D::PrefixRegression);
    bad = facts.clone();
    bad.head.as_mut().unwrap().content = None;
    assert_eq!(classify(&bad), D::UnverifiedContent);
    bad = facts.clone();
    bad.live = stage(3);
    assert_eq!(classify(&bad), D::UnverifiedContent);
    bad = facts.clone();
    bad.renamed = true;
    assert_eq!(classify(&bad), D::Renamed);
    assert_eq!(
        classify_canonical_path(&source, &binding, &ledger, None),
        D::MissingFacts
    );
    let mut foreign = binding.clone();
    foreign.canonical_root = OpaqueLocator::new("/elsewhere").unwrap();
    assert_eq!(
        classify_canonical_path(&source, &foreign, &ledger, Some(&facts)),
        D::SourceMismatch
    );
    let artifact = Some(AttemptCanonicalVersionV1 {
        immutable_delivery: None,
        bytes: None,
        mode: 0o100644,
        content: Some(AttemptCanonicalContentV2::Legacy(
            Content::ImmutableArtifact {
                raw_digest: digest(80),
            },
        )),
    });
    let mut facts = AttemptCanonicalPathFactsV1 {
        base: None,
        head: None,
        index: artifact.clone(),
        live: artifact.clone(),
        renamed: false,
    };
    let artifact_path = path(".keelume/work_packages/T/revisions/2.md");
    let classify = |value: &AttemptCanonicalPathFactsV1| {
        classify_canonical_path(&source, &binding, &artifact_path, Some(value))
    };
    assert_eq!(classify(&facts), D::ImmutableArtifact);
    facts.base = artifact;
    facts.head = facts.base.clone();
    assert_eq!(classify(&facts), D::ImmutableArtifact);
    facts.index.as_mut().unwrap().content = Some(AttemptCanonicalContentV2::Legacy(
        Content::ImmutableArtifact {
            raw_digest: digest(81),
        },
    ));
    assert_eq!(classify(&facts), D::ImmutableChanged);
    for p in [
        ".keelume/.gitignore",
        "elsewhere/.keelume/events.jsonl",
        "src/product.rs",
    ] {
        assert_eq!(
            classify_canonical_path(&source, &binding, &path(p), Some(&facts)),
            D::UnverifiedContent
        );
    }
    // Store-qualified chunks use the existing immutable-content rule. This
    // pure test checks stage policy only, not ContentRef membership or bytes.
    let chunk_path = path(&format!(
        ".keelume/content-v1/{}/00000000000000000000.raw",
        "1".repeat(64)
    ));
    facts.index = facts.live.clone();
    assert_eq!(
        classify_canonical_path(&source, &binding, &chunk_path, Some(&facts)),
        D::ImmutableArtifact
    );
    for stage_index in 0..4 {
        let mut absent = facts.clone();
        [
            &mut absent.base,
            &mut absent.head,
            &mut absent.index,
            &mut absent.live,
        ][stage_index]
            .as_mut()
            .unwrap()
            .content = None;
        assert_eq!(
            classify_canonical_path(&source, &binding, &chunk_path, Some(&absent)),
            D::UnverifiedContent
        );
    }
    for control in [
        ".keelume/current-v2/pointer.json",
        ".keelume/current-v3/pointer.json",
        ".keelume/current-v2/base-1.json",
        ".keelume/current-v3/base-1.json",
    ] {
        assert_eq!(
            classify_canonical_path(&source, &binding, &path(control), Some(&facts)),
            D::UnverifiedContent,
            "a control path cannot acquire immutable-artifact authority"
        );
    }
    let direct = super::path_policy::AttemptPathPolicyV1 {
        allowed: vec![keelume_model::path::PathRule::Tree(path(".keelume"))],
        protected: vec![],
        ignored: keelume_model::path::IgnoredPolicy::Deny,
    };
    assert!(direct.check_requested(&ledger).is_err());
}

/// Synthetic Store-qualified observations exercise only Engine policy. Real
/// segment bytes, body membership and Git acquisition are Store/App witnesses.
fn segmented_canonical_fixture() -> (WorkspaceBinding, super::workspace::AttemptCanonicalFactsV1) {
    use super::workspace::*;
    use keelume_model::current::profile::{CurrentOwner, CurrentProfile};
    use keelume_model::{
        CanonicalEventCutV1 as Cut, CanonicalSegmentHeadV1 as Head,
        CanonicalSegmentPrefixV1 as Prefix, CanonicalSegmentStartV1 as Start,
        CanonicalSegmentedBaseV1 as Base, CanonicalSegmentedContentV1 as C,
    };
    let digest = |n: u64| roots::digest(&serde_json::json!(n)).unwrap();
    let cut = |n: u64| Cut {
        sequence: n,
        event_digest: (n != 0).then(|| digest(n)),
        encoded_byte_count: n * 100,
    };
    let genesis = Start {
        ordinal: 0,
        before: cut(0),
        previous_seal_digest: None,
    };
    let prefix0 = |n| Prefix {
        start: genesis.clone(),
        through: cut(n),
        byte_length: n * 100,
        bytes_digest: digest(n + 10),
    };
    let seal = keelume_model::CanonicalSegmentSealV1 {
        prefix: prefix0(2),
        raw_digest: digest(30),
    };
    let start1 = Start {
        ordinal: 1,
        before: cut(2),
        previous_seal_digest: Some(seal.raw_digest.clone()),
    };
    let prefix1 = |n| Prefix {
        start: start1.clone(),
        through: cut(n),
        byte_length: (n - 2) * 100,
        bytes_digest: digest(n + 20),
    };
    let head0 = Head {
        active: genesis.clone(),
        raw_digest: digest(40),
    };
    let head1 = Head {
        active: start1.clone(),
        raw_digest: digest(41),
    };
    let profile = CurrentProfile {
        state_format: 3,
        enabled_owners: vec![
            CurrentOwner::Bootstrap,
            CurrentOwner::Planning,
            CurrentOwner::Review,
            CurrentOwner::WorkPackage,
            CurrentOwner::Attempt,
            CurrentOwner::Finding,
            CurrentOwner::Evidence,
            CurrentOwner::Release,
        ],
    };
    let base = |n: u64, resume_at| Base {
        path: RepoRelativePath::new(format!(
            ".keelume/current-v3/base-{n}-{}.json",
            &digest(n + 50).as_str()[7..]
        ))
        .unwrap(),
        raw_digest: digest(n + 50),
        cut: cut(n),
        anchor_range: keelume_model::CanonicalSegmentEventRangeV1 {
            ordinal: 0,
            byte_offset: (n - 1) * 100,
            byte_boundary: n * 100,
        },
        resume_at,
    };
    let base1 = base(
        1,
        keelume_model::CanonicalSegmentPositionV1 {
            ordinal: 0,
            byte_boundary: 100,
        },
    );
    let base2 = base(
        2,
        keelume_model::CanonicalSegmentPositionV1 {
            ordinal: 1,
            byte_boundary: 0,
        },
    );
    let binding = WorkspaceBinding {
        project_id: ProjectId::new("P").unwrap(),
        implementation_root: OpaqueLocator::new("/work").unwrap(),
        canonical_root: OpaqueLocator::new("/work").unwrap(),
        git_common_dir: OpaqueLocator::new("/git").unwrap(),
        head: GitHead::Detached {
            commit: GitCommitId::new("2".repeat(40)).unwrap(),
        },
        base_commit: GitCommitId::new("1".repeat(40)).unwrap(),
    };
    let source = keelume_model::CanonicalSegmentedSourceV1 {
        source_format: 1,
        generation_id: keelume_model::GenerationId::new(format!("sha256:{}", "1".repeat(64)))
            .unwrap(),
        canonical_root: binding.canonical_root.clone(),
        profile: profile.clone(),
        cut: cut(3),
        head: head1.clone(),
    };
    let mut paths = std::collections::BTreeMap::new();
    let mut add = |name: &str, contents: [Option<C>; 4]| {
        let [base, head, index, live] = contents.map(|content| {
            content.map(|content| AttemptCanonicalVersionV1 {
                immutable_delivery: None,
                bytes: None,
                mode: 0o100644,
                content: Some(AttemptCanonicalContentV2::Segmented(content)),
            })
        });
        paths.insert(
            RepoRelativePath::new(name).unwrap(),
            AttemptCanonicalPathFactsV1 {
                base,
                head,
                index,
                live,
                renamed: false,
            },
        );
    };
    add(
        ".keelume/segments-v1/head.json",
        [
            Some(C::SegmentHead {
                head: head0.clone(),
            }),
            Some(C::SegmentHead { head: head0 }),
            Some(C::SegmentHead {
                head: head1.clone(),
            }),
            Some(C::SegmentHead { head: head1 }),
        ],
    );
    add(
        ".keelume/segments-v1/00000000000000000000.jsonl",
        [1, 2, 2, 2].map(|n| Some(C::SegmentPrefix { prefix: prefix0(n) })),
    );
    add(
        ".keelume/segments-v1/00000000000000000000.seal.json",
        [
            None,
            None,
            Some(C::SegmentSeal { seal: seal.clone() }),
            Some(C::SegmentSeal { seal }),
        ],
    );
    add(
        ".keelume/segments-v1/00000000000000000001.jsonl",
        [
            None,
            None,
            Some(C::SegmentPrefix { prefix: prefix1(2) }),
            Some(C::SegmentPrefix { prefix: prefix1(3) }),
        ],
    );
    add(
        ".keelume/project.md",
        std::array::from_fn(|_| {
            Some(C::ImmutableArtifact {
                raw_digest: digest(60),
            })
        }),
    );
    add(
        base1.path.as_str(),
        std::array::from_fn(|_| {
            Some(C::CurrentBase {
                profile: profile.clone(),
                coordinate: base1.clone(),
            })
        }),
    );
    add(
        base2.path.as_str(),
        [
            None,
            None,
            Some(C::CurrentBase {
                profile: profile.clone(),
                coordinate: base2.clone(),
            }),
            Some(C::CurrentBase {
                profile: profile.clone(),
                coordinate: base2.clone(),
            }),
        ],
    );
    let pointer1 = C::CurrentPointer {
        profile: profile.clone(),
        current: base1.clone(),
        previous: None,
        raw_digest: digest(61),
    };
    let pointer2 = C::CurrentPointer {
        profile,
        current: base2,
        previous: Some(base1),
        raw_digest: digest(62),
    };
    add(
        ".keelume/current-v3/pointer.json",
        [
            Some(pointer1.clone()),
            Some(pointer1),
            Some(pointer2.clone()),
            Some(pointer2),
        ],
    );
    let facts = AttemptCanonicalFactsV1 {
        retirements: None,
        source: AttemptCanonicalSourceV2::Segmented(source),
        source_revalidated: true,
        base_commit: binding.base_commit.clone(),
        head_commit: super::workspace::head_commit(&binding.head).clone(),
        paths,
    };
    (binding, facts)
}

#[test]
fn segmented_saved_stages_preserve_each_own_chain_and_refuse_missing_closure() {
    use super::workspace::*;
    use keelume_model::CanonicalSegmentedContentV1 as C;
    let (binding, facts) = segmented_canonical_fixture();
    let generation = facts.source.generation_id().clone();
    assert!(validate_saved_generation_baseline(&generation, &binding, &facts).is_ok());
    let mut split = binding.clone();
    split.implementation_root = OpaqueLocator::new("/implementation").unwrap();
    assert!(validate_saved_generation_baseline(&generation, &split, &facts).is_ok());
    for mutation in 0..3 {
        let mut wrong = split.clone();
        match mutation {
            0 => wrong.canonical_root = OpaqueLocator::new("/foreign-canonical").unwrap(),
            1 => wrong.base_commit = GitCommitId::new("3".repeat(40)).unwrap(),
            _ => {
                wrong.head = GitHead::Detached {
                    commit: GitCommitId::new("3".repeat(40)).unwrap(),
                }
            }
        }
        assert!(validate_saved_generation_baseline(&generation, &wrong, &facts).is_err());
    }
    let mut unvalidated = facts.clone();
    unvalidated.source_revalidated = false;
    assert!(validate_saved_generation_baseline(&generation, &split, &unvalidated).is_err());
    let foreign_generation =
        keelume_model::GenerationId::new(format!("sha256:{}", "f".repeat(64))).unwrap();
    assert!(validate_saved_generation_baseline(&foreign_generation, &split, &facts).is_err());
    let AttemptCanonicalSourceV2::Segmented(source) = &facts.source else {
        unreachable!()
    };
    let summary = capture_segmented_stages(source, &facts.paths).unwrap();
    assert_eq!(summary[0].active_prefix.through.sequence, 1);
    assert_eq!(summary[1].head.active.ordinal, 0);
    assert_eq!(summary[2].active_prefix.byte_length, 0);
    assert_eq!(summary[2].current.resume_at.ordinal, 1);
    assert_eq!(summary[3].active_prefix.through.sequence, 3);
    // Older saved stages need their own complete closure, not later live events.
    let active = RepoRelativePath::new(".keelume/segments-v1/00000000000000000001.jsonl").unwrap();
    assert!(facts.paths[&active].base.is_none());
    assert!(facts.paths[&active].head.is_none());
    for name in [
        ".keelume/segments-v1/00000000000000000000.jsonl",
        ".keelume/segments-v1/00000000000000000000.seal.json",
        ".keelume/segments-v1/00000000000000000001.jsonl",
        summary[3].current.path.as_str(),
        summary[3].previous.as_ref().unwrap().path.as_str(),
    ] {
        let mut missing = facts.clone();
        missing.paths.remove(&RepoRelativePath::new(name).unwrap());
        assert!(
            validate_saved_generation_baseline(&generation, &binding, &missing).is_err()
                && validate_saved_generation_baseline(&generation, &split, &missing).is_err(),
            "{name}"
        );
    }
    for index in 0..4 {
        let mut missing = facts.clone();
        let path =
            RepoRelativePath::new(".keelume/segments-v1/00000000000000000000.jsonl").unwrap();
        let row = missing.paths.get_mut(&path).unwrap();
        // Store withholds typed membership when a same-stage external body is absent.
        [&mut row.base, &mut row.head, &mut row.index, &mut row.live][index]
            .as_mut()
            .unwrap()
            .content = None;
        assert!(validate_saved_generation_baseline(&generation, &binding, &missing).is_err());
    }
    let mut wrong = facts.clone();
    let row = wrong.paths.get_mut(&active).unwrap();
    if let Some(AttemptCanonicalContentV2::Segmented(C::SegmentPrefix { prefix })) =
        row.index.as_mut().unwrap().content.as_mut()
    {
        prefix.start.previous_seal_digest = Some(Sha256Digest::zero());
    }
    assert!(validate_saved_generation_baseline(&generation, &binding, &wrong).is_err());
    let project = RepoRelativePath::new(".keelume/project.md").unwrap();
    let mut mixed = facts.clone();
    mixed
        .paths
        .get_mut(&project)
        .unwrap()
        .head
        .as_mut()
        .unwrap()
        .content = Some(AttemptCanonicalContentV2::Legacy(
        keelume_model::CanonicalAuthorityContentV1::ImmutableArtifact {
            raw_digest: Sha256Digest::zero(),
        },
    ));
    assert!(validate_saved_generation_baseline(&generation, &binding, &mixed).is_err());
    for mutation in 0..3 {
        let mut bad = facts.clone();
        let row = bad.paths.get_mut(&project).unwrap();
        match mutation {
            0 => row.renamed = true,
            1 => row.head = None,
            _ => row.head.as_mut().unwrap().mode = 0o120000,
        }
        assert!(validate_saved_generation_baseline(&generation, &binding, &bad).is_err());
    }
}

fn assert_immutable_delivery_projection_contract(
    binding: &WorkspaceBinding,
    facts: &super::workspace::AttemptCanonicalFactsV1,
) {
    use super::workspace::*;
    use keelume_model::CanonicalSegmentedContentV1 as C;
    let id = AttemptId::new("A-IMMUTABLE-DELIVERY").unwrap();
    let identity = AttemptCanonicalBytesV2 {
        byte_length: 100,
        raw_digest: roots::digest(&serde_json::json!("immutable delivery bytes")).unwrap(),
    };
    let content = AttemptCanonicalContentV2::Segmented(C::ImmutableArtifact {
        raw_digest: identity.raw_digest.clone(),
    });
    let source2 = matches!(&facts.source, AttemptCanonicalSourceV2::Retirement { .. });
    // Synthetic qualified origin, as in the surrounding pure policy fixtures.
    // Equal earlier bytes deliberately retain no same-stage membership.
    let origin = AttemptCanonicalVersionV1 {
        mode: 0o100644,
        content: Some(content.clone()),
        bytes: source2.then_some(identity.clone()),
        immutable_delivery: Some(identity.clone()),
    };
    let mut earlier = origin.clone();
    earlier.content = None;
    let row = AttemptCanonicalPathFactsV1 {
        base: Some(earlier.clone()),
        head: Some(earlier),
        index: Some(origin.clone()),
        live: Some(origin),
        renamed: false,
    };
    let stages = capture_canonical_stages(facts, &[]).unwrap();
    for path in [
        RepoRelativePath::new(".keelume/work_packages/delivery.md").unwrap(),
        RepoRelativePath::new(format!(
            ".keelume/content-v1/{}/00000000000000000000.raw",
            &identity.raw_digest.as_str()[7..],
        ))
        .unwrap(),
    ] {
        assert!(canonical_immutable_delivery_eligible(&path, &content));
        let proof = AttemptCanonicalProjectionV1 {
            version: keelume_model::CanonicalProjectionV1::VerifiedAuthorityV1,
            source: facts.source.clone(),
            base_commit: facts.base_commit.clone(),
            head_commit: facts.head_commit.clone(),
            raw_changed_paths: vec![path.clone()],
            excluded: [(path.clone(), row.clone())].into_iter().collect(),
            segmented_stages: Some(stages.clone()),
        };
        assert_eq!(
            proof.exclusion_reason(&path),
            Some(AttemptCanonicalDispositionV1::ImmutableArtifact)
        );
        assert!(proof.validate(&facts.base_commit, &facts.head_commit, &[]));
        assert!(
            proof.excluded[&path]
                .base
                .as_ref()
                .unwrap()
                .content
                .is_none()
        );
        assert!(
            proof.excluded[&path]
                .head
                .as_ref()
                .unwrap()
                .content
                .is_none()
        );
        let value = serde_json::to_value(&proof).unwrap();
        assert_eq!(
            value["excluded"][path.as_str()]["head"]["content"],
            serde_json::Value::Null
        );
        assert_eq!(
            wire::decode_canonical_projection(value.clone(), &id).unwrap(),
            proof
        );
        for mutation in 0..8 {
            let mut bad = proof.clone();
            let row = bad.excluded.get_mut(&path).unwrap();
            match mutation {
                0 => row.head.as_mut().unwrap().immutable_delivery = None,
                1 => {
                    row.index.as_mut().unwrap().content = None;
                    row.live.as_mut().unwrap().content = None;
                }
                2 => {
                    row.head
                        .as_mut()
                        .unwrap()
                        .immutable_delivery
                        .as_mut()
                        .unwrap()
                        .byte_length += 1
                }
                3 => {
                    row.head
                        .as_mut()
                        .unwrap()
                        .immutable_delivery
                        .as_mut()
                        .unwrap()
                        .raw_digest = Sha256Digest::zero()
                }
                4 => row.head.as_mut().unwrap().mode = 0o120000,
                5 => {
                    row.head.as_mut().unwrap().content =
                        Some(AttemptCanonicalContentV2::Segmented(C::ImmutableArtifact {
                            raw_digest: Sha256Digest::zero(),
                        }))
                }
                6 => {
                    row.index.as_mut().unwrap().immutable_delivery = None;
                    row.live.as_mut().unwrap().immutable_delivery = None;
                }
                _ => row.renamed = true,
            }
            assert!(
                !bad.validate(&facts.base_commit, &facts.head_commit, &[]),
                "format {source2} mutation {mutation}"
            );
            assert!(
                wire::decode_canonical_projection(serde_json::to_value(&bad).unwrap(), &id)
                    .is_err()
            );
        }
        let mut stripped = value;
        for stage in ["base", "head", "index", "live"] {
            stripped["excluded"][path.as_str()][stage]
                .as_object_mut()
                .unwrap()
                .remove("immutable_delivery");
        }
        // Source 1 retains its old decoder contract when all new fields are
        // absent. It still cannot pass the normal validation gate.
        if let Ok(decoded) = wire::decode_canonical_projection(stripped, &id) {
            assert!(!decoded.validate(&facts.base_commit, &facts.head_commit, &[]));
        }
    }
    // Even the exact Project digest cannot supply delivery fallback.
    let project_identity = AttemptCanonicalBytesV2 {
        byte_length: 100,
        raw_digest: stages[0].project_raw_digest.clone(),
    };
    let project_content = AttemptCanonicalContentV2::Segmented(C::ImmutableArtifact {
        raw_digest: project_identity.raw_digest.clone(),
    });
    let mut control_row = row.clone();
    for version in [
        &mut control_row.base,
        &mut control_row.head,
        &mut control_row.index,
        &mut control_row.live,
    ]
    .into_iter()
    .flatten()
    {
        version.immutable_delivery = Some(project_identity.clone());
        version.bytes = source2.then_some(project_identity.clone());
        if version.content.is_some() {
            version.content = Some(project_content.clone());
        }
    }
    for name in [
        ".keelume/project.md",
        ".keelume/.gitignore",
        ".keelume/events.jsonl",
        ".keelume/segments-v1/head.json",
        ".keelume/current-v2/pointer.json",
        ".keelume/current-v3/pointer.json",
        stages[3].current.path.as_str(),
        ".keelume/current-v3/retirement-anchor-1.jsonl",
        "src/lib.rs",
    ] {
        let path = RepoRelativePath::new(name).unwrap();
        assert!(
            !canonical_immutable_delivery_eligible(&path, &project_content),
            "{name}"
        );
        let bad = AttemptCanonicalProjectionV1 {
            version: keelume_model::CanonicalProjectionV1::VerifiedAuthorityV1,
            source: facts.source.clone(),
            base_commit: facts.base_commit.clone(),
            head_commit: facts.head_commit.clone(),
            raw_changed_paths: vec![path.clone()],
            excluded: [(path, control_row.clone())].into_iter().collect(),
            segmented_stages: Some(stages.clone()),
        };
        assert!(
            !bad.validate(&facts.base_commit, &facts.head_commit, &[]),
            "{name}"
        );
        assert!(
            wire::decode_canonical_projection(serde_json::to_value(&bad).unwrap(), &id).is_err()
        );
    }
    let mut missing_closure = facts.clone();
    let project = RepoRelativePath::new(".keelume/project.md").unwrap();
    let project_row = missing_closure.paths.get_mut(&project).unwrap();
    for version in [
        &mut project_row.base,
        &mut project_row.head,
        &mut project_row.index,
        &mut project_row.live,
    ]
    .into_iter()
    .flatten()
    {
        version.immutable_delivery = Some(project_identity.clone());
    }
    project_row.head.as_mut().unwrap().content = None;
    assert!(capture_canonical_stages(&missing_closure, &[]).is_none());
    assert!(
        validate_saved_generation_baseline(facts.source.generation_id(), binding, &missing_closure)
            .is_err()
    );
}

#[test]
fn segmented_projection_wire_is_explicit_compact_and_checks_cold_stage_relations() {
    use super::workspace::*;
    let (binding, facts) = segmented_canonical_fixture();
    assert_immutable_delivery_projection_contract(&binding, &facts);
    let AttemptCanonicalSourceV2::Segmented(source) = &facts.source else {
        unreachable!()
    };
    let stages = capture_segmented_stages(source, &facts.paths).unwrap();
    let active = RepoRelativePath::new(".keelume/segments-v1/00000000000000000001.jsonl").unwrap();
    let delivery = RepoRelativePath::new("src/lib.rs").unwrap();
    let proof = AttemptCanonicalProjectionV1 {
        version: keelume_model::CanonicalProjectionV1::VerifiedAuthorityV1,
        source: facts.source.clone(),
        base_commit: facts.base_commit.clone(),
        head_commit: facts.head_commit.clone(),
        raw_changed_paths: vec![active.clone(), delivery.clone()],
        excluded: [(active.clone(), facts.paths[&active].clone())]
            .into_iter()
            .collect(),
        segmented_stages: Some(stages),
    };
    let id = AttemptId::new("A-SEGMENTS").unwrap();
    assert!(proof.validate(&facts.base_commit, &facts.head_commit, &[delivery.clone()]));
    let value = serde_json::to_value(&proof).unwrap();
    assert_eq!(value["source"]["source_format"], serde_json::json!(1));
    assert_eq!(value["segmented_stages"].as_array().unwrap().len(), 4);
    assert!(value.get("segmented_closure").is_none());
    assert_eq!(value["excluded"].as_object().unwrap().len(), 1);
    assert_eq!(
        wire::decode_canonical_projection(value.clone(), &id).unwrap(),
        proof
    );
    let baseline = super::live::RecordedCanonicalFactsV1 {
        source: facts.source.clone(),
        source_revalidated: true,
        base_commit: facts.base_commit.clone(),
        head_commit: facts.head_commit.clone(),
        paths: std::collections::BTreeMap::new(),
        segmented_stages: proof.segmented_stages.clone(),
    };
    let baseline_wire = serde_json::to_value(&baseline).unwrap();
    assert_eq!(
        wire::decode_canonical_facts(baseline_wire.clone(), &id).unwrap(),
        baseline
    );
    let mut extra = baseline_wire;
    extra["paths"][active.as_str()] = serde_json::to_value(&facts.paths[&active]).unwrap();
    assert!(wire::decode_canonical_facts(extra, &id).is_err());
    for format in [
        serde_json::Value::Null,
        serde_json::json!(2),
        serde_json::json!("1"),
    ] {
        let mut bad = value.clone();
        bad["source"]["source_format"] = format;
        assert!(wire::decode_canonical_projection(bad, &id).is_err());
    }
    for member in ["source_format", "head", "cut", "profile"] {
        let mut bad = value.clone();
        bad["source"].as_object_mut().unwrap().remove(member);
        assert!(
            wire::decode_canonical_projection(bad, &id).is_err(),
            "{member}"
        );
    }
    for mutation in 0..7 {
        let mut bad = value.clone();
        match mutation {
            0 => {
                bad.as_object_mut().unwrap().remove("segmented_stages");
            }
            1 => {
                bad["segmented_stages"].as_array_mut().unwrap().pop();
            }
            2 => {
                bad["segmented_stages"][3]["head"]["raw_digest"] =
                    serde_json::json!(Sha256Digest::zero())
            }
            3 => {
                bad["segmented_stages"][0]["retained_start"] =
                    bad["segmented_stages"][3]["head"]["active"].clone()
            }
            4 => bad["source"]["unrecognized"] = serde_json::json!(true),
            5 => {
                bad["segmented_stages"][2]["current"] =
                    bad["segmented_stages"][0]["current"].clone()
            }
            _ => bad["segmented_stages"][2] = bad["segmented_stages"][0].clone(),
        }
        assert!(wire::decode_canonical_projection(bad, &id).is_err());
    }
    let mut changed = proof.clone();
    changed.segmented_stages.as_mut().unwrap()[3]
        .active_prefix
        .bytes_digest = Sha256Digest::zero();
    // The summary alone remains shaped, but no longer agrees with the changed
    // path's same-stage observation; cold validation must retain that relation.
    assert!(!changed.validate(&facts.base_commit, &facts.head_commit, &[delivery.clone()]));
    let mut mixed = value;
    mixed["excluded"][active.as_str()]["live"]["content"] = serde_json::json!({
        "kind": "ledger_prefix", "prefix": {"sequence":3,"event_digest":source.cut.event_digest,
            "byte_length":300,"bytes_digest":Sha256Digest::zero()}
    });
    assert!(wire::decode_canonical_projection(mixed, &id).is_err());
}

pub(super) fn pure_start_state(
    policy: Option<keelume_model::WorksetPolicyV1>,
) -> super::AttemptStateV1 {
    let project_id = ProjectId::new("PJT").unwrap();
    let attempt_id = AttemptId::new("A-1").unwrap();
    let actor = ActorRef {
        session_id: ActorId::new("IMP").unwrap(),
        agent_id: None,
    };
    let plan_ref = PlanRef {
        plan_id: PlanId::new("P").unwrap(),
        revision: Revision::new(1).unwrap(),
    };
    let work_package_spec_ref = WorkPackageSpecRef {
        work_package_id: WorkPackageId::new("T").unwrap(),
        revision: Revision::new(1).unwrap(),
    };
    let commit = GitCommitId::new("0000000000000000000000000000000000000001").unwrap();
    let binding = WorkspaceBinding {
        project_id: project_id.clone(),
        canonical_root: OpaqueLocator::new("/tmp/canonical").unwrap(),
        implementation_root: OpaqueLocator::new("/tmp/worktree").unwrap(),
        git_common_dir: OpaqueLocator::new("/tmp/common").unwrap(),
        head: GitHead::Branch {
            name: ValidatedText::new("main").unwrap(),
            commit: commit.clone(),
        },
        base_commit: commit.clone(),
    };
    let identity = FileIdentity {
        device: 1,
        inode: 2,
    };
    let mut workspace = AttemptWorkspaceReceiptV1 {
        binding: binding.clone(),
        durable_mount: None,
        canonical_root_identity: identity,
        implementation_root_identity: FileIdentity {
            device: 1,
            inode: 3,
        },
        implementation_git_dir: OpaqueLocator::new("/tmp/common/worktrees/w").unwrap(),
        implementation_git_dir_identity: FileIdentity {
            device: 1,
            inode: 4,
        },
        common_dir_identity: FileIdentity {
            device: 1,
            inode: 5,
        },
        root: Sha256Digest::zero(),
    };
    workspace.root = roots::workspace_receipt_root(&workspace).unwrap();
    let mut baseline = AttemptBaselineInventoryV1 {
        accepted_head: binding.head.clone(),
        index_stamp: FileStamp {
            identity,
            len: 1,
            modified_ns: 2,
        },
        untracked: Vec::new(),
        ignored: Vec::new(),
        root: Sha256Digest::zero(),
    };
    baseline.root = roots::baseline_inventory_root(&baseline).unwrap();
    let empty = reducer::empty_state(project_id.clone()).unwrap();
    let readiness_root =
        digest("sha256:1111111111111111111111111111111111111111111111111111111111111111");
    let mut quote = AttemptStartQuoteV1 {
        continue_from: None,
        workset_policy: policy.clone(),
        actor: actor.clone(),
        expected_state_root: empty.state_root.clone(),
        attempt_id: attempt_id.clone(),
        project_id: project_id.clone(),
        plan_ref: plan_ref.clone(),
        work_package_spec_ref: work_package_spec_ref.clone(),
        plan_provenance_root: digest(
            "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        ),
        work_package_spec_readiness_root: readiness_root.clone(),
        dependency_readiness_roots: Vec::new(),
        workspace_receipt_root: workspace.root.clone(),
        baseline_inventory_root: baseline.root.clone(),
        allowed_paths: vec![RepoRelativePath::new("src").unwrap()],
        codex_task_source: None,
        quote_root: Sha256Digest::zero(),
        stats: AttemptStatsV1::default(),
    };
    quote.quote_root = roots::start_quote_root(&quote).unwrap();
    // Synthetic quote/workspace values exercise pure checks; no Start capability is acquired.
    quote.verify_workspace_receipt(&workspace).unwrap();
    let mut wrong_quote = quote.clone();
    wrong_quote.actor.session_id = ActorId::new("WRONG").unwrap();
    assert!(wrong_quote.verify_workspace_receipt(&workspace).is_err());
    let mut wrong_workspace = workspace.clone();
    wrong_workspace.binding.base_commit =
        GitCommitId::new("0000000000000000000000000000000000000002").unwrap();
    assert!(quote.verify_workspace_receipt(&wrong_workspace).is_err());
    wrong_workspace.root = roots::workspace_receipt_root(&wrong_workspace).unwrap();
    assert!(quote.verify_workspace_receipt(&wrong_workspace).is_err());
    let mut wrong_project = quote.clone();
    wrong_project.project_id = ProjectId::new("FOREIGN").unwrap();
    wrong_project.quote_root = roots::start_quote_root(&wrong_project).unwrap();
    assert!(wrong_project.verify_workspace_receipt(&workspace).is_err());
    let authorization = super::authorize_capsule_for_quote(
        &quote,
        digest("sha256:3333333333333333333333333333333333333333333333333333333333333333"),
    )
    .unwrap();
    let confirmation = super::AttemptStartConfirmationV1::create(
        actor.clone(),
        &quote,
        &authorization,
        ValidatedText::new("start").unwrap(),
    )
    .unwrap();
    let attempt = Attempt {
        schema_version: ModelSchemaVersion::V1,
        id: attempt_id.clone(),
        project_id: project_id.clone(),
        plan: plan_ref,
        work_package_spec: work_package_spec_ref,
        workspace: binding,
        base_commit: commit,
        capsule_digest: authorization.capsule_digest.clone(),
        allowed_paths: quote.allowed_paths.clone(),
        codex_task_source: None,
        state: AttemptState::InProgress,
        checkpoint: None,
        implementation_commit: None,
    };
    let mut record = AttemptRecordV1 {
        continue_from: None,
        participant_basis: None,
        effective_binding: None,
        workset_policy: policy.clone(),
        attempt,
        implementer: actor.clone(),
        plan_provenance_root: quote.plan_provenance_root.clone(),
        work_package_spec_readiness_root: readiness_root,
        start_quote_root: quote.quote_root.clone(),
        capsule_authorization_root: authorization.authorization_root.clone(),
        confirmation_root: confirmation.confirmation_root.clone(),
        workspace_receipt: workspace.clone(),
        workspace_receipt_root: workspace.root.clone(),
        baseline_inventory: baseline.clone(),
        baseline_inventory_root: baseline.root.clone(),
        checkpoint_receipts: Vec::new(),
        checkpoint_roots: Vec::new(),
        fixed_diff: None,
        fixed_diff_root: None,
        historical_fixed_diff_roots: Vec::new(),
        review_receipts: Vec::new(),
        review_roots: Vec::new(),
        lifecycle_receipts: Vec::new(),
        lifecycle_roots: Vec::new(),
        record_root: Sha256Digest::zero(),
    };
    record.record_root = roots::record_root(&record).unwrap();
    let mut resulting = empty.clone();
    reducer::apply_start(
        &mut resulting,
        record.clone(),
        &quote,
        &authorization,
        &confirmation,
        &baseline,
    )
    .unwrap();
    if policy.is_some() {
        let mut changed = record.clone();
        changed.workset_policy = None;
        changed.record_root = roots::record_root(&changed).unwrap();
        assert_ne!(changed.record_root, record.record_root);
        assert!(
            reducer::apply_start(
                &mut empty.clone(),
                changed,
                &quote,
                &authorization,
                &confirmation,
                &baseline
            )
            .is_err()
        );
    }
    resulting
}

#[test]
fn pure_start_values_bind_workspace_quote_and_recovery() {
    assert_recovery_proposal_rules(&pure_start_state(None));
}
#[test]
fn pure_workset_snapshot_rejects_drift() {
    let policy = keelume_model::WorksetPolicyV1::from_json_v1(
        br#"{"version":1,"profile":"none","effective_rules":[]}"#,
    )
    .unwrap();
    let state = pure_start_state(Some(policy.clone()));
    assert_eq!(
        state.records.values().next().unwrap().workset_policy,
        Some(policy)
    );
    assert_recovery_proposal_rules(&state);
}
fn assert_recovery_proposal_rules(started: &super::AttemptStateV1) {
    use super::workspace::*;
    let record = started.records.values().next().unwrap();
    let id = &record.attempt.id;
    let actor = &record.implementer;
    let head = super::AttemptRecoveryHeadV1 {
        sequence: 1,
        event_digest: Sha256Digest::zero(),
    };
    let original = started.clone();
    let basis = recovery_plan(started, head.clone(), actor, id, None).unwrap();
    assert_eq!(basis.previous_record_root, record.record_root);
    assert_eq!(basis.previous_binding_root, record.workspace_receipt_root);
    let mut wrong_actor = actor.clone();
    wrong_actor.agent_id = Some(ActorId::new("WORKER").unwrap());
    assert_eq!(
        recovery_plan(started, head.clone(), &wrong_actor, id, None)
            .unwrap_err()
            .code,
        AttemptErrorCodeV1::RecoveryActorMismatch
    );
    for state in [
        AttemptState::InProgress,
        AttemptState::ChangesRequested,
        AttemptState::ReviewPending,
        AttemptState::Accepted,
        AttemptState::Aborted,
    ] {
        let mut modified = started.clone();
        modified.records.get_mut(id).unwrap().attempt.state = state;
        assert_eq!(
            recovery_plan(&modified, head.clone(), actor, id, None).is_ok(),
            matches!(
                state,
                AttemptState::InProgress
                    | AttemptState::ChangesRequested
                    | AttemptState::ReviewPending
            )
        );
    }
    let old = &record.workspace_receipt;
    let mut facts = recovery_test_facts(record);
    assert_noop_recovery_rejected(record);
    assert!(validate_record_identity(record, &facts.workspace).is_err());
    let proposal = recovery_plan(started, head.clone(), actor, id, Some(&facts)).unwrap();
    assert_ne!(proposal.target.unwrap().workspace_receipt.root, old.root);
    facts.saved_commits[0].1 = AttemptAncestryObservationV1::NotAncestor;
    assert_eq!(
        recovery_plan(started, head.clone(), actor, id, Some(&facts))
            .unwrap_err()
            .code,
        AttemptErrorCodeV1::StaleBase
    );
    facts.saved_commits.clear();
    assert_eq!(
        recovery_plan(started, head, actor, id, Some(&facts))
            .unwrap_err()
            .code,
        AttemptErrorCodeV1::StaleBase
    );
    assert_eq!(
        started, &original,
        "a proposal cannot rewrite provenance or acquire authority"
    );
}

fn recovery_test_facts(record: &AttemptRecordV1) -> super::workspace::AttemptRecoveryTargetFactsV1 {
    use super::workspace::*;
    let old = record.effective_workspace_receipt();
    let mut workspace = keelume_model::workspace::CapsuleWorkspaceFactsV1 {
        binding: old.binding.clone(),
        durable_mount: old.durable_mount.clone(),
        canonical_root_identity: old.canonical_root_identity,
        implementation_root_identity: old.implementation_root_identity,
        implementation_git_dir: old.implementation_git_dir.as_str().to_owned(),
        implementation_git_dir_identity: old.implementation_git_dir_identity,
        common_dir_identity: old.common_dir_identity,
    };
    workspace.implementation_root_identity.device += 1;
    let inventory = AttemptInventoryFactsV1 {
        accepted_head: workspace.binding.head.clone(),
        index_stamp: record.baseline_inventory.index_stamp,
        tracked: Default::default(),
        untracked: Default::default(),
        ignored: Default::default(),
        gitlinks: Default::default(),
    };
    let scan = AttemptPolicyScanV1 {
        implementation_root: workspace.binding.implementation_root.clone(),
        canonical_root: workspace.binding.canonical_root.clone(),
        source_revalidated: true,
        paths: Default::default(),
        reserved_name_cases: Default::default(),
        owned_cache: Default::default(),
    };
    let mut facts = AttemptRecoveryTargetFactsV1 {
        final_head: workspace.binding.head.clone(),
        workspace,
        workset: AttemptWorksetObservationsV1 {
            canonical: None,
            initial: inventory.clone(),
            final_inventory: inventory,
            tracked_changes: vec![],
            policy_observations: record.workset_policy.as_ref().map(|_| {
                AttemptPolicyObservationsV1 {
                    initial: scan.clone(),
                    final_scan: scan,
                    final_tracked_changes: vec![],
                }
            }),
        },
        cumulative_changed_paths: vec![],
        paths: vec![],
        saved_commits: recovery_saved_commits(record)
            .into_iter()
            .map(|commit| (commit, AttemptAncestryObservationV1::Ancestor))
            .collect(),
    };
    if let Some(fixed) = &record.fixed_diff {
        facts.workspace.binding.base_commit = fixed.implementation_commit.clone();
        facts.workspace.binding.head = GitHead::Detached {
            commit: fixed.implementation_commit.clone(),
        };
        facts.final_head = facts.workspace.binding.head.clone();
        facts.workset.initial.accepted_head = facts.final_head.clone();
        facts.workset.final_inventory.accepted_head = facts.final_head.clone();
        facts.cumulative_changed_paths = fixed.changed_paths.clone();
        for path in &fixed.changed_paths {
            facts.workset.initial.tracked.insert(path.clone(), 0o100644);
            facts
                .workset
                .final_inventory
                .tracked
                .insert(path.clone(), 0o100644);
            facts.paths.push(AttemptPathObservationV1 {
                path: path.clone(),
                initial: keelume_model::path::PathTargetKind::RegularFile,
                boundary: keelume_model::path::PathTargetKind::RegularFile,
                currently_ignored: Some(false),
            });
        }
    }
    facts
}

fn assert_noop_recovery_rejected(record: &AttemptRecordV1) {
    use super::workspace::{recovery_target, validate_recovery_binding_change};
    let effective = record.effective_workspace_receipt();
    for advance_commit in [false, true] {
        let mut target = effective.clone();
        if advance_commit {
            let commit = GitCommitId::new("ffffffffffffffffffffffffffffffffffffffff").unwrap();
            target.binding.base_commit = commit.clone();
            match &mut target.binding.head {
                GitHead::Branch { commit: head, .. } | GitHead::Detached { commit: head } => {
                    *head = commit;
                }
            }
            target.root = roots::workspace_receipt_root(&target).unwrap();
        }
        assert_eq!(
            validate_recovery_binding_change(record, &target)
                .unwrap_err()
                .code,
            AttemptErrorCodeV1::RecoveryBindingUnchanged
        );
    }
    let mut facts = recovery_test_facts(record);
    facts.workspace.implementation_root_identity = effective.implementation_root_identity;
    let commit = facts.workspace.binding.base_commit.clone();
    facts.workspace.binding.head = effective.binding.head.clone();
    match &mut facts.workspace.binding.head {
        GitHead::Branch { commit: head, .. } | GitHead::Detached { commit: head } => *head = commit,
    }
    facts.final_head = facts.workspace.binding.head.clone();
    facts.workset.initial.accepted_head = facts.final_head.clone();
    facts.workset.final_inventory.accepted_head = facts.final_head.clone();
    assert_eq!(
        recovery_target(
            record,
            &super::workspace::recovery_saved_commits(record),
            &facts
        )
        .unwrap_err()
        .code,
        AttemptErrorCodeV1::RecoveryBindingUnchanged
    );
    facts.workspace.binding.head = GitHead::Branch {
        name: ValidatedText::new("material-recovery-branch").unwrap(),
        commit: facts.workspace.binding.base_commit.clone(),
    };
    facts.final_head = facts.workspace.binding.head.clone();
    facts.workset.initial.accepted_head = facts.final_head.clone();
    facts.workset.final_inventory.accepted_head = facts.final_head.clone();
    assert!(
        recovery_target(
            record,
            &super::workspace::recovery_saved_commits(record),
            &facts
        )
        .is_ok(),
        "real branch change"
    );
}

fn digest(value: &str) -> Sha256Digest {
    Sha256Digest::new(value).unwrap()
}

fn retirement_canonical_fixture() -> (
    WorkspaceBinding,
    super::workspace::AttemptCanonicalFactsV1,
    RepoRelativePath,
) {
    use super::workspace::*;
    use keelume_model::CanonicalSegmentedContentV1 as C;
    use keelume_model::current::{
        RetiredGitFileV1, RetiredGitSegmentPrefixV1, RetiredGitVersionKeyV1,
        RetiredGitVersionRoleV1 as R, RetiredGitVersionV1,
    };
    let (binding, mut facts) = segmented_canonical_fixture();
    let source = facts.source.physical().unwrap().clone();
    let path0 = RepoRelativePath::new(".keelume/segments-v1/00000000000000000000.jsonl").unwrap();
    let path1 = RepoRelativePath::new(".keelume/segments-v1/00000000000000000001.jsonl").unwrap();
    let pointer = RepoRelativePath::new(".keelume/current-v3/pointer.json").unwrap();
    let old_base = match facts.paths[&pointer]
        .head
        .as_ref()
        .unwrap()
        .content
        .as_ref()
        .unwrap()
    {
        AttemptCanonicalContentV2::Segmented(C::CurrentPointer { current, .. }) => current.clone(),
        _ => unreachable!(),
    };
    let prefix0 = match facts.paths[&path0]
        .head
        .as_ref()
        .unwrap()
        .content
        .as_ref()
        .unwrap()
    {
        AttemptCanonicalContentV2::Segmented(C::SegmentPrefix { prefix }) => prefix.clone(),
        _ => unreachable!(),
    };
    let d = |n: u64| Sha256Digest::new(format!("sha256:{n:064x}")).unwrap();
    let coordinate = keelume_model::CanonicalSegmentedBaseV1 {
        path: RepoRelativePath::new(format!(
            ".keelume/current-v3/retirement-2-{}.json",
            &d(90).as_str()[7..]
        ))
        .unwrap(),
        raw_digest: d(90),
        cut: source.cut.clone(),
        anchor_range: keelume_model::CanonicalSegmentEventRangeV1 {
            ordinal: 1,
            byte_offset: 0,
            byte_boundary: 100,
        },
        resume_at: keelume_model::CanonicalSegmentPositionV1 {
            ordinal: 1,
            byte_boundary: 100,
        },
    };
    let retired = RepoRelativePath::new(".keelume/work_packages/retired.md").unwrap();
    let original = AttemptCanonicalVersionV1 {
        immutable_delivery: None,
        mode: 0o100644,
        bytes: None,
        content: Some(AttemptCanonicalContentV2::Segmented(C::ImmutableArtifact {
            raw_digest: d(98),
        })),
    };
    facts.paths.insert(
        retired.clone(),
        AttemptCanonicalPathFactsV1 {
            base: Some(original.clone()),
            head: Some(original),
            index: None,
            live: None,
            renamed: false,
        },
    );
    for path in [&path0, &old_base.path] {
        let row = facts.paths.get_mut(path).unwrap();
        row.index = None;
        row.live = None;
    }
    facts.paths.remove(
        &RepoRelativePath::new(".keelume/segments-v1/00000000000000000000.seal.json").unwrap(),
    );
    let row = facts.paths.get_mut(&path1).unwrap();
    row.index = row.live.clone();
    let retired_base = AttemptCanonicalVersionV1 {
        immutable_delivery: None,
        mode: 0o100644,
        bytes: None,
        content: Some(AttemptCanonicalContentV2::Segmented(C::CurrentBase {
            profile: source.profile.clone(),
            coordinate: coordinate.clone(),
        })),
    };
    facts.paths.insert(
        coordinate.path.clone(),
        AttemptCanonicalPathFactsV1 {
            base: None,
            head: None,
            index: Some(retired_base.clone()),
            live: Some(retired_base),
            renamed: false,
        },
    );
    let pointer_fact = facts.paths.get_mut(&pointer).unwrap();
    for slot in [&mut pointer_fact.index, &mut pointer_fact.live] {
        slot.as_mut().unwrap().content =
            Some(AttemptCanonicalContentV2::Segmented(C::CurrentPointer {
                profile: source.profile.clone(),
                current: coordinate.clone(),
                previous: None,
                raw_digest: d(93),
            }));
    }
    let mut rows = vec![
        RetiredGitVersionV1 {
            key: RetiredGitVersionKeyV1 {
                path: path0,
                mode: 0o100644,
                byte_length: prefix0.byte_length,
                raw_digest: prefix0.bytes_digest.clone(),
            },
            role: R::SegmentData,
            retired_file: RetiredGitFileV1 {
                byte_length: prefix0.byte_length,
                raw_digest: prefix0.bytes_digest.clone(),
            },
            segment_prefix: Some(RetiredGitSegmentPrefixV1 {
                start: prefix0.start,
                through: prefix0.through.clone(),
            }),
        },
        RetiredGitVersionV1 {
            key: RetiredGitVersionKeyV1 {
                path: old_base.path,
                mode: 0o100644,
                byte_length: 100,
                raw_digest: old_base.raw_digest.clone(),
            },
            role: R::OrdinaryBase,
            retired_file: RetiredGitFileV1 {
                byte_length: 100,
                raw_digest: old_base.raw_digest,
            },
            segment_prefix: None,
        },
        RetiredGitVersionV1 {
            key: RetiredGitVersionKeyV1 {
                path: retired.clone(),
                mode: 0o100644,
                byte_length: 100,
                raw_digest: d(98),
            },
            role: R::Artifact,
            retired_file: RetiredGitFileV1 {
                byte_length: 100,
                raw_digest: d(98),
            },
            segment_prefix: None,
        },
    ];
    rows.sort_by(|left, right| left.key.cmp(&right.key));
    let retirement = AttemptCanonicalRetirementStageV2 {
        membership: true,
        coordinate,
        source: prefix0.through.clone(),
        history_before: prefix0.through,
        history_start: keelume_model::CanonicalSegmentPositionV1 {
            ordinal: 1,
            byte_boundary: 0,
        },
        plan: keelume_model::canonical::ContentRefV1::new(d(91), 100).unwrap(),
        retired_versions: Some(keelume_model::canonical::ContentRefV1::new(d(92), 100).unwrap()),
        retired_version_rows: rows,
    };
    // Synthetic typed observations exercise policy only, never real Git membership.
    let versions = std::array::from_fn(|stage| {
        facts
            .paths
            .iter()
            .filter_map(|(path, fact)| {
                let value = [&fact.base, &fact.head, &fact.index, &fact.live][stage].as_ref()?;
                let AttemptCanonicalContentV2::Segmented(content) = value.content.as_ref()? else {
                    return None;
                };
                let (byte_length, raw_digest) = match content {
                    C::SegmentPrefix { prefix } => {
                        (prefix.byte_length, prefix.bytes_digest.clone())
                    }
                    C::SegmentSeal { seal } => (100, seal.raw_digest.clone()),
                    C::SegmentHead { head } => (100, head.raw_digest.clone()),
                    C::ImmutableArtifact { raw_digest } | C::CurrentPointer { raw_digest, .. } => {
                        (100, raw_digest.clone())
                    }
                    C::CurrentBase { coordinate, .. } => (100, coordinate.raw_digest.clone()),
                };
                Some(RetiredGitVersionKeyV1 {
                    path: path.clone(),
                    mode: value.mode,
                    byte_length,
                    raw_digest,
                })
            })
            .collect()
    });
    let facts = attach_current_retirement_facts_v2(
        facts,
        binding.project_id.clone(),
        [vec![], vec![], vec![retirement.clone()], vec![retirement]],
        versions,
    )
    .unwrap();
    (binding, facts, retired)
}

#[test]
fn retirement_projection_requires_each_absent_stage_exact_key_and_complete_retained_suffix() {
    use super::workspace::*;
    let (binding, facts, retired) = retirement_canonical_fixture();
    assert!(
        validate_saved_generation_baseline(facts.source.generation_id(), &binding, &facts).is_ok()
    );
    let mut split = binding.clone();
    split.implementation_root = OpaqueLocator::new("/implementation").unwrap();
    assert!(
        validate_saved_generation_baseline(facts.source.generation_id(), &split, &facts).is_ok()
    );
    let mut foreign_project = split.clone();
    foreign_project.project_id = ProjectId::new("OTHER").unwrap();
    assert!(
        validate_saved_generation_baseline(facts.source.generation_id(), &foreign_project, &facts)
            .is_err()
    );
    let stages = capture_canonical_stages(&facts, std::slice::from_ref(&retired)).unwrap();
    let proof = AttemptCanonicalProjectionV1 {
        version: keelume_model::CanonicalProjectionV1::VerifiedAuthorityV1,
        source: facts.source.clone(),
        base_commit: facts.base_commit.clone(),
        head_commit: facts.head_commit.clone(),
        raw_changed_paths: vec![retired.clone()],
        excluded: [(retired.clone(), facts.paths[&retired].clone())]
            .into_iter()
            .collect(),
        segmented_stages: Some(stages),
    };
    assert_eq!(
        proof.exclusion_reason(&retired),
        Some(AttemptCanonicalDispositionV1::RetiredVersion)
    );
    assert!(proof.validate(&facts.base_commit, &facts.head_commit, &[]));
    let mut with_identity = proof.clone();
    let row = with_identity.excluded.get_mut(&retired).unwrap();
    for version in [&mut row.base, &mut row.head].into_iter().flatten() {
        version.immutable_delivery = version.bytes.clone();
    }
    assert!(with_identity.validate(&facts.base_commit, &facts.head_commit, &[]));
    // Delivery equality cannot supply the last present stage's membership to D.
    let mut last_present_unqualified = with_identity.clone();
    last_present_unqualified
        .excluded
        .get_mut(&retired)
        .unwrap()
        .head
        .as_mut()
        .unwrap()
        .content = None;
    assert_eq!(
        last_present_unqualified.exclusion_reason(&retired),
        Some(AttemptCanonicalDispositionV1::Deleted)
    );
    assert!(!last_present_unqualified.validate(&facts.base_commit, &facts.head_commit, &[]));
    let id = AttemptId::new("A-RETIREMENT-DELIVERY-NEGATIVE").unwrap();
    assert!(
        wire::decode_canonical_projection(
            serde_json::to_value(&last_present_unqualified).unwrap(),
            &id
        )
        .is_err()
    );
    // Exact D rows and raw keys without any actual origin remain insufficient.
    let mut d_only = with_identity;
    let row = d_only.excluded.get_mut(&retired).unwrap();
    row.base.as_mut().unwrap().content = None;
    row.head.as_mut().unwrap().content = None;
    assert_eq!(
        d_only.exclusion_reason(&retired),
        Some(AttemptCanonicalDispositionV1::UnverifiedContent)
    );
    assert!(!d_only.validate(&facts.base_commit, &facts.head_commit, &[]));
    assert!(
        wire::decode_canonical_projection(serde_json::to_value(&d_only).unwrap(), &id).is_err()
    );
    for absent in [2, 3] {
        let mut bad = proof.clone();
        bad.segmented_stages.as_mut().unwrap()[absent]
            .retirements
            .as_mut()
            .unwrap()[0]
            .retired_version_rows
            .retain(|row| row.key.path != retired);
        assert!(!bad.validate(&facts.base_commit, &facts.head_commit, &[]));
    }
    for mutation in 0..4 {
        let mut bad = proof.clone();
        let path = bad.excluded.get_mut(&retired).unwrap();
        match mutation {
            0 => path.head.as_mut().unwrap().mode = 0o120000,
            1 => path.head.as_mut().unwrap().content = None,
            2 => {
                path.head
                    .as_mut()
                    .unwrap()
                    .bytes
                    .as_mut()
                    .unwrap()
                    .byte_length += 1
            }
            _ => path.head.as_mut().unwrap().bytes = None,
        }
        assert!(!bad.validate(&facts.base_commit, &facts.head_commit, &[]));
    }
    let mut hole = facts.clone();
    hole.paths
        .get_mut(&RepoRelativePath::new(".keelume/segments-v1/00000000000000000001.jsonl").unwrap())
        .unwrap()
        .index = None;
    assert!(capture_canonical_stages(&hole, &[]).is_none());
    let mut legacy = facts.paths[&retired].clone();
    for slot in [&mut legacy.base, &mut legacy.head] {
        slot.as_mut().unwrap().bytes = None;
    }
    let mut source = facts.source.physical().unwrap().clone();
    source.source_format = 1;
    assert_eq!(
        classify_canonical_path(
            &AttemptCanonicalSourceV2::Segmented(source),
            &binding,
            &retired,
            Some(&legacy)
        ),
        AttemptCanonicalDispositionV1::Deleted
    );
}

#[test]
fn retirement_projection_keeps_raw_renames_and_requires_each_paths_own_transition() {
    use super::workspace::*;
    let (_, mut facts, retired) = retirement_canonical_fixture();
    facts.paths.get_mut(&retired).unwrap().renamed = true;
    let created = RepoRelativePath::new(".keelume/work_packages/created.md").unwrap();
    let mut member = facts.paths[&retired].head.clone().unwrap();
    member.immutable_delivery = member.bytes.clone();
    facts.paths.insert(
        created.clone(),
        AttemptCanonicalPathFactsV1 {
            base: None,
            head: Some(member.clone()),
            index: Some(member.clone()),
            live: Some(member),
            renamed: true,
        },
    );
    // Each proof contains only its own path. Neither a Git pairing nor the
    // other path's membership supplies creation or retirement authority.
    let project = |path: &RepoRelativePath| AttemptCanonicalProjectionV1 {
        version: keelume_model::CanonicalProjectionV1::VerifiedAuthorityV1,
        source: facts.source.clone(),
        base_commit: facts.base_commit.clone(),
        head_commit: facts.head_commit.clone(),
        raw_changed_paths: vec![path.clone()],
        excluded: [(path.clone(), facts.paths[path].clone())]
            .into_iter()
            .collect(),
        segmented_stages: Some(
            capture_canonical_stages(&facts, std::slice::from_ref(path)).unwrap(),
        ),
    };
    let retired_proof = project(&retired);
    let created_proof = project(&created);
    let id = AttemptId::new("A-RENAME-OBSERVATION").unwrap();
    for (path, proof, reason) in [
        (
            &retired,
            &retired_proof,
            AttemptCanonicalDispositionV1::RetiredVersion,
        ),
        (
            &created,
            &created_proof,
            AttemptCanonicalDispositionV1::ImmutableArtifact,
        ),
    ] {
        assert_eq!(proof.exclusion_reason(path), Some(reason));
        assert!(proof.validate(&facts.base_commit, &facts.head_commit, &[]));
        let value = serde_json::to_value(proof).unwrap();
        assert_eq!(value["excluded"][path.as_str()]["renamed"], true);
        assert_eq!(
            wire::decode_canonical_projection(value, &id).unwrap(),
            *proof
        );
    }
    let reject = |proof: &AttemptCanonicalProjectionV1| {
        assert!(!proof.validate(&facts.base_commit, &facts.head_commit, &[]));
        assert!(
            wire::decode_canonical_projection(serde_json::to_value(proof).unwrap(), &id).is_err()
        );
    };
    for absent in [2, 3] {
        let mut missing_d = retired_proof.clone();
        missing_d.segmented_stages.as_mut().unwrap()[absent]
            .retirements
            .as_mut()
            .unwrap()[0]
            .retired_version_rows
            .retain(|row| row.key.path != retired);
        reject(&missing_d);
    }
    // Equal bytes with a later origin must not qualify an earlier stage.
    let mut borrowed = created_proof.clone();
    borrowed
        .excluded
        .get_mut(&created)
        .unwrap()
        .head
        .as_mut()
        .unwrap()
        .content = None;
    reject(&borrowed);
    // A destination with no membership cannot borrow the retired source's
    // exact bytes or D rows, even when those observations remain in the input.
    let mut orphan = facts.clone();
    let row = orphan.paths.get_mut(&created).unwrap();
    for version in [&mut row.head, &mut row.index, &mut row.live]
        .into_iter()
        .flatten()
    {
        version.content = None;
    }
    let mut orphan_proof = created_proof.clone();
    orphan_proof
        .excluded
        .insert(created.clone(), orphan.paths[&created].clone());
    orphan_proof.segmented_stages =
        Some(capture_canonical_stages(&orphan, std::slice::from_ref(&created)).unwrap());
    reject(&orphan_proof);
    let mut wrong_bytes = created_proof.clone();
    wrong_bytes
        .excluded
        .get_mut(&created)
        .unwrap()
        .index
        .as_mut()
        .unwrap()
        .bytes
        .as_mut()
        .unwrap()
        .raw_digest = Sha256Digest::zero();
    reject(&wrong_bytes);
    let mut persistent = created_proof.clone();
    let row = persistent.excluded.get_mut(&created).unwrap();
    row.base = row.head.clone();
    reject(&persistent);

    // Supply a synthetic exact D row for the intervening absence, so
    // this refusal specifically protects against reappearance, not missing D.
    let mut reappeared = created_proof.clone();
    reappeared.excluded.get_mut(&created).unwrap().index = None;
    let mut disappearance = retired_proof.segmented_stages.as_ref().unwrap()[2]
        .retirements
        .as_ref()
        .unwrap()[0]
        .retired_version_rows
        .iter()
        .find(|row| row.key.path == retired)
        .unwrap()
        .clone();
    disappearance.key.path = created.clone();
    let rows = &mut reappeared.segmented_stages.as_mut().unwrap()[2]
        .retirements
        .as_mut()
        .unwrap()[0]
        .retired_version_rows;
    rows.push(disappearance);
    rows.sort_by(|left, right| left.key.cmp(&right.key));
    assert_eq!(
        reappeared.exclusion_reason(&created),
        Some(AttemptCanonicalDispositionV1::Renamed)
    );
    reject(&reappeared);
}

#[test]
fn retirement_projection_source2_wire_is_strict_and_preserves_compact_replay() {
    use super::workspace::*;
    let (binding, facts, retired) = retirement_canonical_fixture();
    assert_immutable_delivery_projection_contract(&binding, &facts);
    let proof = AttemptCanonicalProjectionV1 {
        version: keelume_model::CanonicalProjectionV1::VerifiedAuthorityV1,
        source: facts.source.clone(),
        base_commit: facts.base_commit.clone(),
        head_commit: facts.head_commit.clone(),
        raw_changed_paths: vec![retired.clone()],
        excluded: [(retired.clone(), facts.paths[&retired].clone())]
            .into_iter()
            .collect(),
        segmented_stages: Some(
            capture_canonical_stages(&facts, std::slice::from_ref(&retired)).unwrap(),
        ),
    };
    let id = AttemptId::new("A-RETIREMENT-WIRE").unwrap();
    let value = serde_json::to_value(&proof).unwrap();
    assert_eq!(value["source"]["source_format"], serde_json::json!(2));
    assert_eq!(value["source"]["project_id"], serde_json::json!("P"));
    assert_eq!(
        value["excluded"][retired.as_str()]["head"]["byte_length"],
        serde_json::json!(100)
    );
    assert_eq!(
        wire::decode_canonical_projection(value.clone(), &id).unwrap(),
        proof
    );
    let baseline = super::live::RecordedCanonicalFactsV1 {
        source: facts.source.clone(),
        source_revalidated: true,
        base_commit: facts.base_commit.clone(),
        head_commit: facts.head_commit.clone(),
        paths: std::collections::BTreeMap::new(),
        segmented_stages: Some(capture_canonical_stages(&facts, &[]).unwrap()),
    };
    assert_eq!(
        wire::decode_canonical_facts(serde_json::to_value(&baseline).unwrap(), &id).unwrap(),
        baseline
    );
    for mutation in 0..7 {
        let mut bad = value.clone();
        match mutation {
            0 => {
                bad["source"].as_object_mut().unwrap().remove("project_id");
            }
            1 => bad["source"]["source_format"] = serde_json::json!(1),
            2 => {
                bad["excluded"][retired.as_str()]["head"]
                    .as_object_mut()
                    .unwrap()
                    .remove("raw_digest");
            }
            3 => {
                bad["segmented_stages"][2]["retirements"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("retired_versions");
            }
            4 => {
                bad["segmented_stages"][3]["retirements"][0]["retired_versions"] =
                    serde_json::Value::Null
            }
            5 => {
                bad["segmented_stages"][2]["retirements"][0]["coordinate"]["path"] =
                    serde_json::json!(".keelume/current-v3/retirement-2-not-the-base.json")
            }
            _ => {
                bad["segmented_stages"][3]["retirements"][0]["membership"] =
                    serde_json::json!(false)
            }
        }
        assert!(
            wire::decode_canonical_projection(bad, &id).is_err(),
            "{mutation}"
        );
    }
}
