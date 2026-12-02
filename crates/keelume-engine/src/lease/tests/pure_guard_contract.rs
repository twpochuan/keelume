//! Literal wire, guard decisions and linear work without repository setup.
use crate::{CapsuleErrorCodeV1, HookContextStateV1, HookGuard, HookPathRequestV1, LeaseService};
use keelume_model::{DeclaredRef, canonicalize_json_value_v1};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

// Capsule and action digests are explicit RuntimeContextFactsV1 inputs.
// This contract derives receipt, lease and guard roots from those facts.
const RECEIPT: &[u8] = br#"{"action_context_digest":"sha256:2a9a9c6abdc1b09e299d5fcf1221dfef30e13aa08bb1644cff3f621f41c263d0","active_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","attempt_id":"A-1","attempt_record_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","attempt_state_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","generation":1,"generation_id":"sha256:1111111111111111111111111111111111111111111111111111111111111111","project_id":"CPBN","protocol":"keelume/1","receipt_root":"sha256:a46062cadf67cf720f651e1a98cb7fb334ca4b57c270bf15cded5a342c3d6c3b","schema_version":1,"state":"current"}"#;
const LEASE: &[u8] = br#"{"action_context_digest":"sha256:2a9a9c6abdc1b09e299d5fcf1221dfef30e13aa08bb1644cff3f621f41c263d0","active_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","actor":"declared/S-1","allowed_rules":[{"kind":"tree","path":"src"}],"attempt_id":"A-1","attempt_record_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","attempt_state_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","capsule_digest":"sha256:0d247ba13cb9216ee9ccbf332c150b5e99f25f3f190251736049765426d38cf6","context_generation":1,"context_receipt_root":"sha256:a46062cadf67cf720f651e1a98cb7fb334ca4b57c270bf15cded5a342c3d6c3b","expires_at_ms":2000,"generation_id":"sha256:1111111111111111111111111111111111111111111111111111111111111111","issued_at_ms":1000,"lease_root":"sha256:31e4251adb329546622a97ab8452e8f9f86918c718ea3f93d6ce0a8a87fc9c77","project_id":"CPBN","protected_rules":[{"kind":"tree","path":".keelume"},{"kind":"tree","path":".git"}],"protocol":"keelume/1","schema_version":1,"workspace_head":{"commit":"0000000000000000000000000000000000000001","kind":"detached"},"workspace_receipt_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}"#;
const ERROR: &[u8] = br#"{"code":"lease_expired","detail":"lease expired","object":{"kind":"lease","lease_root":"sha256:31e4251adb329546622a97ab8452e8f9f86918c718ea3f93d6ce0a8a87fc9c77"},"schema_version":1}"#;

#[test]
fn literal_guard_and_scale_contract() {
    let literal = LeaseService::decode_context_receipt_v1(RECEIPT).unwrap();
    assert_eq!(literal.state(), HookContextStateV1::Current);
    assert_eq!(literal.generation(), 1);
    assert_eq!(
        literal.receipt_root().as_str(),
        "sha256:a46062cadf67cf720f651e1a98cb7fb334ca4b57c270bf15cded5a342c3d6c3b"
    );
    assert_eq!(
        LeaseService::context_receipt_to_canonical_json_v1(&literal).unwrap(),
        RECEIPT
    );
    let literal_lease = LeaseService::decode_lease_v1(LEASE).unwrap();
    assert_eq!(
        literal_lease.lease_root().as_str(),
        "sha256:31e4251adb329546622a97ab8452e8f9f86918c718ea3f93d6ce0a8a87fc9c77"
    );
    assert_eq!(literal_lease.issued_at_ms(), 1_000);
    assert_eq!(literal_lease.expires_at_ms(), 2_000);
    assert_eq!(
        LeaseService::lease_to_canonical_json_v1(&literal_lease).unwrap(),
        LEASE
    );
    assert_literal_guard_contract(&literal, &literal_lease);
    assert_allowed_rule_scale(&literal);
}

fn assert_literal_guard_contract(
    receipt: &crate::HookContextReceiptV1,
    lease: &crate::ExecutionLeaseV1,
) {
    let actor = DeclaredRef::new("declared/S-1").unwrap();
    let request =
        HookPathRequestV1::for_generation(source().generation_id, actor.clone(), "src/lib.rs")
            .unwrap();
    let decision =
        HookGuard::decide_in_generation(&source(), lease, receipt, &request, 1_500).unwrap();
    assert_eq!(
        decision.decision_root().as_str(),
        "sha256:0c45b228c8d9159dbb2f63aab846b138f863dc14d5411d8fae28f8a5bb301cbe"
    );
    assert_eq!(decision.stats().actor_checks(), 1);
    assert_eq!(decision.stats().clock_checks(), 2);
    assert_eq!(decision.stats().context_checks(), 13);
    assert_eq!(decision.stats().protected_rules_visited(), 2);
    assert_eq!(decision.stats().allowed_rules_visited(), 1);
    assert_eq!(decision.stats().path_matches(), 3);
    assert_eq!(decision.stats().work_units(), 22);

    let wrong_actor = HookPathRequestV1::for_generation(
        source().generation_id,
        DeclaredRef::new("declared/S-2").unwrap(),
        "src/lib.rs",
    )
    .unwrap();
    assert_eq!(
        HookGuard::decide_in_generation(&source(), lease, receipt, &wrong_actor, 1_500)
            .unwrap_err()
            .code(),
        CapsuleErrorCodeV1::LeaseActorMismatch
    );
    assert_eq!(
        HookGuard::decide_in_generation(&source(), lease, receipt, &request, 999)
            .unwrap_err()
            .code(),
        CapsuleErrorCodeV1::LeaseNotYetValid
    );
    let expired =
        HookGuard::decide_in_generation(&source(), lease, receipt, &request, 2_000).unwrap_err();
    assert_eq!(expired.code(), CapsuleErrorCodeV1::LeaseExpired);
    assert_eq!(expired.to_canonical_json_v1().unwrap(), ERROR);

    for (path, code) in [
        (".keelume/runtime", CapsuleErrorCodeV1::ProtectedPath),
        (".git/config", CapsuleErrorCodeV1::ProtectedPath),
        ("src-old/lib.rs", CapsuleErrorCodeV1::PathOutsideScope),
        (".gitignore", CapsuleErrorCodeV1::PathOutsideScope),
        (".keelume-old/file", CapsuleErrorCodeV1::PathOutsideScope),
    ] {
        let request =
            HookPathRequestV1::for_generation(source().generation_id, actor.clone(), path).unwrap();
        assert_eq!(
            HookGuard::decide_in_generation(&source(), lease, receipt, &request, 1_500)
                .unwrap_err()
                .code(),
            code
        );
    }
    for path in ["/absolute", "../escape", "src/./file"] {
        assert_eq!(
            HookPathRequestV1::for_generation(source().generation_id, actor.clone(), path)
                .unwrap_err()
                .code(),
            CapsuleErrorCodeV1::InvalidPath
        );
    }
}

fn assert_allowed_rule_scale(receipt: &crate::HookContextReceiptV1) {
    let actor = DeclaredRef::new("declared/S-1").unwrap();
    let mut observed = Vec::new();
    for count in [10_usize, 20] {
        let lease = lease_with_allowed_rules(count);
        let request = HookPathRequestV1::for_generation(
            source().generation_id,
            actor.clone(),
            format!("scope/{:04}/file.rs", count - 1),
        )
        .unwrap();
        let decision =
            HookGuard::decide_in_generation(&source(), &lease, receipt, &request, 1_500).unwrap();
        assert_eq!(decision.stats().protected_rules_visited(), 2);
        assert_eq!(decision.stats().allowed_rules_visited(), count as u64);
        assert_eq!(decision.stats().path_matches(), count as u64 + 2);
        assert_eq!(decision.stats().work_units(), 16 + 2 * (count as u64 + 2));
        observed.push(decision.stats().work_units());
    }
    assert_eq!(observed[1] - observed[0], 20);
}

fn lease_with_allowed_rules(count: usize) -> crate::ExecutionLeaseV1 {
    let mut value: Value = serde_json::from_slice(LEASE).unwrap();
    value["allowed_rules"] = Value::Array(
        (0..count)
            .map(|index| json!({"kind":"tree","path":format!("scope/{index:04}")}))
            .collect(),
    );
    let object = value.as_object_mut().unwrap();
    object.remove("lease_root");
    object.remove("schema_version");
    object.insert(
        "algorithm".into(),
        Value::String("keelume-execution-lease-root-v1".into()),
    );
    let preimage = canonicalize_json_value_v1(&value).unwrap();
    let root = format!("sha256:{:x}", Sha256::digest(preimage));
    let object = value.as_object_mut().unwrap();
    object.remove("algorithm");
    object.insert("schema_version".into(), Value::from(1));
    object.insert("lease_root".into(), Value::String(root));
    LeaseService::decode_lease_v1(&canonicalize_json_value_v1(&value).unwrap()).unwrap()
}

fn source() -> crate::RuntimeGenerationFactsV1 {
    crate::RuntimeGenerationFactsV1 {
        project_id: keelume_model::ProjectId::new("CPBN").unwrap(),
        generation_id: keelume_model::GenerationId::new(format!("sha256:{}", "1".repeat(64)))
            .unwrap(),
    }
}

fn facts() -> (
    crate::RuntimeContextFactsV1,
    crate::RuntimeAttemptLeaseFactsV1,
    keelume_model::GitHead,
) {
    let literal = LeaseService::decode_lease_v1(LEASE).unwrap();
    let context = crate::RuntimeContextFactsV1 {
        source: source(),
        actor_reference: literal.actor().clone(),
        role: crate::ExecutionRoleV1::Implementer,
        capsule_digest: literal.capsule_digest().clone(),
        attempt_id: literal.attempt_id().clone(),
        attempt_state: keelume_model::AttemptState::InProgress,
        active_root: literal.active_root().clone(),
        attempt_state_root: Some(literal.attempt_state_root().clone()),
        attempt_record_root: Some(literal.attempt_record_root().clone()),
        workspace_receipt_root: literal.workspace_receipt_root().clone(),
        action_actor_reference: literal.actor().clone(),
        action_context_digest: literal.action_context_digest().clone(),
        actions: vec![keelume_model::AllowedAction {
            kind: keelume_model::AllowedActionKind::CheckpointAttempt,
            subject: keelume_model::ObjectRef::Attempt {
                attempt_id: literal.attempt_id().clone(),
            },
        }],
        selected_plan_current: true,
        work_package_spec_current: true,
        workspace_identity_current: true,
    };
    let owner = crate::RuntimeAttemptLeaseFactsV1 {
        source: source(),
        attempt_id: literal.attempt_id().clone(),
        state: keelume_model::AttemptState::InProgress,
        implementer_reference: literal.actor().clone(),
        record_root: literal.attempt_record_root().clone(),
        workspace_receipt_root: literal.workspace_receipt_root().clone(),
        allowed_paths: vec![keelume_model::RepoRelativePath::new("src").unwrap()],
    };
    (context, owner, literal.workspace_head().clone())
}

#[test]
fn generation_current_issue_and_existing_lease_contract() {
    let (context, owner, head) = facts();
    let revoked = LeaseService::bootstrap_revoked_for_generation(&source()).unwrap();
    assert_eq!(revoked.generation(), 1);
    assert_eq!(revoked.generation_id(), &source().generation_id);
    assert!(revoked.attempt_id().is_none());
    let current = LeaseService::current_from_facts(&revoked, &context, &owner).unwrap();
    assert_eq!(
        LeaseService::context_receipt_to_canonical_json_v1(&current).unwrap(),
        RECEIPT
    );
    let lease = LeaseService::issue_from_facts_at(
        &source(),
        &context,
        &current,
        &owner,
        &head,
        1_000,
        1_000,
    )
    .unwrap();
    assert_eq!(
        LeaseService::lease_to_canonical_json_v1(&lease).unwrap(),
        LEASE
    );
    LeaseService::validate_existing_lease_for_facts_at(
        &source(),
        &context,
        &owner,
        &current,
        &lease,
        &head,
        1_999,
    )
    .unwrap();
    assert_eq!(lease.issued_at_ms(), 1_000);
    assert_eq!(lease.expires_at_ms(), 2_000);
    assert_eq!(
        LeaseService::validate_existing_lease_for_facts_at(
            &source(),
            &context,
            &owner,
            &current,
            &lease,
            &head,
            2_000,
        )
        .unwrap_err()
        .code(),
        CapsuleErrorCodeV1::LeaseExpired,
    );
    for (time, ttl, code) in [
        (-1, 0, CapsuleErrorCodeV1::ClockError),
        (i64::MAX, 1_000, CapsuleErrorCodeV1::ClockError),
        (1_000, 0, CapsuleErrorCodeV1::InvalidLeaseTtl),
        (1_000, 300_001, CapsuleErrorCodeV1::InvalidLeaseTtl),
    ] {
        assert_eq!(
            LeaseService::issue_from_facts_at(
                &source(),
                &context,
                &current,
                &owner,
                &head,
                ttl,
                time,
            )
            .unwrap_err()
            .code(),
            code
        );
    }
    let next_revoked = LeaseService::revoke(&current).unwrap();
    assert_eq!(next_revoked.generation(), 2);
    assert_eq!(next_revoked.generation_id(), current.generation_id());
    assert_eq!(
        LeaseService::validate_existing_lease_at(
            &source(),
            &lease,
            &next_revoked,
            lease.actor(),
            1_500,
        )
        .unwrap_err()
        .code(),
        CapsuleErrorCodeV1::ContextRevoked
    );
    let next_current = LeaseService::current_from_facts(&next_revoked, &context, &owner).unwrap();
    assert_eq!(
        LeaseService::validate_existing_lease_at(
            &source(),
            &lease,
            &next_current,
            lease.actor(),
            1_500,
        )
        .unwrap_err()
        .code(),
        CapsuleErrorCodeV1::LeaseContextMismatch
    );
    assert!(LeaseService::current_from_facts(&current, &context, &owner).is_err());
    assert!(LeaseService::revoke(&next_revoked).is_err());
    assert!(LeaseService::bootstrap_revoked(source().project_id).is_err());
    let native = keelume_model::ActorRef {
        session_id: keelume_model::ActorId::new("S-1").unwrap(),
        agent_id: None,
    };
    assert!(HookPathRequestV1::new(native, "src/lib.rs").is_err());
    let request = HookPathRequestV1::for_generation(
        source().generation_id,
        lease.actor().clone(),
        "src/lib.rs",
    )
    .unwrap();
    assert!(HookGuard::decide(&lease, &current, &request, 1_500).is_err());
}

#[test]
fn runtime_facts_preserve_owner_and_currentness_comparisons() {
    let (context, owner, head) = facts();
    let revoked = LeaseService::bootstrap_revoked_for_generation(&source()).unwrap();
    let current = LeaseService::current_from_facts(&revoked, &context, &owner).unwrap();
    for mutation in 0..12 {
        let mut c = context.clone();
        let mut o = owner.clone();
        match mutation {
            0 => c.source.generation_id = foreign_generation(),
            1 => o.source.generation_id = foreign_generation(),
            2 => o.implementer_reference = DeclaredRef::new("declared/other").unwrap(),
            3 => c.action_actor_reference = DeclaredRef::new("declared/other").unwrap(),
            4 => c.role = crate::ExecutionRoleV1::Reviewer,
            5 => c.attempt_state = keelume_model::AttemptState::Aborted,
            6 => o.state = keelume_model::AttemptState::ChangesRequested,
            7 => c.attempt_record_root = None,
            8 => c.selected_plan_current = false,
            9 => c.work_package_spec_current = false,
            10 => c.workspace_identity_current = false,
            11 => {
                c.actions[0].subject = keelume_model::ObjectRef::Attempt {
                    attempt_id: keelume_model::AttemptId::new("OTHER").unwrap(),
                }
            }
            _ => unreachable!(),
        }
        assert!(
            LeaseService::current_from_facts(&revoked, &c, &o).is_err(),
            "{mutation}"
        );
        assert!(
            LeaseService::issue_from_facts_at(&source(), &c, &current, &o, &head, 1_000, 1_000,)
                .is_err(),
            "{mutation}"
        );
    }
    for mutation in 0..4 {
        let mut o = owner.clone();
        match mutation {
            0 => o.attempt_id = keelume_model::AttemptId::new("OTHER").unwrap(),
            1 => {
                o.record_root =
                    keelume_model::Sha256Digest::new(format!("sha256:{}", "9".repeat(64))).unwrap()
            }
            2 => {
                o.workspace_receipt_root =
                    keelume_model::Sha256Digest::new(format!("sha256:{}", "8".repeat(64))).unwrap()
            }
            3 => o.source.project_id = keelume_model::ProjectId::new("OTHER").unwrap(),
            _ => unreachable!(),
        }
        assert!(
            LeaseService::issue_from_facts_at(
                &source(),
                &context,
                &current,
                &o,
                &head,
                1_000,
                1_000,
            )
            .is_err()
        );
    }
    let lease = LeaseService::decode_lease_v1(LEASE).unwrap();
    let mut changed_scope = owner.clone();
    changed_scope
        .allowed_paths
        .push(keelume_model::RepoRelativePath::new("extra").unwrap());
    assert!(
        LeaseService::validate_existing_lease_for_facts_at(
            &source(),
            &context,
            &changed_scope,
            &current,
            &lease,
            &head,
            1_500,
        )
        .is_err()
    );
}

fn foreign_generation() -> keelume_model::GenerationId {
    keelume_model::GenerationId::new(format!("sha256:{}", "2".repeat(64))).unwrap()
}

// These are pure policy observations, not proof of a legal Attempt successor.
// Attempt must qualify the changed binding before Application supplies them.
#[test]
fn automatic_republication_uses_current_facts_without_renewing_lifetime() {
    let previous_context = LeaseService::decode_context_receipt_v1(RECEIPT).unwrap();
    let previous_lease = LeaseService::decode_lease_v1(LEASE).unwrap();
    let (mut context, mut owner, _) = facts();
    let digest = |digit: char| {
        keelume_model::Sha256Digest::new(format!("sha256:{}", digit.to_string().repeat(64)))
            .unwrap()
    };
    context.active_root = digest('3');
    context.attempt_state_root = Some(digest('4'));
    context.attempt_record_root = Some(digest('5'));
    context.workspace_receipt_root = digest('6');
    context.capsule_digest = digest('7');
    context.action_context_digest = digest('8');
    owner.record_root = context.attempt_record_root.clone().unwrap();
    owner.workspace_receipt_root = context.workspace_receipt_root.clone();
    owner
        .allowed_paths
        .push(keelume_model::RepoRelativePath::new("extra").unwrap());
    let head = keelume_model::GitHead::Detached {
        commit: keelume_model::GitCommitId::new("0000000000000000000000000000000000000002")
            .unwrap(),
    };
    let revoked = LeaseService::revoke(&previous_context).unwrap();
    let current = LeaseService::current_from_facts(&revoked, &context, &owner).unwrap();
    let lease = LeaseService::preserve_for_facts_at(
        &source(),
        &context,
        &current,
        &owner,
        &head,
        (&previous_context, &previous_lease),
        1_999,
    )
    .unwrap();
    assert_eq!(lease.issued_at_ms(), 1_000);
    assert_eq!(lease.expires_at_ms(), 2_000);
    assert_eq!(lease.context_generation(), 2);
    assert_eq!(lease.context_receipt_root(), current.receipt_root());
    assert_eq!(lease.workspace_head(), &head);
    assert_eq!(
        lease.workspace_receipt_root(),
        &context.workspace_receipt_root
    );
    assert_eq!(lease.attempt_record_root(), &owner.record_root);
    assert_ne!(lease.lease_root(), previous_lease.lease_root());
    LeaseService::validate_existing_lease_for_facts_at(
        &source(),
        &context,
        &owner,
        &current,
        &lease,
        &head,
        1_999,
    )
    .unwrap();
    let path = HookPathRequestV1::for_generation(
        source().generation_id,
        context.actor_reference.clone(),
        "extra/file.rs",
    )
    .unwrap();
    HookGuard::decide_in_generation(&source(), &lease, &current, &path, 1_999).unwrap();
    assert_eq!(
        HookGuard::decide_in_generation(&source(), &lease, &current, &path, 2_000)
            .unwrap_err()
            .code(),
        CapsuleErrorCodeV1::LeaseExpired,
    );
}

#[test]
fn automatic_republication_cannot_recover_invalid_old_or_new_authority() {
    let previous_context = LeaseService::decode_context_receipt_v1(RECEIPT).unwrap();
    let previous_lease = LeaseService::decode_lease_v1(LEASE).unwrap();
    let (context, owner, head) = facts();
    let revoked = LeaseService::revoke(&previous_context).unwrap();
    let current = LeaseService::current_from_facts(&revoked, &context, &owner).unwrap();
    for (time, expected) in [
        (999, CapsuleErrorCodeV1::LeaseNotYetValid),
        (2_000, CapsuleErrorCodeV1::LeaseExpired),
    ] {
        assert_eq!(
            LeaseService::preserve_for_facts_at(
                &source(),
                &context,
                &current,
                &owner,
                &head,
                (&previous_context, &previous_lease),
                time,
            )
            .unwrap_err()
            .code(),
            expected
        );
    }
    for old_context in [&revoked, &current] {
        assert!(
            LeaseService::preserve_for_facts_at(
                &source(),
                &context,
                &current,
                &owner,
                &head,
                (old_context, &previous_lease),
                1_500,
            )
            .is_err(),
            "the old pair must actually match"
        );
    }
    for mutation in 0..8 {
        let mut c = context.clone();
        let mut o = owner.clone();
        let mut s = source();
        match mutation {
            0 => {
                c.actor_reference = DeclaredRef::new("declared/other").unwrap();
                c.action_actor_reference = c.actor_reference.clone();
                o.implementer_reference = c.actor_reference.clone();
            }
            1 => {
                c.attempt_id = keelume_model::AttemptId::new("OTHER").unwrap();
                c.actions[0].subject = keelume_model::ObjectRef::Attempt {
                    attempt_id: c.attempt_id.clone(),
                };
                o.attempt_id = c.attempt_id.clone();
            }
            2 => {
                s.generation_id = foreign_generation();
                c.source = s.clone();
                o.source = s.clone();
            }
            3 => c.work_package_spec_current = false,
            4 => c.selected_plan_current = false,
            5 => c.workspace_identity_current = false,
            6 => o.state = keelume_model::AttemptState::Aborted,
            7 => c.attempt_record_root = None,
            _ => unreachable!(),
        }
        // The first three pairs are independently issuable, but cannot inherit
        // another actor/Attempt/generation's remaining time. Other mutations
        // retain the receipt to test fresh owner/currentness checks directly.
        let candidate_context = if mutation <= 2 {
            let r = LeaseService::bootstrap_revoked_for_generation(&s).unwrap();
            LeaseService::current_from_facts(&r, &c, &o).unwrap()
        } else {
            current.clone()
        };
        assert!(
            LeaseService::preserve_for_facts_at(
                &s,
                &c,
                &candidate_context,
                &o,
                &head,
                (&previous_context, &previous_lease),
                1_500,
            )
            .is_err(),
            "mutation {mutation}"
        );
    }
}

#[test]
fn runtime_wire_and_guard_reject_cross_generation_or_retired_input() {
    let current = LeaseService::decode_context_receipt_v1(RECEIPT).unwrap();
    let lease = LeaseService::decode_lease_v1(LEASE).unwrap();
    let mut foreign = source();
    foreign.generation_id = foreign_generation();
    let request = HookPathRequestV1::for_generation(
        source().generation_id,
        lease.actor().clone(),
        "src/lib.rs",
    )
    .unwrap();
    assert!(HookGuard::decide_in_generation(&foreign, &lease, &current, &request, 1_500).is_err());
    let foreign_request = HookPathRequestV1::for_generation(
        foreign_generation(),
        lease.actor().clone(),
        "src/lib.rs",
    )
    .unwrap();
    assert!(
        HookGuard::decide_in_generation(&source(), &lease, &current, &foreign_request, 1_500)
            .is_err()
    );
    let (mut c, mut o, head) = facts();
    c.source = foreign.clone();
    o.source = foreign.clone();
    let foreign_revoked = LeaseService::bootstrap_revoked_for_generation(&foreign).unwrap();
    let foreign_context = LeaseService::current_from_facts(&foreign_revoked, &c, &o).unwrap();
    let foreign_lease =
        LeaseService::issue_from_facts_at(&foreign, &c, &foreign_context, &o, &head, 1_000, 1_000)
            .unwrap();
    assert_eq!(foreign_context.generation(), current.generation());
    assert_ne!(foreign_context.receipt_root(), current.receipt_root());
    assert_ne!(foreign_lease.lease_root(), lease.lease_root());
    // Entire self-consistent foreign trio still fails the independently supplied source.
    assert!(
        HookGuard::decide_in_generation(
            &source(),
            &foreign_lease,
            &foreign_context,
            &foreign_request,
            1_500,
        )
        .is_err()
    );
    for field in ["generation_id", "protocol"] {
        for bytes in [RECEIPT, LEASE] {
            let mut value: Value = serde_json::from_slice(bytes).unwrap();
            value.as_object_mut().unwrap().remove(field);
            let encoded = serde_json::to_vec(&value).unwrap();
            assert!(if bytes == RECEIPT {
                LeaseService::decode_context_receipt_v1(&encoded).is_err()
            } else {
                LeaseService::decode_lease_v1(&encoded).is_err()
            });
        }
    }
    let raw = std::str::from_utf8(LEASE).unwrap();
    for changed in [
        raw.replacen(
            "\"protocol\":\"keelume/1\"",
            "\"protocol\":\"keelume-ng/2\"",
            1,
        ),
        raw.replacen(
            "\"actor\":\"declared/S-1\"",
            "\"actor\":{\"session_id\":\"S-1\",\"agent_id\":null}",
            1,
        ),
        raw.replacen(
            "\"kind\":\"tree\"",
            "\"kind\":\"tree\",\"kind\":\"tree\"",
            1,
        ),
        raw.replacen(
            "\"protocol\":\"keelume/1\"",
            "\"protocol\":\"keelume/1\",\"protocol\":\"keelume/1\"",
            1,
        ),
        raw.replacen(
            "\"actor\":\"declared/S-1\"",
            "\"actor\":\"declared/S-1\",\"source\":null",
            1,
        ),
    ] {
        assert!(LeaseService::decode_lease_v1(changed.as_bytes()).is_err());
    }
    let raw = std::str::from_utf8(RECEIPT).unwrap();
    assert!(
        LeaseService::decode_context_receipt_v1(
            raw.replacen("\"generation\":1", "\"generation\":1,\"generation\":1", 1)
                .as_bytes()
        )
        .is_err()
    );
}

fn resign_runtime_wire(mut value: Value, field: &str, algorithm: &str) -> Vec<u8> {
    let mut preimage = value.clone();
    let object = preimage.as_object_mut().unwrap();
    object.remove("schema_version");
    object.remove(field);
    object.insert("algorithm".into(), Value::String(algorithm.into()));
    let root = format!(
        "sha256:{:x}",
        Sha256::digest(canonicalize_json_value_v1(&preimage).unwrap())
    );
    value[field] = Value::String(root);
    canonicalize_json_value_v1(&value).unwrap()
}

#[test]
fn runtime_wire_preserves_shape_ttl_and_protected_rule_checks() {
    for mutation in 0..8 {
        let mut value: Value = serde_json::from_slice(LEASE).unwrap();
        match mutation {
            0 => {
                value["protected_rules"] =
                    json!([{"kind":"tree","path":".git"},{"kind":"tree","path":".keelume"}])
            }
            1 => {
                value["allowed_rules"] =
                    json!([{"kind":"tree","path":"src"},{"kind":"tree","path":"src"}])
            }
            2 => value["allowed_rules"] = json!([{"kind":"exact","path":"src"}]),
            3 => value["issued_at_ms"] = json!(-1),
            4 => value["expires_at_ms"] = value["issued_at_ms"].clone(),
            5 => value["expires_at_ms"] = json!(301001),
            6 => value["context_generation"] = json!(0),
            7 => value["schema_version"] = json!(2),
            _ => unreachable!(),
        }
        let bytes = resign_runtime_wire(value, "lease_root", "keelume-execution-lease-root-v1");
        assert_eq!(
            LeaseService::decode_lease_v1(&bytes).unwrap_err().code(),
            CapsuleErrorCodeV1::CorruptLease
        );
    }
    for mutation in 0..5 {
        let mut value: Value = serde_json::from_slice(RECEIPT).unwrap();
        match mutation {
            0 => value["attempt_id"] = Value::Null,
            1 => value["state"] = json!("revoked"),
            2 => value["generation"] = json!(0),
            3 => {
                value.as_object_mut().unwrap().remove("attempt_id");
            }
            4 => value["unknown"] = json!(true),
            _ => unreachable!(),
        }
        let bytes = resign_runtime_wire(
            value,
            "receipt_root",
            "keelume-hook-context-receipt-root-v1",
        );
        assert!(LeaseService::decode_context_receipt_v1(&bytes).is_err());
    }
    let mut maximum: Value = serde_json::from_slice(RECEIPT).unwrap();
    maximum["generation"] = json!(u64::MAX);
    let bytes = resign_runtime_wire(
        maximum,
        "receipt_root",
        "keelume-hook-context-receipt-root-v1",
    );
    let maximum = LeaseService::decode_context_receipt_v1(&bytes).unwrap();
    assert_eq!(
        LeaseService::revoke(&maximum).unwrap_err().code(),
        CapsuleErrorCodeV1::ContextTransitionInvalid
    );
}
