//! Literal policy partitions, not a substitute for a publicly approved Attempt.
use super::*;
use keelume_model::candidate_save::{SaveIndexEntryV1, SaveObjectFormatV1, SaveTreeEntryV1};

fn digest(n: u8) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{}", format!("{n:02x}").repeat(32))).unwrap()
}
fn entry(n: u8) -> Option<SaveTreeEntryV1> {
    (n != 0).then(|| SaveTreeEntryV1 {
        mode: 0o100644,
        object_id: vec![n; 20],
    })
}
fn projection(n: u8) -> SaveIndexProjectionV1 {
    SaveIndexProjectionV1 {
        object_format: SaveObjectFormatV1::Sha1,
        entries: entry(n)
            .into_iter()
            .map(|e| SaveIndexEntryV1 {
                path: b"file".to_vec(),
                stage: 0,
                mode: e.mode,
                object_id: e.object_id,
                assume_valid: false,
                skip_worktree: false,
                intent_to_add: false,
            })
            .collect(),
        resolve_undo: vec![],
    }
}
fn proposal() -> SaveBindingProposalV2 {
    let mut p = SaveBindingProposalV2 {
        schema_version: 2,
        project_id: ProjectId::new("P").unwrap(),
        generation_id: GenerationId::new(digest(30).as_str()).unwrap(),
        work_package_id: WorkPackageId::new("T").unwrap(),
        attempt_id: AttemptId::new("A").unwrap(),
        actor_reference: DeclaredRef::new("agent/alice").unwrap(),
        authority_cut: AttemptCurrentCutV1 {
            sequence: 7,
            event_digest: digest(1),
            planning_root: digest(2),
            work_package_root: digest(3),
            attempt_root: digest(4),
            finding_root: digest(5),
        },
        original_attempt_record_root: digest(6),
        old_binding_root: digest(7),
        old_approved_ref: WorkPackageSpecRef::from_json_v1(
            br#"{"work_package_id":"T","revision":3}"#,
        )
        .unwrap(),
        new_approved_ref: WorkPackageSpecRef::from_json_v1(
            br#"{"work_package_id":"T","revision":6}"#,
        )
        .unwrap(),
        basis: SaveSuccessorBasisV1::MechanicalScopeOnly,
        successor_root: digest(8),
        root: digest(0),
    };
    p.root = rooted(&p, "root", "keelume.attempt.save-binding-proposal.v2").unwrap();
    p
}
fn authorization(
    p: &SaveBindingProposalV2,
    epoch: keelume_model::OperationEpoch,
    operation: Sha256Digest,
) -> SaveAuthorizationV1 {
    SaveAuthorizationV1::from_value(&json!({"schema_version":1,
        "source_kind":"declared_human_authorization","original_text":"Save the observed old-scope work only.",
        "source_locator":"local:test-authorization","issuer_reference":"human/alice",
        "beneficiary_reference":p.actor_reference,"subject":p.subject(epoch, operation),
        "permission":"save_observed_old_scope_only", "restrictions":{"original_text":"No edits, new scope, Continue or lease.",
            "scope":"old_binding_only","content":"observed_worktree_only","authority":"save_only"},
        "valid_from_ms":10,"expires_at_ms":20})).unwrap()
}

#[test]
fn save_h_i_w_literal_partitions_keep_staging_modes_and_flags() {
    // 0 denotes observed absence. These outcomes come from the declared H/I/W
    // support table, independently of the implementation's branching order.
    for (h, i, w, accepted) in [
        (1, 1, 2, true),
        (1, 2, 2, true),
        (0, 0, 2, true),
        (1, 1, 0, true),
        (1, 0, 0, true),
        (1, 2, 3, false),
        (1, 2, 1, false),
        (0, 2, 3, false),
        (1, 1, 1, false),
    ] {
        let row = SavePathReferenceV1 {
            path: RepoRelativePath::new("file").unwrap(),
            head: entry(h),
            index: entry(i),
            worktree: entry(w),
            attributes: vec![],
        };
        let result = select_saved_paths(&[row], &projection(i));
        assert_eq!(result.is_ok(), accepted, "H={h}, I={i}, W={w}");
        if accepted {
            assert_eq!(result.unwrap()[0].after, entry(w));
        }
    }
    let mut row = SavePathReferenceV1 {
        path: RepoRelativePath::new("file").unwrap(),
        head: entry(1),
        index: entry(1),
        worktree: entry(1),
        attributes: vec![],
    };
    row.worktree.as_mut().unwrap().mode = 0o100755;
    assert!(select_saved_paths(&[row.clone()], &projection(1)).is_ok());
    for flag in 0..3 {
        let mut p = projection(1);
        let e = &mut p.entries[0];
        match flag {
            0 => e.assume_valid = true,
            1 => e.skip_worktree = true,
            _ => e.intent_to_add = true,
        };
        assert!(select_saved_paths(&[row.clone()], &p).is_err());
    }
    let mut p = projection(1);
    p.entries[0].stage = 2;
    assert!(select_saved_paths(&[row], &p).is_err());
}

#[test]
fn save_authorization_time_subject_and_known_prohibition_are_independent_of_operation_retry() {
    let p = proposal();
    let op = digest(9);
    let epoch = keelume_model::OperationEpoch::new(1).unwrap();
    let auth = authorization(&p, epoch, op.clone());
    assert!(auth.check(&p, epoch, &op, 9, &[]).is_err());
    assert!(auth.check(&p, epoch, &op, 10, &[]).is_ok());
    assert!(auth.check(&p, epoch, &op, 19, &[]).is_ok());
    assert!(auth.check(&p, epoch, &op, 20, &[]).is_err());
    assert!(auth.check(&p, epoch, &digest(10), 11, &[]).is_err());
    assert!(
        auth.check(
            &p,
            keelume_model::OperationEpoch::new(2).unwrap(),
            &op,
            11,
            &[]
        )
        .is_err()
    );
    let prohibition=SaveProhibitionV1::from_value(&json!({
        "issuer_reference":"human/alice","authorization_source_locator":"local:test-authorization",
        "generation_id":p.generation_id,"project_id":"P","attempt_id":"A","old_binding_root":p.old_binding_root,
        "original_text":"Stop saving this work.","source_locator":"local:test-prohibition"})).unwrap();
    assert!(
        auth.check(&p, epoch, &op, 11, &[prohibition.clone()])
            .is_err()
    );
    let other = digest(10);
    let switched = authorization(&p, epoch, other.clone());
    assert!(
        switched
            .check(&p, epoch, &other, 11, &[prohibition])
            .is_err()
    );
    let mut bad = json!(auth);
    bad["restrictions"]["authority"] = json!("save_and_continue");
    assert!(SaveAuthorizationV1::from_value(&bad).is_err());
    let mut bad = json!(auth);
    bad["expires_at_ms"] = Value::Null;
    assert!(SaveAuthorizationV1::from_value(&bad).is_err());
}

#[test]
fn save_recovery_distinguishes_visibility_from_durability_and_preserves_unknown_locks() {
    let expected = SaveExpectedStateV1::from_facts(
        b"ref: refs/heads/main\n".to_vec(),
        "refs/heads/main".into(),
        vec![3; 20],
        vec![4; 20],
        &projection(1),
        &projection(2),
    )
    .unwrap();
    let observed = |branch, index| SaveEffectObservationV1 {
        raw_head: b"ref: refs/heads/main\n".to_vec(),
        symbolic_target: "refs/heads/main".into(),
        branch_oid: vec![branch; 20],
        index: projection(index),
        index_lock: None,
        head_lock: None,
        branch_lock: None,
        head_reflog: None,
        branch_reflog: None,
    };
    use SaveRecoveryStateV1::*;
    let c = vec![4; 20];
    for (pin, b, i, result) in [
        (None, 3, 1, Some(NoPinBefore)),
        (Some(c.as_slice()), 3, 1, Some(PinBefore)),
        (Some(c.as_slice()), 3, 2, Some(IndexInstalled)),
        (Some(c.as_slice()), 4, 2, Some(GitCompleteNeedsSync)),
        (None, 3, 2, None),
        (Some(c.as_slice()), 4, 1, None),
        (Some(c.as_slice()), 3, 5, None),
        (Some(c.as_slice()), 5, 2, None),
    ] {
        assert_eq!(
            expected.classify(pin, &observed(b, i)).ok(),
            result,
            "B={b},I={i}"
        );
    }
    assert_eq!(
        expected
            .classify(Some(&[8; 20]), &observed(3, 1))
            .unwrap_err()
            .code,
        Code::OperationConflict
    );
    let mut locked = observed(4, 2);
    locked.index_lock = Some(vec![]);
    assert!(expected.classify(Some(&c), &locked).is_err());
    let mut switched = observed(4, 2);
    switched.symbolic_target = "refs/heads/other".into();
    assert!(expected.classify(Some(&c), &switched).is_err());
    // Fully staged before-image: P_before=P_after is one legitimate value.
    let same = SaveExpectedStateV1::from_facts(
        b"ref: refs/heads/main\n".to_vec(),
        "refs/heads/main".into(),
        vec![3; 20],
        c.clone(),
        &projection(2),
        &projection(2),
    )
    .unwrap();
    assert_eq!(same.classify(Some(&c), &observed(3, 2)).unwrap(), PinBefore);
    assert_eq!(
        same.classify(Some(&c), &observed(4, 2)).unwrap(),
        GitCompleteNeedsSync
    );
}
