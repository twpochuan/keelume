use keelume_model::path::PathRule;
use keelume_model::{
    ActorRef, DeclaredRef, GenerationId, ModelSchemaVersion, NG_PROTOCOL, RepoRelativePath,
    Sha256Digest,
};
use serde::Serialize;

use crate::{CapsuleErrorCodeV1, CapsuleErrorV1, ExecutionObjectKeyV1};

use super::{
    ExecutionLeaseV1, HookContextReceiptV1, LeaseService, RuntimeGenerationFactsV1, roots,
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HookPathRequestV1 {
    schema_version: ModelSchemaVersion,
    protocol: &'static str,
    generation_id: GenerationId,
    actor: DeclaredRef,
    path: RepoRelativePath,
}

impl HookPathRequestV1 {
    /// NG-007 not_yet_migrated: native actors cannot make a new-generation request.
    pub fn new(_actor: ActorRef, _path: impl Into<String>) -> Result<Self, CapsuleErrorV1> {
        Err(CapsuleErrorV1::local(
            CapsuleErrorCodeV1::LeaseNotIssuable,
            None,
        ))
    }

    pub fn for_generation(
        generation_id: GenerationId,
        actor: DeclaredRef,
        path: impl Into<String>,
    ) -> Result<Self, CapsuleErrorV1> {
        let path = RepoRelativePath::new(path.into()).map_err(|_| {
            CapsuleErrorV1::local(
                CapsuleErrorCodeV1::InvalidPath,
                Some(ExecutionObjectKeyV1::Path { path: None }),
            )
        })?;
        Ok(Self {
            schema_version: ModelSchemaVersion::V1,
            protocol: NG_PROTOCOL,
            generation_id,
            actor,
            path,
        })
    }

    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }

    pub fn actor(&self) -> &DeclaredRef {
        &self.actor
    }

    pub fn path(&self) -> &RepoRelativePath {
        &self.path
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct HookDecisionStatsV1 {
    actor_checks: u64,
    clock_checks: u64,
    context_checks: u64,
    protected_rules_visited: u64,
    allowed_rules_visited: u64,
    path_matches: u64,
    work_units: u64,
}

macro_rules! stat_getter {
    ($name:ident) => {
        pub const fn $name(&self) -> u64 {
            self.$name
        }
    };
}

impl HookDecisionStatsV1 {
    stat_getter!(actor_checks);
    stat_getter!(clock_checks);
    stat_getter!(context_checks);
    stat_getter!(protected_rules_visited);
    stat_getter!(allowed_rules_visited);
    stat_getter!(path_matches);
    stat_getter!(work_units);

    fn finish(&mut self) -> Result<(), CapsuleErrorV1> {
        self.work_units = [
            self.actor_checks,
            self.clock_checks,
            self.context_checks,
            self.protected_rules_visited,
            self.allowed_rules_visited,
            self.path_matches,
        ]
        .into_iter()
        .try_fold(0_u64, |sum, value| sum.checked_add(value))
        .ok_or_else(|| CapsuleErrorV1::local(CapsuleErrorCodeV1::UpstreamAuthority, None))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HookDecisionV1 {
    schema_version: ModelSchemaVersion,
    protocol: &'static str,
    generation_id: GenerationId,
    lease_root: Sha256Digest,
    context_receipt_root: Sha256Digest,
    action_context_digest: Sha256Digest,
    path: RepoRelativePath,
    stats: HookDecisionStatsV1,
    decision_root: Sha256Digest,
}

impl HookDecisionV1 {
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }

    pub fn lease_root(&self) -> &Sha256Digest {
        &self.lease_root
    }

    pub fn context_receipt_root(&self) -> &Sha256Digest {
        &self.context_receipt_root
    }

    pub fn action_context_digest(&self) -> &Sha256Digest {
        &self.action_context_digest
    }

    pub fn path(&self) -> &RepoRelativePath {
        &self.path
    }

    pub fn stats(&self) -> &HookDecisionStatsV1 {
        &self.stats
    }

    pub fn decision_root(&self) -> &Sha256Digest {
        &self.decision_root
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct HookGuard;

impl HookGuard {
    /// A self-consistent runtime pair is not evidence of today's generation.
    /// NG-001 not_yet_migrated: callers must use decide_in_generation with an
    /// independently observed canonical generation.
    pub fn decide(
        _lease: &ExecutionLeaseV1,
        _current_context: &HookContextReceiptV1,
        _request: &HookPathRequestV1,
        _now_ms: i64,
    ) -> Result<HookDecisionV1, CapsuleErrorV1> {
        Err(CapsuleErrorV1::local(
            CapsuleErrorCodeV1::LeaseNotIssuable,
            None,
        ))
    }

    pub fn decide_in_generation(
        source: &RuntimeGenerationFactsV1,
        lease: &ExecutionLeaseV1,
        current_context: &HookContextReceiptV1,
        request: &HookPathRequestV1,
        now_ms: i64,
    ) -> Result<HookDecisionV1, CapsuleErrorV1> {
        if request.protocol != NG_PROTOCOL || request.generation_id() != &source.generation_id {
            return Err(lease_error(CapsuleErrorCodeV1::LeaseContextMismatch, lease));
        }
        LeaseService::validate_existing_lease_at(
            source,
            lease,
            current_context,
            request.actor(),
            now_ms,
        )?;
        // Count the actual shared pair comparisons (generation/project, counter,
        // receipt, Attempt and three state/action roots) plus request generation.
        let mut stats = HookDecisionStatsV1 {
            actor_checks: 1,
            clock_checks: 2,
            context_checks: 13,
            ..HookDecisionStatsV1::default()
        };
        evaluate_rules(
            request.path(),
            lease.protected_rules(),
            lease.allowed_rules(),
            &mut stats,
        )?;
        stats.finish()?;
        let mut decision = HookDecisionV1 {
            schema_version: ModelSchemaVersion::V1,
            protocol: NG_PROTOCOL,
            generation_id: source.generation_id.clone(),
            lease_root: lease.lease_root().clone(),
            context_receipt_root: current_context.receipt_root().clone(),
            action_context_digest: lease.action_context_digest().clone(),
            path: request.path().clone(),
            stats,
            decision_root: Sha256Digest::zero(),
        };
        decision.decision_root = roots::decision_root(&decision)?;
        Ok(decision)
    }
}

fn evaluate_rules(
    path: &RepoRelativePath,
    protected_rules: &[PathRule],
    allowed_rules: &[PathRule],
    stats: &mut HookDecisionStatsV1,
) -> Result<(), CapsuleErrorV1> {
    for rule in protected_rules {
        checked_inc(&mut stats.protected_rules_visited)?;
        checked_inc(&mut stats.path_matches)?;
        if rule.matches(path) {
            return Err(CapsuleErrorV1::local(
                CapsuleErrorCodeV1::ProtectedPath,
                Some(ExecutionObjectKeyV1::Path {
                    path: Some(path.clone()),
                }),
            ));
        }
    }
    for rule in allowed_rules {
        checked_inc(&mut stats.allowed_rules_visited)?;
        checked_inc(&mut stats.path_matches)?;
        if rule.matches(path) {
            return Ok(());
        }
    }
    Err(CapsuleErrorV1::local(
        CapsuleErrorCodeV1::PathOutsideScope,
        Some(ExecutionObjectKeyV1::Path {
            path: Some(path.clone()),
        }),
    ))
}

fn checked_inc(value: &mut u64) -> Result<(), CapsuleErrorV1> {
    *value = value
        .checked_add(1)
        .ok_or_else(|| CapsuleErrorV1::local(CapsuleErrorCodeV1::UpstreamAuthority, None))?;
    Ok(())
}

fn lease_error(code: CapsuleErrorCodeV1, lease: &ExecutionLeaseV1) -> CapsuleErrorV1 {
    CapsuleErrorV1::local(
        code,
        Some(ExecutionObjectKeyV1::Lease {
            lease_root: Some(lease.lease_root().clone()),
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asymmetric_rule_loop_counts_actual_visits() {
        let path = RepoRelativePath::new("target/final/file.rs").unwrap();
        let protected = (0..10)
            .map(|index| {
                PathRule::Tree(RepoRelativePath::new(format!("protected/{index:02}")).unwrap())
            })
            .collect::<Vec<_>>();
        let allowed = vec![
            PathRule::Tree(RepoRelativePath::new("other").unwrap()),
            PathRule::Tree(RepoRelativePath::new("target").unwrap()),
        ];
        let mut stats = HookDecisionStatsV1 {
            actor_checks: 1,
            clock_checks: 2,
            context_checks: 3,
            ..HookDecisionStatsV1::default()
        };
        evaluate_rules(&path, &protected, &allowed, &mut stats).unwrap();
        stats.finish().unwrap();
        assert_eq!(stats.protected_rules_visited(), 10);
        assert_eq!(stats.allowed_rules_visited(), 2);
        assert_eq!(stats.path_matches(), 12);
        assert_eq!(stats.work_units(), 30);
    }
}
