use std::collections::BTreeSet;

use keelume_model::Sha256Digest;
use serde::Serialize;

use super::graph::{
    ClaimKey, CommitmentGraph, CompiledProject, CurrentCompilation, sort_claim_keys,
};

/// Counters updated by old/new reverse traversal.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct ImpactStats {
    pub claim_keys_compared: usize,
    pub queue_pops: usize,
    pub reverse_claims_visited: usize,
    pub old_reverse_edges_examined: usize,
    pub new_reverse_edges_examined: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ChangeImpact {
    pub direct_changed: Vec<ClaimKey>,
    pub affected: Vec<ClaimKey>,
    pub selection_changed: bool,
    pub history_changed: bool,
    pub old_active_root: Sha256Digest,
    pub new_active_root: Sha256Digest,
    pub stats: ImpactStats,
}

pub(crate) fn compare_projects(old: &CompiledProject, new: &CompiledProject) -> ChangeImpact {
    compare_graphs(
        &old.graph,
        &new.graph,
        &old.active_root,
        &new.active_root,
        old.input.selection != new.input.selection,
        old.input.project != new.input.project
            || old.input.surveys != new.input.surveys
            || old.input.plans != new.input.plans
            || old.input.work_package_specs != new.input.work_package_specs,
    )
}

impl CurrentCompilation {
    /// Same impact semantics as full compilation, using retained typed content
    /// fingerprints instead of historical declaration payloads.
    pub fn compare(&self, candidate: &Self) -> ChangeImpact {
        compare_graphs(
            self.graph(),
            candidate.graph(),
            self.active_root(),
            candidate.active_root(),
            self.selection() != candidate.selection(),
            self.history_fingerprint() != candidate.history_fingerprint(),
        )
    }
}

fn compare_graphs(
    old: &CommitmentGraph,
    new: &CommitmentGraph,
    old_active_root: &Sha256Digest,
    new_active_root: &Sha256Digest,
    selection_changed: bool,
    history_changed: bool,
) -> ChangeImpact {
    let mut union = old
        .nodes
        .keys()
        .chain(new.nodes.keys())
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut direct = Vec::new();
    for key in &union {
        let old_root = old.nodes.get(key).map(|node| &node.root);
        let new_root = new.nodes.get(key).map(|node| &node.root);
        if old_root != new_root {
            direct.push(key.clone());
        }
    }
    let mut stats = ImpactStats {
        claim_keys_compared: union.len(),
        ..ImpactStats::default()
    };
    let affected = traverse_reverse(old, new, &direct, &mut stats);
    union.clear();
    ChangeImpact {
        direct_changed: sort_claim_keys(direct),
        affected,
        selection_changed,
        history_changed,
        old_active_root: old_active_root.clone(),
        new_active_root: new_active_root.clone(),
        stats,
    }
}

fn traverse_reverse(
    old: &CommitmentGraph,
    new: &CommitmentGraph,
    direct: &[ClaimKey],
    stats: &mut ImpactStats,
) -> Vec<ClaimKey> {
    let mut discovered = direct.iter().cloned().collect::<BTreeSet<_>>();
    let mut queue = discovered.clone();
    while let Some(key) = queue.pop_first() {
        stats.queue_pops += 1;
        stats.reverse_claims_visited += 1;
        if let Some(consumers) = old.reverse.get(&key) {
            for consumer in consumers {
                stats.old_reverse_edges_examined += 1;
                if discovered.insert(consumer.clone()) {
                    queue.insert(consumer.clone());
                }
            }
        }
        if let Some(consumers) = new.reverse.get(&key) {
            for consumer in consumers {
                stats.new_reverse_edges_examined += 1;
                if discovered.insert(consumer.clone()) {
                    queue.insert(consumer.clone());
                }
            }
        }
    }
    sort_claim_keys(discovered.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use keelume_model::{Sha256Digest, WorkPackageId};

    use super::*;
    use crate::compile::graph::ClaimNode;

    #[test]
    fn optimized_matches_naive_fixed_seed_corpus() {
        let mut seed = 0x5eed_u64;
        for case in 0..128 {
            let node_count = 4 + (next(&mut seed) % 12) as usize;
            let old = graph(node_count, &mut seed, case, false);
            let new = graph(node_count, &mut seed, case, true);
            let direct = old
                .nodes
                .keys()
                .filter(|key| old.nodes[*key].root != new.nodes[*key].root)
                .cloned()
                .collect::<Vec<_>>();
            let mut stats = ImpactStats::default();
            let optimized = traverse_reverse(&old, &new, &direct, &mut stats);
            let expected = naive(&old, &new, &direct);
            assert_eq!(optimized, expected, "case {case}");
            assert_eq!(stats.queue_pops, optimized.len());
            assert_eq!(stats.reverse_claims_visited, optimized.len());
            assert!(stats.old_reverse_edges_examined <= old.dependency_edge_count());
            assert!(stats.new_reverse_edges_examined <= new.dependency_edge_count());
        }
    }

    fn graph(count: usize, seed: &mut u64, case: usize, candidate: bool) -> CommitmentGraph {
        let keys = (0..count)
            .map(|index| ClaimKey::WorkPackage {
                work_package_id: WorkPackageId::new(format!("T{index:03}")).unwrap(),
            })
            .collect::<Vec<_>>();
        let mut nodes = BTreeMap::new();
        for (index, key) in keys.iter().enumerate() {
            let mut dependencies = Vec::new();
            for prior in keys.iter().take(index) {
                if next(seed).is_multiple_of(5) {
                    dependencies.push(prior.clone());
                }
            }
            let changed = candidate && (index + case).is_multiple_of(7);
            nodes.insert(
                key.clone(),
                ClaimNode {
                    key: key.clone(),
                    content_digest: digest(index as u64),
                    dependencies,
                    root: digest(index as u64 + if changed { 10_000 } else { 0 }),
                },
            );
        }
        let mut reverse = keys
            .iter()
            .cloned()
            .map(|key| (key, Vec::new()))
            .collect::<BTreeMap<_, _>>();
        for node in nodes.values() {
            for dependency in &node.dependencies {
                reverse.get_mut(dependency).unwrap().push(node.key.clone());
            }
        }
        CommitmentGraph { nodes, reverse }
    }

    fn naive(old: &CommitmentGraph, new: &CommitmentGraph, direct: &[ClaimKey]) -> Vec<ClaimKey> {
        let mut affected = direct.iter().cloned().collect::<BTreeSet<_>>();
        loop {
            let before = affected.len();
            for graph in [old, new] {
                for node in graph.nodes.values() {
                    if node
                        .dependencies
                        .iter()
                        .any(|dependency| affected.contains(dependency))
                    {
                        affected.insert(node.key.clone());
                    }
                }
            }
            if affected.len() == before {
                break;
            }
        }
        sort_claim_keys(affected.into_iter().collect())
    }

    fn digest(value: u64) -> Sha256Digest {
        Sha256Digest::new(format!("sha256:{value:064x}")).unwrap()
    }

    fn next(seed: &mut u64) -> u64 {
        *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        *seed
    }
}
