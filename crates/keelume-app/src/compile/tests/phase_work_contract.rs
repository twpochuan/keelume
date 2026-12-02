use std::{fs, time::Instant};

use keelume_store::{Store, StoreRoot};

use keelume_engine::{
    ActiveView, CompilationStats, Engine, HistoryFilter, HistoryView, Query, QueryResult,
};

use super::{CompilerPhaseWorkV1, PHASE_WORK, from_store, load_snapshot, verified_replay_support};

#[derive(Clone, Debug, Eq, PartialEq)]
struct OwnerCompiledRootSetV1 {
    active: ActiveView,
    history: HistoryView,
    stats: CompilationStats,
}

#[test]
fn independent_replay_equivalence_contract() {
    let fixture = verified_replay_support::scale_store();
    let root = StoreRoot::new(fixture.path().to_owned());
    let selection = verified_replay_support::scale_selection();

    let current_store = Store::open(root.clone()).expect("open current V3 Store");
    let current = from_store(&current_store, selection.clone()).expect("compile current V3 view");
    let current_roots = compiled_root_set(&current);

    fs::remove_file(fixture.path().join(".keelume/.runtime/index.json"))
        .expect("remove runtime index");
    let replay_store = Store::open(root).expect("open cache-missing Store");
    assert!(!fixture.path().join(".keelume/.runtime/index.json").exists());
    let snapshot = replay_store
        .replay_authority()
        .expect("independent portable replay");
    let input =
        load_snapshot(&replay_store, &snapshot, selection).expect("owner-private snapshot load");
    let replay = Engine::from_input(input).expect("compile independent replay input");
    let replay_roots = compiled_root_set(&replay);

    assert_eq!(current_roots, replay_roots);
    assert_eq!(current.compiled(), replay.compiled());
    assert_eq!(current_roots.history.entries.len(), 4);
    assert_eq!(current_roots.active.topological_work_packages.len(), 1_000);
    assert_eq!(current_roots.stats.work_packages_indexed, 1_000);
    assert_eq!(current_roots.stats.dependency_edges_indexed, 999);
}

#[test]
fn compiler_cold_path_work_contract() {
    let fixture = verified_replay_support::scale_store();
    let root = StoreRoot::new(fixture.path().to_owned());
    let selection = verified_replay_support::scale_selection();
    let store = Store::open(root).expect("open scale Store");
    let snapshot = store.replay_authority().expect("independent snapshot");

    let mut artifact_load_samples = Vec::new();
    let mut compile_samples = Vec::new();
    let mut last_input = None;
    for _ in 0..5 {
        let started = Instant::now();
        let input =
            load_snapshot(&store, &snapshot, selection.clone()).expect("load scale snapshot");
        artifact_load_samples.push(started.elapsed().as_nanos());
        last_input = Some(input);
    }
    let input = last_input.expect("measured input");
    for _ in 0..5 {
        let started = Instant::now();
        let engine = Engine::from_input(input.clone()).expect("compile scale input");
        compile_samples.push(started.elapsed().as_nanos());
        assert_scale_stats(&engine.compiled().stats);
    }

    reset_work();
    load_snapshot(&store, &snapshot, selection.clone())
        .expect("owner-local snapshot handoff control");
    assert_eq!(
        take_work(),
        CompilerPhaseWorkV1 {
            authority_replay_handoffs: 1,
            referenced_artifact_loads: 4,
            semantic_projections: 4,
            compile_handoffs: 0,
        },
        "load_snapshot actual site must remain observable"
    );

    reset_work();
    let engine = from_store(&store, selection).expect("public V3 compile");
    assert_scale_stats(&engine.compiled().stats);
    assert_eq!(
        take_work(),
        CompilerPhaseWorkV1 {
            authority_replay_handoffs: 0,
            referenced_artifact_loads: 4,
            semantic_projections: 4,
            compile_handoffs: 1,
        }
    );
    eprintln!(
        "V3_COMPILER_PHASES={{\"work_packages\":{},\"events\":{},\"os_filesystem_page_cache_controlled\":false,\"artifact_load_ns\":{artifact_load_samples:?},\"compile_ns\":{compile_samples:?}}}",
        verified_replay_support::SCALE_TASKS,
        verified_replay_support::SCALE_EVENTS,
    );
}

fn reset_work() {
    PHASE_WORK.with(|work| *work.borrow_mut() = CompilerPhaseWorkV1::default());
}

fn take_work() -> CompilerPhaseWorkV1 {
    PHASE_WORK.with(|work| *work.borrow())
}

fn assert_scale_stats(stats: &CompilationStats) {
    assert_eq!(stats.work_packages_indexed, 1_000);
    assert_eq!(stats.dependency_edges_indexed, 999);
    assert_eq!(stats.tarjan_node_visits, 1_000);
    assert_eq!(stats.tarjan_edge_inspections, 999);
    assert_eq!(stats.topo_node_pops, 1_000);
    assert_eq!(stats.topo_edge_inspections, 999);
}

fn compiled_root_set(engine: &Engine) -> OwnerCompiledRootSetV1 {
    let QueryResult::Active(active) = engine.query(Query::Active).expect("active query") else {
        panic!("active query returned wrong variant")
    };
    let QueryResult::History(history) = engine
        .query(Query::History(HistoryFilter::All))
        .expect("history query")
    else {
        panic!("history query returned wrong variant")
    };
    OwnerCompiledRootSetV1 {
        active,
        history,
        stats: engine.compiled().stats.clone(),
    }
}
