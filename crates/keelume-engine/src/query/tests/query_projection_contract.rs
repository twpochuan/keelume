#[path = "../../compile/tests/support.rs"]
mod support;

use keelume_engine::{
    ClaimKey, Engine, EngineErrorCode, HistoryFilter, ProjectionKind, Query, QueryResult,
};
use keelume_model::{RequirementId, Revision};

fn collect_current_pages(
    current: &keelume_engine::CurrentCompilation,
    kind: keelume_engine::query::CurrentQueryKind,
    subject: ClaimKey,
    limit: u64,
) -> (Vec<keelume_engine::query::ClaimSummary>, bool, bool) {
    use keelume_engine::query::{ClaimSummary, CurrentClaimFragment};
    let mut cursor = None;
    let mut summaries = Vec::new();
    let mut pending: Option<(ClaimSummary, usize)> = None;
    let mut empty_progress = false;
    let mut split_claim = false;
    for _ in 0..4096 {
        let page = current
            .query_page(kind, subject.clone(), Some(limit), cursor.as_ref())
            .unwrap();
        assert_eq!(page.kind, kind);
        assert_eq!(page.subject, subject);
        assert_eq!(&page.active_root, current.active_root());
        assert_eq!(
            page.work.replayed,
            cursor.as_ref().map_or(0, |cursor| cursor.next_work_offset)
        );
        assert!((1..=limit).contains(&page.work.advanced));
        assert_eq!(page.work.total, page.work.replayed + page.work.advanced);
        assert!(page.items.len() as u64 <= page.work.advanced);
        // Model IDs are <=64 ASCII bytes; fragments contain no arbitrary text
        // or adjacency vectors. This generous byte ceiling also covers metadata.
        assert!(serde_json::to_vec(&page).unwrap().len() <= 2048 + 512 * limit as usize);
        empty_progress |= page.items.is_empty() && page.continuation.is_some();
        for item in page.items {
            match item {
                CurrentClaimFragment::ClaimHeader {
                    key,
                    root,
                    dependency_count,
                } => {
                    assert!(
                        pending.is_none(),
                        "new header cannot hide an unfinished claim"
                    );
                    let summary = ClaimSummary {
                        key,
                        root,
                        dependencies: Vec::new(),
                    };
                    if dependency_count == 0 {
                        summaries.push(summary);
                    } else {
                        pending = Some((summary, dependency_count));
                    }
                }
                CurrentClaimFragment::Dependency { key } => {
                    let (summary, remaining) = pending.as_mut().expect("dependency needs a header");
                    summary.dependencies.push(key);
                    *remaining -= 1;
                    if *remaining == 0 {
                        summaries.push(pending.take().unwrap().0);
                    }
                }
            }
        }
        split_claim |= pending.is_some() && page.continuation.is_some();
        if let Some(next) = page.continuation {
            assert_eq!(next.next_work_offset, page.work.total);
            assert_eq!(next.algorithm_version, 1);
            cursor = Some(next);
        } else {
            assert!(
                pending.is_none(),
                "complete traversal cannot omit a claim tail"
            );
            return (summaries, empty_progress, split_claim);
        }
    }
    panic!("small fixture must make finite progress");
}

#[test]
fn bounded_history_metadata_preserves_complete_oracle_order_and_selection() {
    use keelume_engine::query::HistoryPageError;
    let engine = Engine::from_input(support::base_input()).unwrap();
    let QueryResult::History(expected) = engine.query(Query::History(HistoryFilter::All)).unwrap()
    else {
        unreachable!()
    };
    for limit in [1, 2, 256, 4096] {
        let mut offset = 0;
        let mut entries = Vec::new();
        loop {
            let page = engine.history_page(Some(limit), offset).unwrap();
            assert_eq!(page.indexed_declarations, expected.entries.len() as u64);
            assert_eq!(page.skipped_entries, offset);
            assert_eq!(page.projected_entries, page.entries.len() as u64);
            assert!(page.projected_entries <= limit);
            entries.extend(page.entries);
            if let Some(next) = page.next_offset {
                assert!(next > offset);
                offset = next;
            } else {
                break;
            }
        }
        assert_eq!(entries, expected.entries);
    }
    assert_eq!(
        engine.history_page(None, 0).unwrap(),
        engine.history_page(Some(256), 0).unwrap()
    );
    for limit in [0, 4097, u64::MAX] {
        assert!(matches!(
            engine.history_page(Some(limit), 0),
            Err(HistoryPageError::InvalidLimit { .. })
        ));
    }
    assert!(matches!(
        engine.history_page(Some(1), u64::MAX),
        Err(HistoryPageError::WorkOverflow)
    ));
    assert!(matches!(
        engine.history_page(Some(1), 1000),
        Err(HistoryPageError::ContinuationPastEnd)
    ));

    // A semantic-neutral selected revision keeps active_root but changes
    // original selection and historical selected flags; root alone is no key.
    let mut input = support::base_input();
    input
        .selection
        .work_package_specs
        .iter_mut()
        .find(|reference| reference.work_package_id == support::work_package("U"))
        .unwrap()
        .revision = Revision::new(2).unwrap();
    let changed = Engine::from_input(input).unwrap();
    assert_eq!(
        changed.compiled().active_root,
        engine.compiled().active_root
    );
    assert_ne!(
        changed.clone().into_current().unwrap().selection(),
        engine.clone().into_current().unwrap().selection()
    );
    assert_ne!(
        changed.history_page(None, 0).unwrap().entries,
        expected.entries
    );
}

#[test]
fn bounded_current_why_trace_contract() {
    use CurrentQueryKind::{Trace, Why};
    use keelume_engine::query::{CurrentQueryContinuation, CurrentQueryError, CurrentQueryKind};
    let input = support::base_input();
    let engine = Engine::from_input(input.clone()).unwrap();
    let current = engine.clone().into_current().unwrap();
    let why_subject = ClaimKey::WorkPackageSpecRoot {
        work_package_id: support::work_package("D"),
    };
    let trace_subject = ClaimKey::WorkPackageDependencyContext {
        work_package_id: support::work_package("D"),
    };
    assert!(
        current
            .graph()
            .node(&why_subject)
            .unwrap()
            .dependencies
            .len()
            > 2
    );
    for (kind, subject) in [(Why, why_subject.clone()), (Trace, trace_subject.clone())] {
        let expected = match engine
            .query(match kind {
                Why => Query::Why(subject.clone()),
                Trace => Query::Trace(subject.clone()),
            })
            .unwrap()
        {
            QueryResult::Why(view) => view.dependency_order,
            QueryResult::Trace(view) => {
                assert!(view.path.len() > 2);
                view.path
            }
            _ => unreachable!(),
        };
        for limit in [1, 2, 256, 4096] {
            let (actual, empty_progress, split_claim) =
                collect_current_pages(&current, kind, subject.clone(), limit);
            assert_eq!(
                actual, expected,
                "fragment reconstruction preserves exact legacy order"
            );
            assert_eq!(
                actual
                    .iter()
                    .map(|summary| &summary.key)
                    .collect::<std::collections::BTreeSet<_>>()
                    .len(),
                actual.len()
            );
            if limit <= 2 {
                assert!(
                    empty_progress,
                    "traversal work can precede output; it is not unreachable"
                );
                assert!(
                    split_claim,
                    "one adjacency list must cross pages without duplication"
                );
            }
        }
        assert_eq!(
            current
                .query_page(kind, subject.clone(), None, None)
                .unwrap(),
            current
                .query_page(kind, subject.clone(), Some(256), None)
                .unwrap()
        );
    }
    let first = current
        .query_page(Trace, trace_subject.clone(), Some(1), None)
        .unwrap();
    assert!(first.items.is_empty());
    let cursor = first.continuation.unwrap();
    let second = current
        .query_page(Trace, trace_subject.clone(), Some(2), Some(&cursor))
        .unwrap();
    assert_eq!(second.work.replayed, 1);
    assert_eq!(second.work.advanced, 2);
    assert_eq!(second.work.total, 3);
    for limit in [0, 4097, u64::MAX] {
        assert!(
            matches!(current.query_page(Trace, trace_subject.clone(), Some(limit), None),
            Err(CurrentQueryError::InvalidLimit { requested }) if requested == limit)
        );
    }
    for wrong in [
        CurrentQueryContinuation {
            algorithm_version: 2,
            ..cursor.clone()
        },
        CurrentQueryContinuation {
            kind: Why,
            ..cursor.clone()
        },
        CurrentQueryContinuation {
            subject: ClaimKey::Project,
            ..cursor.clone()
        },
        CurrentQueryContinuation {
            active_root: keelume_model::Sha256Digest::new(format!("sha256:{}", "0".repeat(64)))
                .unwrap(),
            ..cursor.clone()
        },
    ] {
        assert!(matches!(
            current.query_page(Trace, trace_subject.clone(), Some(1), Some(&wrong)),
            Err(CurrentQueryError::ContinuationMismatch)
        ));
    }
    let overflow = CurrentQueryContinuation {
        next_work_offset: u64::MAX,
        ..cursor.clone()
    };
    assert!(matches!(
        current.query_page(Trace, trace_subject.clone(), Some(1), Some(&overflow)),
        Err(CurrentQueryError::WorkOverflow)
    ));
    let past_end = CurrentQueryContinuation {
        next_work_offset: u64::MAX - 4096,
        ..cursor.clone()
    };
    assert!(
        matches!(current.query_page(Trace, trace_subject.clone(), Some(1), Some(&past_end)),
        Err(CurrentQueryError::ContinuationPastEnd { replayed_work }) if replayed_work > 0 && replayed_work < past_end.next_work_offset)
    );
    let unknown = ClaimKey::Requirement {
        requirement_id: RequirementId::new("UNKNOWN").unwrap(),
    };
    for kind in [Why, Trace] {
        let error = current
            .query_page(kind, unknown.clone(), Some(1), None)
            .unwrap_err();
        assert!(matches!(error, CurrentQueryError::Engine { error, work }
            if error.code == EngineErrorCode::UnknownClaim && work.total == 0));
    }
    // Overflow is rejected before looking up/walking even an unknown claim.
    let overflow = CurrentQueryContinuation {
        subject: unknown.clone(),
        ..overflow
    };
    assert!(matches!(
        current.query_page(Trace, unknown, Some(1), Some(&overflow)),
        Err(CurrentQueryError::WorkOverflow)
    ));
    let mut changed = input;
    changed.project.as_mut().unwrap().name = support::text("Different current graph");
    let changed = Engine::from_input(changed).unwrap().into_current().unwrap();
    assert!(matches!(
        changed.query_page(Trace, trace_subject, Some(1), Some(&cursor)),
        Err(CurrentQueryError::ContinuationMismatch)
    ));
}

#[test]
fn query_projection_contract() {
    let input = support::base_input();
    let engine = Engine::from_input(input.clone()).unwrap();

    let QueryResult::Active(active) = engine.query(Query::Active).unwrap() else {
        panic!("Active query returned wrong variant");
    };
    assert_eq!(active.selected_plan.as_ref().unwrap().revision.get(), 1);
    assert_eq!(active.selected_work_package_specs.len(), 3);
    assert_eq!(active.claims.len(), engine.compiled().graph.nodes.len());

    let QueryResult::History(history) = engine.query(Query::History(HistoryFilter::All)).unwrap()
    else {
        panic!("History query returned wrong variant");
    };
    assert_eq!(history.entries.len(), 9);
    assert_eq!(
        history
            .entries
            .iter()
            .filter(|entry| entry.selected)
            .count(),
        5
    );

    let subject = ClaimKey::WorkPackageSpecRoot {
        work_package_id: support::work_package("D"),
    };
    let QueryResult::Why(why) = engine.query(Query::Why(subject.clone())).unwrap() else {
        panic!("Why query returned wrong variant");
    };
    assert_eq!(why.dependency_order.last().unwrap().key, subject);
    assert!(why.dependency_order.iter().any(|claim| {
        claim.key
            == ClaimKey::WorkPackageDependencyContext {
                work_package_id: support::work_package("D"),
            }
    }));
    assert!(why.dependency_order.iter().any(|claim| {
        claim.key
            == ClaimKey::WorkPackageSpecRoot {
                work_package_id: support::work_package("U"),
            }
    }));

    let context = ClaimKey::WorkPackageDependencyContext {
        work_package_id: support::work_package("D"),
    };
    let QueryResult::Trace(trace) = engine.query(Query::Trace(context.clone())).unwrap() else {
        panic!("Trace query returned wrong variant");
    };
    assert_eq!(
        trace
            .path
            .iter()
            .map(|claim| claim.key.clone())
            .collect::<Vec<_>>(),
        vec![ClaimKey::ActiveRoot, subject, context]
    );
    let unknown = ClaimKey::Requirement {
        requirement_id: RequirementId::new("UNKNOWN").unwrap(),
    };
    assert_eq!(
        engine.query(Query::Why(unknown)).unwrap_err().code,
        EngineErrorCode::UnknownClaim
    );

    let QueryResult::Projection(summary) = engine
        .query(Query::Projection(ProjectionKind::ActiveSummary))
        .unwrap()
    else {
        panic!("Projection query returned wrong variant");
    };
    let QueryResult::Projection(graph) = engine
        .query(Query::Projection(ProjectionKind::CommitmentGraph))
        .unwrap()
    else {
        panic!("Projection query returned wrong variant");
    };
    for projection in [&summary, &graph] {
        assert_eq!(projection.media_type, "text/markdown; charset=utf-8");
        let text = std::str::from_utf8(&projection.bytes).unwrap();
        assert!(text.starts_with("<!-- generated: non-authoritative -->\n"));
        assert!(!text.contains("HISTORY_SENTINEL"));
        for section in [
            "## Selected Plan",
            "## Frontier",
            "## Requirements",
            "## Milestones",
            "## Selected WorkPackage Specs",
        ] {
            assert!(text.contains(section));
        }
    }
    assert!(
        std::str::from_utf8(&graph.bytes)
            .unwrap()
            .contains("## Claims")
    );
    assert_eq!(
        summary.source_digest.as_str(),
        "sha256:dcd61ee9ce15c5733b4ec8c9c32974b45e1239cb6d0e687f2c0f138c17bc670b"
    );
    assert_eq!(summary.bytes, include_bytes!("expected_active.md"));
    assert_eq!(graph.bytes, include_bytes!("expected_graph.md"));

    let mut switched = input;
    switched
        .selection
        .work_package_specs
        .iter_mut()
        .find(|reference| reference.work_package_id == support::work_package("U"))
        .unwrap()
        .revision = Revision::new(2).unwrap();
    let comparison = engine.compare(switched.clone()).unwrap();
    assert!(comparison.impact.affected.is_empty());
    assert!(comparison.impact.selection_changed);
    let switched_engine = Engine::from_input(switched).unwrap();
    let QueryResult::Projection(switched_summary) = switched_engine
        .query(Query::Projection(ProjectionKind::ActiveSummary))
        .unwrap()
    else {
        panic!("Projection query returned wrong variant");
    };
    assert_ne!(summary.source_digest, switched_summary.source_digest);
    assert_eq!(summary.active_root, switched_summary.active_root);
    assert_eq!(
        switched_summary.source_digest.as_str(),
        "sha256:2464c226d68fea59b6130aa70692dacdfd268a4802b84c29fe3296eab538ce06"
    );
    assert_eq!(
        switched_summary.bytes,
        include_bytes!("expected_switched.md")
    );
}
