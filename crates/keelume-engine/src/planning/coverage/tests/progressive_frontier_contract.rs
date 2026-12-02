mod support;

use keelume_engine::{CoverageCompiler, CoverageObligationKeyV1, FrontierClassV1};
use keelume_model::DeclarationState;

use support::data::{corpus, project, work_package};

#[test]
fn progressive_frontier_contract() {
    for selected in [
        vec![work_package("I")],
        vec![work_package("A"), work_package("I"), work_package("D")],
        Vec::new(),
    ] {
        let mut candidate = corpus(DeclarationState::Frozen);
        candidate.selected_frontier = selected.clone();
        let proof = CoverageCompiler::compile(keelume_engine::CoverageInputV1 {
            project: project(),
            candidate,
        })
        .unwrap();
        assert_eq!(proof.frontier.len(), 3);
        for row in &proof.frontier {
            assert_eq!(
                row.class,
                if selected.contains(&row.work_package_id) {
                    FrontierClassV1::Current
                } else {
                    FrontierClassV1::FutureBounded
                }
            );
        }
        let frontier_reviews = proof
            .obligations
            .iter()
            .filter(|item| {
                matches!(
                    item.key,
                    CoverageObligationKeyV1::ReviewFrontierWorkPackage { .. }
                )
            })
            .count();
        let specs = proof
            .obligations
            .iter()
            .filter(|item| {
                matches!(
                    item.key,
                    CoverageObligationKeyV1::WorkPackageSpecRequired { .. }
                )
            })
            .count();
        assert_eq!(frontier_reviews, selected.len());
        assert_eq!(specs, selected.len());
        assert!(proof.obligations.iter().any(|item| item.key
            == CoverageObligationKeyV1::IntegrationOutcomeRequired {
                work_package_id: work_package("I")
            }));
        assert_eq!(proof.definitions.len(), 1);
        assert!(proof.definitions[0].discharge_required);
        assert!(proof.obligations.iter().any(|item| matches!(
            item.key,
            CoverageObligationKeyV1::MilestoneVerificationRequired { .. }
        )));
    }
}
