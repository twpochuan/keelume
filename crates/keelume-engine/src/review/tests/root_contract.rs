//! Direct private production roots and test-owned literal/schema witnesses.
//! Literal JSON sensitivity is not proof of production sensitivity or durability.
use super::roots;
use crate::{CoverageObligationKeyV1, ReviewGate, StructuredReviewFindingV1};
use keelume_model::{ActorId, ActorRef, FindingSeverity, PlanId, PlanRef, Revision, Sha256Digest};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::pure_test_support as support;

const CANDIDATE: &str = r#"{"algorithm":"keelume-review-candidate-root-v1","coverage_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","plan_claim_root":"sha256:1111111111111111111111111111111111111111111111111111111111111111","plan_semantic_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}"#;
const ORIGIN: &str = r#"{"algorithm":"keelume-review-origin-root-v1","author":{"agent_id":null,"session_id":"author-A"},"candidate_semantic_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","event_digest":"sha256:6666666666666666666666666666666666666666666666666666666666666666","event_workspace_binding_digest":"sha256:7777777777777777777777777777777777777777777777777777777777777777","plan_ref":{"plan_id":"P","revision":2},"planning_state_root":"sha256:8888888888888888888888888888888888888888888888888888888888888888","workspace_binding_digest":"sha256:3333333333333333333333333333333333333333333333333333333333333333"}"#;
const ROW: &str = r#"{"algorithm":"keelume-review-obligation-row-root-v1","key":{"kind":"review_goal_contract"},"obligation_root":"sha256:4444444444444444444444444444444444444444444444444444444444444444","read_claims":[{"key":{"kind":"plan_goal"},"root":"sha256:5555555555555555555555555555555555555555555555555555555555555555"}],"required_slots":[{"lens":"coverage","role":"primary"}],"risk":"standard"}"#;
const PACKET: &str = r#"{"algorithm":"keelume-review-packet-root-v1","candidate_root":"sha256:9c1c2f6854c136dce49ef5dd6a254ea9072575ac3cfcf7e50fc168723f8049af","obligations":[{"key":{"kind":"review_goal_contract"},"obligation_root":"sha256:4444444444444444444444444444444444444444444444444444444444444444","row_root":"sha256:b35a85022876cb6fc79cfa1810243199f6cb9dc1ae5f4426164ed201b0bebfbb"}],"origin_root":"sha256:5674ab8dcde475d4715c7afd6f65624a3e4a206d0745a6573c02e1d446414b92","slot":{"lens":"coverage","role":"primary"}}"#;
const COVERAGE: &str = r#"{"algorithm":"keelume-review-coverage-root-v1","candidate_root":"sha256:9c1c2f6854c136dce49ef5dd6a254ea9072575ac3cfcf7e50fc168723f8049af","carried_satisfaction_roots":[],"coverage_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","delta_root":null,"origin_root":"sha256:5674ab8dcde475d4715c7afd6f65624a3e4a206d0745a6573c02e1d446414b92","packet_roots":["sha256:bb758715f459223648278f61702e77348695cebbb450200da772133a601b411d"],"row_roots":["sha256:b35a85022876cb6fc79cfa1810243199f6cb9dc1ae5f4426164ed201b0bebfbb"],"workspace_binding_digest":"sha256:3333333333333333333333333333333333333333333333333333333333333333"}"#;
const RESULT: &str = r#"{"algorithm":"keelume-review-result-root-v1","candidate_root":"sha256:9c1c2f6854c136dce49ef5dd6a254ea9072575ac3cfcf7e50fc168723f8049af","finding_roots":[],"packet_root":"sha256:bb758715f459223648278f61702e77348695cebbb450200da772133a601b411d","passed":[{"obligation_key":{"kind":"review_goal_contract"},"obligation_root":"sha256:4444444444444444444444444444444444444444444444444444444444444444"}],"previous_result_root":null,"review_coverage_root":"sha256:38cf27a45496023b16cbd504af81d44c511e67f2aa68378ad47b9bcbe54c9432","reviewer":{"agent_id":null,"session_id":"reviewer-A"},"sequence":1,"slot":{"lens":"coverage","role":"primary"}}"#;
const SATISFACTION: &str = r#"{"algorithm":"keelume-review-satisfaction-root-v1","mode":"fresh","obligation_key":{"kind":"review_goal_contract"},"obligation_root":"sha256:4444444444444444444444444444444444444444444444444444444444444444","reviewer":{"agent_id":null,"session_id":"reviewer-A"},"slot":{"lens":"coverage","role":"primary"},"source_candidate_root":"sha256:9c1c2f6854c136dce49ef5dd6a254ea9072575ac3cfcf7e50fc168723f8049af","source_result_root":"sha256:fd37d6cb3502a10fb410e7b8eb56686a01f768a79fa4a3b6fb4980df02e365e0"}"#;
const FINDING_BATCH: &str = r#"{"algorithm":"keelume-review-finding-batch-root-v1","candidate_root":"sha256:9c1c2f6854c136dce49ef5dd6a254ea9072575ac3cfcf7e50fc168723f8049af","finding_roots":[],"review_coverage_root":"sha256:38cf27a45496023b16cbd504af81d44c511e67f2aa68378ad47b9bcbe54c9432"}"#;
const EVALUATION: &str = r#"{"algorithm":"keelume-review-evaluation-root-v1","candidate_root":"sha256:9c1c2f6854c136dce49ef5dd6a254ea9072575ac3cfcf7e50fc168723f8049af","finding_batch_root":"sha256:1b7f93bd8e4d2236df538e728da65d6ccd0c7294a1c440948108c424359f1340","missing":[],"open_finding_roots":[],"ready_for_publication":true,"review_coverage_root":"sha256:38cf27a45496023b16cbd504af81d44c511e67f2aa68378ad47b9bcbe54c9432","satisfaction_roots":["sha256:1b827bf4a6ee0299922d63bef0671fa6ad84251d96e48915d5bcc4f34e78bd95"]}"#;
const PUBLICATION: &str = r#"{"algorithm":"keelume-review-publication-decision-root-v1","approval_actor":{"agent_id":null,"session_id":"human-A"},"approval_statement":"Publish P@2","candidate_root":"sha256:9c1c2f6854c136dce49ef5dd6a254ea9072575ac3cfcf7e50fc168723f8049af","evaluation_root":"sha256:a7782f64db012fed4cc466e287295580543bab922e846331abc7b0ac21e7e255","review_coverage_root":"sha256:38cf27a45496023b16cbd504af81d44c511e67f2aa68378ad47b9bcbe54c9432","satisfaction_roots":["sha256:1b827bf4a6ee0299922d63bef0671fa6ad84251d96e48915d5bcc4f34e78bd95"],"workspace_binding_digest":"sha256:3333333333333333333333333333333333333333333333333333333333333333"}"#;
const DELTA: &str = r#"{"affected":[{"kind":"review_goal_contract"}],"algorithm":"keelume-review-delta-root-v1","carried_satisfaction_roots":[],"direct_changed":[{"kind":"review_goal_contract"}],"fresh":[{"obligation_key":{"kind":"review_goal_contract"},"obligation_root":"sha256:4444444444444444444444444444444444444444444444444444444444444444","slot":{"lens":"coverage","role":"primary"}}],"new_active_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","new_candidate_root":"sha256:9c1c2f6854c136dce49ef5dd6a254ea9072575ac3cfcf7e50fc168723f8049af","new_coverage_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","old_active_root":"sha256:9999999999999999999999999999999999999999999999999999999999999999","old_candidate_root":"sha256:7777777777777777777777777777777777777777777777777777777777777777","old_coverage_root":"sha256:8888888888888888888888888888888888888888888888888888888888888888","removed":[]}"#;
const CORRECTION: &str = r#"{"algorithm":"keelume-review-correction-decision-root-v1","evaluation_root":"sha256:7777777777777777777777777777777777777777777777777777777777777777","finding_batch_root":"sha256:8888888888888888888888888888888888888888888888888888888888888888","previous_candidate_root":"sha256:9999999999999999999999999999999999999999999999999999999999999999","replacement_semantic_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","workspace_binding_digest":"sha256:3333333333333333333333333333333333333333333333333333333333333333"}"#;
const FINDING: &str = r#"{"algorithm":"keelume-review-finding-root-v1","obligation_key":{"kind":"review_goal_contract"},"obligation_root":"sha256:3333333333333333333333333333333333333333333333333333333333333333","severity":"major","summary":"Goal omits offline success"}"#;

const DELTA_PREIMAGE: &str = r#"{"affected":[{"kind":"review_goal_contract"}],"algorithm":"keelume-review-delta-root-v1","carried_satisfaction_roots":[],"direct_changed":[{"kind":"review_goal_contract"}],"fresh":[{"obligation_key":{"kind":"review_goal_contract"},"obligation_root":"sha256:4444444444444444444444444444444444444444444444444444444444444444","slot":{"lens":"coverage","role":"primary"}}],"new_active_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","new_candidate_root":"sha256:9c1c2f6854c136dce49ef5dd6a254ea9072575ac3cfcf7e50fc168723f8049af","new_coverage_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","old_active_root":"sha256:9999999999999999999999999999999999999999999999999999999999999999","old_candidate_root":"sha256:7777777777777777777777777777777777777777777777777777777777777777","old_coverage_root":"sha256:8888888888888888888888888888888888888888888888888888888888888888","removed":[]}"#;
const CORRECTION_PREIMAGE: &str = r#"{"algorithm":"keelume-review-correction-decision-root-v1","evaluation_root":"sha256:7777777777777777777777777777777777777777777777777777777777777777","finding_batch_root":"sha256:8888888888888888888888888888888888888888888888888888888888888888","previous_candidate_root":"sha256:9999999999999999999999999999999999999999999999999999999999999999","replacement_semantic_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","workspace_binding_digest":"sha256:3333333333333333333333333333333333333333333333333333333333333333"}"#;
const REVISE_COMMAND: &str = r#"{"authorization":{"changes_requested_review_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","finding_batch_root":"sha256:3333333333333333333333333333333333333333333333333333333333333333","previous_frozen":{"plan_id":"P","revision":2},"previous_semantic_digest":"sha256:4444444444444444444444444444444444444444444444444444444444444444","replacement_semantic_digest":"sha256:2f3bff177813a55eb60846084be46ad0c91a64c8f6c23b2ae2432ef441a7d670","workspace_binding_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"},"candidate":{"assumptions":[],"constraints":[],"execution_dependencies":[],"goal":"Corrected","id":"P","milestones":[],"non_goals":[],"observable_success":[],"project_id":"PROJECT","requirements":[],"revision":3,"schema_version":1,"selected_frontier":[],"sources":[],"state":"frozen","unacceptable_failures":[]},"kind":"revise_frozen_plan","markdown_body":"Corrected plan\n"}"#;
const REVISE_REQUEST: &str = r#"{"actor":{"agent_id":null,"session_id":"session-A"},"algorithm":"keelume-planning-request-v1","command":{"authorization":{"changes_requested_review_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","finding_batch_root":"sha256:3333333333333333333333333333333333333333333333333333333333333333","previous_frozen":{"plan_id":"P","revision":2},"previous_semantic_digest":"sha256:4444444444444444444444444444444444444444444444444444444444444444","replacement_semantic_digest":"sha256:2f3bff177813a55eb60846084be46ad0c91a64c8f6c23b2ae2432ef441a7d670","workspace_binding_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"},"candidate":{"assumptions":[],"constraints":[],"execution_dependencies":[],"goal":"Corrected","id":"P","milestones":[],"non_goals":[],"observable_success":[],"project_id":"PROJECT","requirements":[],"revision":3,"schema_version":1,"selected_frontier":[],"sources":[],"state":"frozen","unacceptable_failures":[]},"kind":"revise_frozen_plan","markdown_body":"Corrected plan\n"},"confirmation":{"actor":{"agent_id":null,"session_id":"session-A"},"statement":"Correct P@2"},"expected_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","workspace_binding_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"}"#;
const REVISE_EVENT: &str = r#"{"authorization_workspace_binding_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","candidate":{"plan_id":"P","revision":3},"candidate_semantic_digest":"sha256:2f3bff177813a55eb60846084be46ad0c91a64c8f6c23b2ae2432ef441a7d670","changes_requested_review_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","confirmation":{"actor":{"agent_id":null,"session_id":"session-A"},"statement":"Correct P@2"},"expected_planning_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","finding_batch_root":"sha256:3333333333333333333333333333333333333333333333333333333333333333","previous":{"plan_id":"P","revision":2},"previous_semantic_digest":"sha256:4444444444444444444444444444444444444444444444444444444444444444","request_digest":"sha256:c3936c97cc68135b66409d034edab6e85bc5afdee85682560bbb296817f00e3d","resulting_planning_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","resulting_selected_plan":null,"schema_version":1,"transition":"revise_frozen","workspace_binding_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"}"#;
const APPROVE_COMMAND: &str = r#"{"authorization":{"candidate_semantic_digest":"sha256:4444444444444444444444444444444444444444444444444444444444444444","publication_decision_root":"sha256:5555555555555555555555555555555555555555555555555555555555555555","review_coverage_root":"sha256:6666666666666666666666666666666666666666666666666666666666666666","reviewed_frozen":{"plan_id":"P","revision":2},"workspace_binding_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"},"candidate":{"assumptions":[],"constraints":[],"execution_dependencies":[],"goal":"Approved","id":"P","milestones":[],"non_goals":[],"observable_success":[],"project_id":"PROJECT","requirements":[],"revision":3,"schema_version":1,"selected_frontier":[],"sources":[],"state":"approved","unacceptable_failures":[]},"kind":"approve_plan","markdown_body":"Approved plan\n"}"#;
const APPROVE_REQUEST: &str = r#"{"actor":{"agent_id":null,"session_id":"session-A"},"algorithm":"keelume-planning-request-v1","command":{"authorization":{"candidate_semantic_digest":"sha256:4444444444444444444444444444444444444444444444444444444444444444","publication_decision_root":"sha256:5555555555555555555555555555555555555555555555555555555555555555","review_coverage_root":"sha256:6666666666666666666666666666666666666666666666666666666666666666","reviewed_frozen":{"plan_id":"P","revision":2},"workspace_binding_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"},"candidate":{"assumptions":[],"constraints":[],"execution_dependencies":[],"goal":"Approved","id":"P","milestones":[],"non_goals":[],"observable_success":[],"project_id":"PROJECT","requirements":[],"revision":3,"schema_version":1,"selected_frontier":[],"sources":[],"state":"approved","unacceptable_failures":[]},"kind":"approve_plan","markdown_body":"Approved plan\n"},"confirmation":{"actor":{"agent_id":null,"session_id":"session-A"},"statement":"Approve P@2"},"expected_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","workspace_binding_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"}"#;
const APPROVE_EVENT: &str = r#"{"authorization_workspace_binding_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","candidate":{"plan_id":"P","revision":3},"candidate_semantic_digest":"sha256:4444444444444444444444444444444444444444444444444444444444444444","confirmation":{"actor":{"agent_id":null,"session_id":"session-A"},"statement":"Approve P@2"},"expected_planning_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","previous":{"plan_id":"P","revision":2},"publication_decision_root":"sha256:5555555555555555555555555555555555555555555555555555555555555555","request_digest":"sha256:7c23a5120cafc1a6f3f12168196bf105e39bc5b0b28859a957f4bc23246b35dc","resulting_planning_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","resulting_selected_plan":null,"review_coverage_root":"sha256:6666666666666666666666666666666666666666666666666666666666666666","schema_version":1,"transition":"approve","workspace_binding_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"}"#;

#[test]
fn literal_root_contract() {
    let expected = [
        (
            CANDIDATE,
            "sha256:9c1c2f6854c136dce49ef5dd6a254ea9072575ac3cfcf7e50fc168723f8049af",
        ),
        (
            ORIGIN,
            "sha256:5674ab8dcde475d4715c7afd6f65624a3e4a206d0745a6573c02e1d446414b92",
        ),
        (
            ROW,
            "sha256:b35a85022876cb6fc79cfa1810243199f6cb9dc1ae5f4426164ed201b0bebfbb",
        ),
        (
            PACKET,
            "sha256:bb758715f459223648278f61702e77348695cebbb450200da772133a601b411d",
        ),
        (
            COVERAGE,
            "sha256:38cf27a45496023b16cbd504af81d44c511e67f2aa68378ad47b9bcbe54c9432",
        ),
        (
            RESULT,
            "sha256:fd37d6cb3502a10fb410e7b8eb56686a01f768a79fa4a3b6fb4980df02e365e0",
        ),
        (
            SATISFACTION,
            "sha256:1b827bf4a6ee0299922d63bef0671fa6ad84251d96e48915d5bcc4f34e78bd95",
        ),
        (
            FINDING_BATCH,
            "sha256:1b7f93bd8e4d2236df538e728da65d6ccd0c7294a1c440948108c424359f1340",
        ),
        (
            EVALUATION,
            "sha256:a7782f64db012fed4cc466e287295580543bab922e846331abc7b0ac21e7e255",
        ),
        (
            PUBLICATION,
            "sha256:c8f293acff7cecdb60b8e73ee97d36407b2b750f9d5ce32da3f86f3ab926069c",
        ),
        (
            DELTA,
            "sha256:a86dc6ee0e5d853dd6536fc7c6fde05a1e2615509c70f6e563e61604d8e91d70",
        ),
        (
            CORRECTION,
            "sha256:867a74e18b3b684e90443ac0dd7822cf8a5f91d976c769efe8d9761ea92a6901",
        ),
        (
            FINDING,
            "sha256:16772d9be4d583ff016bb884e67cd87d5af8989761a2e98729f4ca1a0d2be440",
        ),
    ];
    for &(preimage, digest) in &expected {
        assert_eq!(independent_digest(preimage), digest);
    }

    let d = |digit| support::digest(digit);
    let candidate_root = roots::candidate_root(&d('0'), &d('1'), &d('2')).unwrap();
    assert_eq!(candidate_root.as_str(), expected[0].1);
    let author = actor("author-A");
    let plan_ref = PlanRef {
        plan_id: PlanId::new("P").unwrap(),
        revision: Revision::new(2).unwrap(),
    };
    let origin_root = roots::origin_root(
        &plan_ref,
        &d('0'),
        &d('6'),
        &author,
        &d('8'),
        &d('7'),
        &d('3'),
    )
    .unwrap();
    assert_eq!(origin_root.as_str(), expected[1].1);
    let facts = ChainFacts {
        plan_semantic: d('0'),
        plan_claim: d('1'),
        coverage: d('2'),
        current_binding: d('3'),
        obligation: d('4'),
        read_claim: d('5'),
        event: d('6'),
        event_binding: d('7'),
        planning_state: d('8'),
    };
    let chain_roots = complete_chain_roots(&facts);
    for (root, (_, digest)) in chain_roots.iter().zip(expected.iter().take(10)) {
        assert_eq!(root.as_str(), *digest);
    }

    let project = support::project();
    let candidate = support::integration_plan();
    let matrix = support::matrix_values(&project, &candidate);
    assert_eq!(matrix.schema_version(), 1);
    assert_eq!(matrix.algorithm(), "keelume-review-coverage-v1");
    for row in matrix.obligations() {
        assert_eq!(roots::obligation_row_root(row).unwrap(), *row.root());
    }
    for packet in matrix.packets() {
        assert_eq!(roots::packet_root(packet).unwrap(), *packet.packet_root());
    }
    assert_eq!(
        roots::review_coverage_root(
            matrix.candidate(),
            matrix.candidate().origin_root(),
            &matrix.coverage().coverage_root,
            matrix.obligations(),
            matrix.carried(),
            matrix.packets(),
            matrix.delta().map(|delta| delta.delta_root()),
        )
        .unwrap(),
        matrix.review_coverage_root().clone()
    );
    let evaluation = ReviewGate::evaluate(&matrix, &support::complete_chains(&matrix))
        .unwrap()
        .evaluation;
    assert_eq!(
        roots::finding_batch_root(
            matrix.candidate().candidate_root(),
            matrix.review_coverage_root(),
            evaluation.open_findings(),
        )
        .unwrap(),
        evaluation.finding_batch_root().clone()
    );
    assert_eq!(
        roots::evaluation_root(&evaluation).unwrap(),
        evaluation.evaluation_root().clone()
    );

    assert_eq!(
        roots::correction_decision_root(&d('7'), &d('8'), &d('9'), &d('0'), &d('3'))
            .unwrap()
            .as_str(),
        expected[11].1
    );
    let mut finding = StructuredReviewFindingV1 {
        obligation_key: CoverageObligationKeyV1::ReviewGoalContract,
        obligation_root: d('3'),
        severity: FindingSeverity::Major,
        summary: support::text("Goal omits offline success"),
        finding_root: d('0'),
    };
    finding.finding_root = roots::finding_root(&finding).unwrap();
    assert_eq!(finding.finding_root.as_str(), expected[12].1);

    assert_complete_chain_fact_sensitivity();
}

#[derive(Clone)]
struct ChainFacts {
    plan_semantic: Sha256Digest,
    plan_claim: Sha256Digest,
    coverage: Sha256Digest,
    current_binding: Sha256Digest,
    obligation: Sha256Digest,
    read_claim: Sha256Digest,
    event: Sha256Digest,
    event_binding: Sha256Digest,
    planning_state: Sha256Digest,
}

type ChainMutation = (fn(&mut ChainFacts), Vec<usize>);

fn assert_complete_chain_fact_sensitivity() {
    let base = ChainFacts {
        plan_semantic: support::digest('0'),
        plan_claim: support::digest('1'),
        coverage: support::digest('2'),
        current_binding: support::digest('3'),
        obligation: support::digest('4'),
        read_claim: support::digest('5'),
        event: support::digest('6'),
        event_binding: support::digest('7'),
        planning_state: support::digest('8'),
    };
    let base_roots = complete_chain_roots(&base);
    let mutations: [ChainMutation; 9] = [
        (
            |facts: &mut ChainFacts| facts.plan_semantic = support::digest('a'),
            vec![0, 1, 3, 4, 5, 6, 7, 8, 9],
        ),
        (
            |facts: &mut ChainFacts| facts.plan_claim = support::digest('b'),
            vec![0, 3, 4, 5, 6, 7, 8, 9],
        ),
        (
            |facts: &mut ChainFacts| facts.coverage = support::digest('c'),
            vec![0, 3, 4, 5, 6, 7, 8, 9],
        ),
        (
            |facts: &mut ChainFacts| facts.current_binding = support::digest('d'),
            vec![1, 3, 4, 5, 6, 7, 8, 9],
        ),
        (
            |facts: &mut ChainFacts| facts.obligation = support::digest('e'),
            vec![2, 3, 4, 5, 6, 7, 8, 9],
        ),
        (
            |facts: &mut ChainFacts| facts.read_claim = support::digest('f'),
            vec![2, 3, 4, 5, 6, 7, 8, 9],
        ),
        (
            |facts: &mut ChainFacts| facts.event = support::digest('a'),
            vec![1, 3, 4, 5, 6, 7, 8, 9],
        ),
        (
            |facts: &mut ChainFacts| facts.event_binding = support::digest('b'),
            vec![1, 3, 4, 5, 6, 7, 8, 9],
        ),
        (
            |facts: &mut ChainFacts| facts.planning_state = support::digest('c'),
            vec![1, 3, 4, 5, 6, 7, 8, 9],
        ),
    ];
    for (mutate, changed_layers) in mutations {
        let mut facts = base.clone();
        mutate(&mut facts);
        let mutated = complete_chain_roots(&facts);
        for (index, (before, after)) in base_roots.iter().zip(&mutated).enumerate() {
            if changed_layers.contains(&index) {
                assert_ne!(
                    before, after,
                    "semantic fact omitted from root layer {index}"
                );
            } else {
                assert_eq!(
                    before, after,
                    "semantic fact leaked into root layer {index}"
                );
            }
        }
    }
}

// Literal and sensitivity witnesses use production roots over plain typed values.
fn complete_chain_roots(facts: &ChainFacts) -> [Sha256Digest; 10] {
    use crate::review::{
        HumanPublicationApprovalV1, ReviewCandidateRefV1, ReviewEvaluationV1, ReviewLensV1,
        ReviewObligationRowV1, ReviewPacketObligationV1, ReviewPacketResultV1, ReviewPacketV1,
        ReviewPassedObligationV1, ReviewRiskClassV1, ReviewSatisfactionModeV1,
        ReviewSatisfactionV1, ReviewSlotKeyV1, ReviewSlotRoleV1,
    };
    // Explicit plain root inputs only: no Planning origin, native source,
    // admitted result, owner evaluation or publication capability is acquired.
    let key = CoverageObligationKeyV1::ReviewGoalContract;
    let slot = ReviewSlotKeyV1 {
        lens: ReviewLensV1::Coverage,
        role: ReviewSlotRoleV1::Primary,
    };
    let author = actor("author-A");
    let reviewer = actor("reviewer-A");
    let plan_ref = PlanRef {
        plan_id: PlanId::new("P").unwrap(),
        revision: Revision::new(2).unwrap(),
    };
    let candidate_root =
        roots::candidate_root(&facts.plan_semantic, &facts.plan_claim, &facts.coverage).unwrap();
    let origin_root = roots::origin_root(
        &plan_ref,
        &facts.plan_semantic,
        &facts.event,
        &author,
        &facts.planning_state,
        &facts.event_binding,
        &facts.current_binding,
    )
    .unwrap();
    let candidate = ReviewCandidateRefV1 {
        participant_basis: None,
        project_id: support::project().id,
        plan_id: plan_ref.plan_id.clone(),
        revision: plan_ref.revision,
        candidate_root: candidate_root.clone(),
        plan_semantic_digest: facts.plan_semantic.clone(),
        plan_claim_root: facts.plan_claim.clone(),
        coverage_root: facts.coverage.clone(),
        origin_root: origin_root.clone(),
        planning_state_root: facts.planning_state.clone(),
        workspace_binding_digest: facts.current_binding.clone(),
        author,
    };
    let mut row = ReviewObligationRowV1 {
        key: key.clone(),
        obligation_root: facts.obligation.clone(),
        read_claims: vec![crate::ClaimRefV1 {
            key: crate::ClaimKey::PlanGoal,
            root: facts.read_claim.clone(),
        }],
        risk: ReviewRiskClassV1::Standard,
        required_slots: vec![slot],
        root: support::digest('0'),
    };
    row.root = roots::obligation_row_root(&row).unwrap();
    let mut packet = ReviewPacketV1 {
        packet_root: support::digest('0'),
        candidate_root: candidate_root.clone(),
        origin_root: origin_root.clone(),
        slot,
        obligations: vec![ReviewPacketObligationV1 {
            key: key.clone(),
            obligation_root: facts.obligation.clone(),
            read_claims: row.read_claims.clone(),
            row_root: row.root.clone(),
        }],
    };
    packet.packet_root = roots::packet_root(&packet).unwrap();
    let coverage_root = roots::review_coverage_root(
        &candidate,
        &origin_root,
        &facts.coverage,
        std::slice::from_ref(&row),
        &[],
        std::slice::from_ref(&packet),
        None,
    )
    .unwrap();
    let mut result = ReviewPacketResultV1 {
        identity: None,
        schema_version: 1,
        candidate_root: candidate_root.clone(),
        review_coverage_root: coverage_root.clone(),
        packet_root: packet.packet_root.clone(),
        slot,
        reviewer: reviewer.clone(),
        sequence: 1,
        previous_result_root: None,
        passed_obligations: vec![ReviewPassedObligationV1 {
            obligation_key: key.clone(),
            obligation_root: facts.obligation.clone(),
        }],
        findings: vec![],
        result_root: support::digest('0'),
    };
    result.result_root = roots::result_root(&result).unwrap();
    let mut satisfaction = ReviewSatisfactionV1 {
        identity: None,
        obligation_key: key,
        obligation_root: facts.obligation.clone(),
        slot,
        reviewer,
        source_candidate_root: candidate_root.clone(),
        source_result_root: result.result_root.clone(),
        mode: ReviewSatisfactionModeV1::Fresh,
        satisfaction_root: support::digest('0'),
    };
    satisfaction.satisfaction_root = roots::satisfaction_root(&satisfaction).unwrap();
    let satisfaction_root = satisfaction.satisfaction_root.clone();
    let finding_batch_root =
        roots::finding_batch_root(&candidate_root, &coverage_root, &[]).unwrap();
    let mut evaluation = ReviewEvaluationV1 {
        sources: vec![],
        candidate_root: candidate_root.clone(),
        review_coverage_root: coverage_root.clone(),
        satisfactions: vec![satisfaction],
        open_findings: vec![],
        missing: vec![],
        ready_for_publication: true,
        finding_batch_root: finding_batch_root.clone(),
        evaluation_root: support::digest('0'),
    };
    evaluation.evaluation_root = roots::evaluation_root(&evaluation).unwrap();
    let approval = HumanPublicationApprovalV1 {
        actor: actor("human-A"),
        candidate_root: candidate_root.clone(),
        review_coverage_root: coverage_root.clone(),
        statement: support::text("Publish P@2"),
    };
    let publication_root =
        roots::publication_decision_root(&approval, &evaluation, &facts.current_binding).unwrap();
    [
        candidate_root,
        origin_root,
        row.root,
        packet.packet_root,
        coverage_root,
        result.result_root,
        satisfaction_root,
        finding_batch_root,
        evaluation.evaluation_root,
        publication_root,
    ]
}

fn test_root(value: serde_json::Value) -> Sha256Digest {
    let bytes = keelume_model::canonicalize_json_value_v1(&value).unwrap();
    Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(bytes))).unwrap()
}

fn actor(session: &str) -> ActorRef {
    ActorRef {
        session_id: ActorId::new(session).unwrap(),
        agent_id: None,
    }
}

fn independent_digest(bytes: &str) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes.as_bytes()))
}

#[test]
fn delta_projection_contract() {
    assert_eq!(
        format!("sha256:{:x}", Sha256::digest(DELTA_PREIMAGE.as_bytes())),
        "sha256:a86dc6ee0e5d853dd6536fc7c6fde05a1e2615509c70f6e563e61604d8e91d70"
    );
    let project = support::project();
    let previous_candidate = support::integration_plan();
    let previous = support::matrix_values(&project, &previous_candidate);
    let mut candidate = previous_candidate.clone();
    candidate.requirements[0].title = support::text("Changed requirement title");
    let current = support::matrix_values(&project, &candidate);
    // Pure delta-root input, not a completed origin or compiler carry decision.
    let mut delta = crate::ReviewDeltaV1 {
        old_candidate_root: previous.candidate.candidate_root.clone(),
        new_candidate_root: current.candidate.candidate_root.clone(),
        coverage_comparison: crate::CoverageCompiler::compare(
            crate::CoverageInputV1 {
                project: project.clone(),
                candidate: previous_candidate,
            },
            crate::CoverageInputV1 { project, candidate },
        )
        .unwrap(),
        carried: vec![],
        fresh: vec![],
        removed: vec![],
        delta_root: support::digest('0'),
        stats: crate::ReviewStatsV1::default(),
    };
    delta.delta_root = roots::delta_root(&delta).unwrap();
    assert_delta_projection_is_complete(&delta);
}

fn assert_delta_projection_is_complete(delta: &crate::ReviewDeltaV1) {
    assert_eq!(
        roots::delta_root(delta).unwrap(),
        delta.delta_root().clone()
    );
    // Only the first assertion above calls the production delta root.
    // These field mutations preserve the original test-owned schema witness.
    let baseline = format!("sha256:{:x}", Sha256::digest(DELTA_PREIMAGE.as_bytes()));
    for (index, field) in [
        "old_candidate_root",
        "new_candidate_root",
        "old_coverage_root",
        "new_coverage_root",
        "old_active_root",
        "new_active_root",
        "direct_changed",
        "affected",
        "fresh",
        "carried_satisfaction_roots",
        "removed",
    ]
    .into_iter()
    .enumerate()
    {
        let mut value = serde_json::from_str::<serde_json::Value>(DELTA_PREIMAGE).unwrap();
        value[field] = serde_json::json!({"test_owned_mutation": index});
        let bytes = keelume_model::canonicalize_json_value_v1(&value).unwrap();
        assert_ne!(format!("sha256:{:x}", Sha256::digest(bytes)), baseline);
    }
}

#[test]
fn assert_planning_wire_literals() {
    for (wire, expected) in [
        (
            REVISE_COMMAND,
            "sha256:da24ffa516b0f3b9a8184628ee891623bbe87a98805f51882e8e76d42477fcca",
        ),
        (
            REVISE_REQUEST,
            "sha256:c3936c97cc68135b66409d034edab6e85bc5afdee85682560bbb296817f00e3d",
        ),
        (
            REVISE_EVENT,
            "sha256:56cc217d40e4836058b63221f79709972860eb46618e92a29912a12d77e2b4de",
        ),
        (
            APPROVE_COMMAND,
            "sha256:059ad6c5dda843f5ca067c448e575e6cd17ea8bc8c9430a7e343378b03040266",
        ),
        (
            APPROVE_REQUEST,
            "sha256:7c23a5120cafc1a6f3f12168196bf105e39bc5b0b28859a957f4bc23246b35dc",
        ),
        (
            APPROVE_EVENT,
            "sha256:c9fe7a4d61f70bdf9691eb3ebed92dd5f04329a39befb0b1915ee0ceb9ac04d9",
        ),
    ] {
        assert_eq!(
            format!("sha256:{:x}", Sha256::digest(wire.as_bytes())),
            expected
        );
    }

    for (command, request, event) in [
        (REVISE_COMMAND, REVISE_REQUEST, REVISE_EVENT),
        (APPROVE_COMMAND, APPROVE_REQUEST, APPROVE_EVENT),
    ] {
        let command: Value = serde_json::from_str(command).unwrap();
        let request: Value = serde_json::from_str(request).unwrap();
        let event: Value = serde_json::from_str(event).unwrap();
        assert_eq!(request["command"], command);
        assert_eq!(
            request["command"]["authorization"]["workspace_binding_digest"],
            request["workspace_binding_digest"]
        );
        assert_eq!(
            event["authorization_workspace_binding_digest"],
            event["workspace_binding_digest"]
        );

        let mut missing_nested = request.clone();
        missing_nested["command"]["authorization"]
            .as_object_mut()
            .unwrap()
            .remove("workspace_binding_digest");
        assert_ne!(missing_nested["command"], command);
        let mut changed_nested = request;
        changed_nested["command"]["authorization"]["workspace_binding_digest"] =
            json!(support::digest('9'));
        assert_ne!(
            changed_nested["command"]["authorization"]["workspace_binding_digest"],
            changed_nested["workspace_binding_digest"]
        );

        let mut missing_flat = event.clone();
        missing_flat
            .as_object_mut()
            .unwrap()
            .remove("authorization_workspace_binding_digest");
        assert!(missing_flat["authorization_workspace_binding_digest"].is_null());
        let mut changed_flat = event.clone();
        changed_flat["authorization_workspace_binding_digest"] = json!(support::digest('9'));
        assert_ne!(
            changed_flat["authorization_workspace_binding_digest"],
            changed_flat["workspace_binding_digest"]
        );
        let mut changed_common = event;
        changed_common["workspace_binding_digest"] = json!(support::digest('8'));
        assert_ne!(
            changed_common["authorization_workspace_binding_digest"],
            changed_common["workspace_binding_digest"]
        );
    }
}

#[test]
fn assert_correction_projection_is_complete() {
    assert_eq!(
        format!(
            "sha256:{:x}",
            Sha256::digest(CORRECTION_PREIMAGE.as_bytes())
        ),
        "sha256:867a74e18b3b684e90443ac0dd7822cf8a5f91d976c769efe8d9761ea92a6901"
    );

    let base = roots::correction_decision_root(
        &support::digest('7'),
        &support::digest('8'),
        &support::digest('9'),
        &support::digest('0'),
        &support::digest('3'),
    )
    .unwrap();
    assert_eq!(
        base.as_str(),
        "sha256:867a74e18b3b684e90443ac0dd7822cf8a5f91d976c769efe8d9761ea92a6901"
    );
    let fields = [
        [
            support::digest('1'),
            support::digest('8'),
            support::digest('9'),
            support::digest('0'),
            support::digest('3'),
        ],
        [
            support::digest('7'),
            support::digest('1'),
            support::digest('9'),
            support::digest('0'),
            support::digest('3'),
        ],
        [
            support::digest('7'),
            support::digest('8'),
            support::digest('1'),
            support::digest('0'),
            support::digest('3'),
        ],
        [
            support::digest('7'),
            support::digest('8'),
            support::digest('9'),
            support::digest('1'),
            support::digest('3'),
        ],
        [
            support::digest('7'),
            support::digest('8'),
            support::digest('9'),
            support::digest('0'),
            support::digest('1'),
        ],
    ];
    for values in fields {
        assert_ne!(
            roots::correction_decision_root(
                &values[0], &values[1], &values[2], &values[3], &values[4]
            )
            .unwrap(),
            base
        );
    }
}

// Independently calculated Python JSON/SHA256 preimages; not generated by Engine.
const DECLARED_INITIAL_PREIMAGE: &str = r#"{"algorithm":"keelume-declared-participant-basis-v2","content_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","generation_id":"sha256:1111111111111111111111111111111111111111111111111111111111111111","participants":[{"declared_reference":"Org/Author","role":"preparer","source_operation_epoch":1,"source_operation_id":"sha256:3333333333333333333333333333333333333333333333333333333333333333","target":{"content_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","kind":"candidate_content"}}],"previous_root":null,"protocol":"keelume/1","schema_version":2}"#;
const DECLARED_INITIAL_ROOT: &str =
    r#"sha256:64fb556fdc0f9027ebe9ba96e8e546d17342b421f36a920819df3a296cb01ea2"#;
const DECLARED_INITIAL_FULL: &str = r#"{"content_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","generation_id":"sha256:1111111111111111111111111111111111111111111111111111111111111111","participants":[{"declared_reference":"Org/Author","role":"preparer","source_operation_epoch":1,"source_operation_id":"sha256:3333333333333333333333333333333333333333333333333333333333333333","target":{"content_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","kind":"candidate_content"}}],"previous_root":null,"protocol":"keelume/1","root":"sha256:64fb556fdc0f9027ebe9ba96e8e546d17342b421f36a920819df3a296cb01ea2","schema_version":2}"#;
const DECLARED_SUCCESSOR_PREIMAGE: &str = r#"{"algorithm":"keelume-declared-participant-basis-v2","content_root":"sha256:4444444444444444444444444444444444444444444444444444444444444444","generation_id":"sha256:1111111111111111111111111111111111111111111111111111111111111111","participants":[{"declared_reference":"Org/Author","role":"preparer","source_operation_epoch":1,"source_operation_id":"sha256:3333333333333333333333333333333333333333333333333333333333333333","target":{"content_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","kind":"candidate_content"}},{"declared_reference":"Org/Worker","role":"contributor","source_operation_epoch":1,"source_operation_id":"sha256:5555555555555555555555555555555555555555555555555555555555555555","target":{"attempt_id":"A1","kind":"attempt"}}],"previous_root":"sha256:64fb556fdc0f9027ebe9ba96e8e546d17342b421f36a920819df3a296cb01ea2","protocol":"keelume/1","schema_version":2}"#;
const DECLARED_SUCCESSOR_ROOT: &str =
    r#"sha256:b779d4e83e40087163796fa772495c7b5362c9c547f0b03802c9e68df126a31e"#;
const DECLARED_SUCCESSOR_FULL: &str = r#"{"content_root":"sha256:4444444444444444444444444444444444444444444444444444444444444444","generation_id":"sha256:1111111111111111111111111111111111111111111111111111111111111111","participants":[{"declared_reference":"Org/Author","role":"preparer","source_operation_epoch":1,"source_operation_id":"sha256:3333333333333333333333333333333333333333333333333333333333333333","target":{"content_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","kind":"candidate_content"}},{"declared_reference":"Org/Worker","role":"contributor","source_operation_epoch":1,"source_operation_id":"sha256:5555555555555555555555555555555555555555555555555555555555555555","target":{"attempt_id":"A1","kind":"attempt"}}],"previous_root":"sha256:64fb556fdc0f9027ebe9ba96e8e546d17342b421f36a920819df3a296cb01ea2","protocol":"keelume/1","root":"sha256:b779d4e83e40087163796fa772495c7b5362c9c547f0b03802c9e68df126a31e","schema_version":2}"#;
const DECLARED_SHRINK_PREIMAGE: &str = r#"{"algorithm":"keelume-declared-participant-basis-v2","content_root":"sha256:4444444444444444444444444444444444444444444444444444444444444444","generation_id":"sha256:1111111111111111111111111111111111111111111111111111111111111111","participants":[{"declared_reference":"Org/Worker","role":"contributor","source_operation_epoch":1,"source_operation_id":"sha256:5555555555555555555555555555555555555555555555555555555555555555","target":{"attempt_id":"A1","kind":"attempt"}}],"previous_root":"sha256:64fb556fdc0f9027ebe9ba96e8e546d17342b421f36a920819df3a296cb01ea2","protocol":"keelume/1","schema_version":2}"#;
const DECLARED_SHRINK_ROOT: &str =
    r#"sha256:6b941fa0538145eb56f925c1b48a0cfe1971ff748fd3e6c63498084ddd3a4129"#;
const DECLARED_SHRINK_FULL: &str = r#"{"content_root":"sha256:4444444444444444444444444444444444444444444444444444444444444444","generation_id":"sha256:1111111111111111111111111111111111111111111111111111111111111111","participants":[{"declared_reference":"Org/Worker","role":"contributor","source_operation_epoch":1,"source_operation_id":"sha256:5555555555555555555555555555555555555555555555555555555555555555","target":{"attempt_id":"A1","kind":"attempt"}}],"previous_root":"sha256:64fb556fdc0f9027ebe9ba96e8e546d17342b421f36a920819df3a296cb01ea2","protocol":"keelume/1","root":"sha256:6b941fa0538145eb56f925c1b48a0cfe1971ff748fd3e6c63498084ddd3a4129","schema_version":2}"#;

// NG-001 common-provider witnesses. These tests construct only typed declared
// values and never call the retired frozen_origin or owner event adapters.
fn declared_generation(digit: char) -> keelume_model::GenerationId {
    keelume_model::GenerationId::new(format!("sha256:{}", digit.to_string().repeat(64))).unwrap()
}

fn declared_ref(value: &str) -> keelume_model::DeclaredRef {
    keelume_model::DeclaredRef::new(value).unwrap()
}

fn declared_author() -> keelume_model::DeclaredContributionV1 {
    keelume_model::DeclaredContributionV1 {
        declared_reference: declared_ref("Org/Author"),
        role: keelume_model::DeclaredContributionRoleV1::Preparer,
        source_operation_epoch: keelume_model::OperationEpoch::new(1).unwrap(),
        source_operation_id: support::digest('3'),
        target: keelume_model::DeclaredContributionTargetV1::CandidateContent {
            content_root: support::digest('2'),
        },
    }
}

fn declared_worker() -> keelume_model::DeclaredContributionV1 {
    keelume_model::DeclaredContributionV1 {
        declared_reference: declared_ref("Org/Worker"),
        role: keelume_model::DeclaredContributionRoleV1::Contributor,
        source_operation_epoch: keelume_model::OperationEpoch::new(1).unwrap(),
        source_operation_id: support::digest('5'),
        target: keelume_model::DeclaredContributionTargetV1::Attempt {
            attempt_id: keelume_model::AttemptId::new("A1").unwrap(),
        },
    }
}

fn declared_initial() -> crate::identity::DeclaredParticipantBasisV1 {
    crate::identity::DeclaredParticipantBasisV1::extend(
        declared_generation('1'),
        None,
        support::digest('2'),
        vec![declared_author()],
    )
    .unwrap()
}

#[test]
fn declared_basis_is_deterministic_and_add_only() {
    use crate::identity::DeclaredParticipantBasisV1 as Basis;
    let generation = declared_generation('1');
    let original = declared_initial();
    let mut new_role = declared_author();
    new_role.role = keelume_model::DeclaredContributionRoleV1::Implementer;
    let mut new_operation = declared_author();
    new_operation.source_operation_id = support::digest('6');
    let mut new_epoch = declared_author();
    new_epoch.source_operation_epoch = keelume_model::OperationEpoch::new(2).unwrap();
    let mut new_target = declared_author();
    new_target.target = keelume_model::DeclaredContributionTargetV1::Attempt {
        attempt_id: keelume_model::AttemptId::new("A1").unwrap(),
    };
    let mut additions = vec![
        declared_worker(),
        new_role,
        new_operation,
        new_epoch,
        new_target,
    ];
    let next = Basis::extend(
        generation.clone(),
        Some(&original),
        support::digest('4'),
        additions.clone(),
    )
    .unwrap();
    additions.reverse();
    additions.extend(additions.clone());
    additions.push(declared_author());
    assert_eq!(
        Basis::extend(
            generation.clone(),
            Some(&original),
            support::digest('4'),
            additions
        )
        .unwrap(),
        next
    );
    assert_eq!(original.participants(), &[declared_author()]);
    assert_eq!(
        next.participants().len(),
        6,
        "same ref does not erase distinct provenance rows"
    );
    assert!(next.participants().contains(&declared_author()));
    let encoded: Vec<_> = next
        .participants()
        .iter()
        .map(|row| keelume_model::canonicalize_json_value_v1(&json!(row)).unwrap())
        .collect();
    assert!(encoded.windows(2).all(|pair| pair[0] < pair[1]));
    let empty_addition = Basis::extend(
        generation.clone(),
        Some(&next),
        support::digest('7'),
        vec![],
    )
    .unwrap();
    assert_eq!(empty_addition.participants(), next.participants());
    assert_eq!(empty_addition.previous_root(), Some(next.root()));
    let duplicate_addition = Basis::extend(
        generation.clone(),
        Some(&next),
        support::digest('7'),
        vec![declared_author(), declared_worker()],
    )
    .unwrap();
    assert_eq!(duplicate_addition, empty_addition);
    empty_addition
        .validate_successor(Some(&next), &generation, &support::digest('7'), &[])
        .unwrap();
    let empty = Basis::extend(generation.clone(), None, support::digest('8'), vec![]).unwrap();
    assert!(
        empty.participants().is_empty(),
        "empty set is not owner author admission"
    );
    assert_eq!(
        Basis::from_json(&serde_json::to_vec(&empty).unwrap()).unwrap(),
        empty
    );
    assert!(
        Basis::extend(
            declared_generation('9'),
            Some(&original),
            support::digest('4'),
            vec![]
        )
        .is_err()
    );
}

#[test]
fn declared_basis_binds_generation_content_previous_and_provenance() {
    use crate::identity::DeclaredParticipantBasisV1 as Basis;
    let original = declared_initial();
    let next = Basis::extend(
        declared_generation('1'),
        Some(&original),
        support::digest('4'),
        vec![declared_worker()],
    )
    .unwrap();
    assert_eq!(
        independent_digest(DECLARED_INITIAL_PREIMAGE),
        DECLARED_INITIAL_ROOT
    );
    assert_eq!(
        independent_digest(DECLARED_SUCCESSOR_PREIMAGE),
        DECLARED_SUCCESSOR_ROOT
    );
    assert_eq!(original.root().as_str(), DECLARED_INITIAL_ROOT);
    assert_eq!(next.root().as_str(), DECLARED_SUCCESSOR_ROOT);
    assert_eq!(
        keelume_model::canonicalize_json_value_v1(&json!(&original)).unwrap(),
        DECLARED_INITIAL_FULL.as_bytes()
    );
    assert_eq!(
        keelume_model::canonicalize_json_value_v1(&json!(&next)).unwrap(),
        DECLARED_SUCCESSOR_FULL.as_bytes()
    );
    assert_eq!(
        Basis::from_json(DECLARED_INITIAL_FULL.as_bytes()).unwrap(),
        original
    );
    assert_eq!(
        Basis::from_json(DECLARED_SUCCESSOR_FULL.as_bytes()).unwrap(),
        next
    );
    assert_eq!(next.generation_id(), &declared_generation('1'));
    assert_eq!(next.content_root(), &support::digest('4'));
    assert_eq!(next.previous_root(), Some(original.root()));
    next.validate_successor(
        Some(&original),
        &declared_generation('1'),
        &support::digest('4'),
        &[declared_worker()],
    )
    .unwrap();
    assert_ne!(
        Basis::extend(
            declared_generation('9'),
            None,
            support::digest('2'),
            vec![declared_author()]
        )
        .unwrap()
        .root(),
        original.root()
    );
    assert_ne!(
        Basis::extend(
            declared_generation('1'),
            None,
            support::digest('9'),
            vec![declared_author()]
        )
        .unwrap()
        .root(),
        original.root()
    );
    assert_ne!(
        Basis::extend(
            declared_generation('1'),
            Some(&original),
            support::digest('2'),
            vec![]
        )
        .unwrap()
        .root(),
        original.root()
    );
    let author = declared_author();
    for changed in {
        let mut reference = author.clone();
        reference.declared_reference = declared_ref("Org/Other");
        let mut role = author.clone();
        role.role = keelume_model::DeclaredContributionRoleV1::Contributor;
        let mut operation = author.clone();
        operation.source_operation_id = support::digest('9');
        let mut epoch = author.clone();
        epoch.source_operation_epoch = keelume_model::OperationEpoch::new(2).unwrap();
        let mut target_root = author.clone();
        target_root.target = keelume_model::DeclaredContributionTargetV1::CandidateContent {
            content_root: support::digest('9'),
        };
        let mut target_kind = author.clone();
        target_kind.target = keelume_model::DeclaredContributionTargetV1::Attempt {
            attempt_id: keelume_model::AttemptId::new("A1").unwrap(),
        };
        [reference, role, operation, epoch, target_root, target_kind]
    } {
        assert_ne!(
            Basis::extend(
                declared_generation('1'),
                None,
                support::digest('2'),
                vec![changed]
            )
            .unwrap()
            .root(),
            original.root()
        );
    }
    let mut other_attempt = declared_worker();
    other_attempt.target = keelume_model::DeclaredContributionTargetV1::Attempt {
        attempt_id: keelume_model::AttemptId::new("A2").unwrap(),
    };
    assert_ne!(
        Basis::extend(
            declared_generation('1'),
            Some(&original),
            support::digest('4'),
            vec![other_attempt]
        )
        .unwrap()
        .root(),
        next.root()
    );
    for field in [
        "protocol",
        "schema_version",
        "generation_id",
        "previous_root",
        "content_root",
        "participants",
        "root",
    ] {
        let mut value = json!(&original);
        value.as_object_mut().unwrap().remove(field);
        assert!(
            Basis::from_json(&serde_json::to_vec(&value).unwrap()).is_err(),
            "missing {field}"
        );
    }
    for (field, invalid) in [
        ("protocol", json!("keelume-ng/2")),
        ("schema_version", json!(3)),
        ("generation_id", Value::Null),
        ("generation_id", json!("not-a-digest")),
        ("previous_root", json!(false)),
        ("previous_root", json!("not-a-digest")),
        ("content_root", Value::Null),
        ("participants", Value::Null),
        ("root", json!(support::digest('9'))),
    ] {
        let mut value = json!(&original);
        value[field] = invalid;
        assert!(
            Basis::from_json(&serde_json::to_vec(&value).unwrap()).is_err(),
            "{field}"
        );
    }
    for role in ["preparer", "implementer", "contributor"] {
        let mut row = declared_author();
        row.role = match role {
            "preparer" => keelume_model::DeclaredContributionRoleV1::Preparer,
            "implementer" => keelume_model::DeclaredContributionRoleV1::Implementer,
            _ => keelume_model::DeclaredContributionRoleV1::Contributor,
        };
        let basis = Basis::extend(
            declared_generation('1'),
            None,
            support::digest('2'),
            vec![row],
        )
        .unwrap();
        let mut value = json!(&basis);
        value["participants"][0]["role"] = json!({role: null});
        assert!(
            Basis::from_json(&serde_json::to_vec(&value).unwrap()).is_err(),
            "unit-enum object syntax must not normalize with the original valid root"
        );
    }
    for field in ["actor", "executor", "source", "locator", "proof", "courier"] {
        let mut value = json!(&original);
        value[field] = Value::Null;
        assert!(
            Basis::from_json(&serde_json::to_vec(&value).unwrap()).is_err(),
            "{field}"
        );
    }
    let encoded = serde_json::to_string(&original).unwrap();
    for (original_key, duplicate_key) in [
        (
            r#""schema_version":2"#,
            r#""schema_version":2,"schema_version":2"#,
        ),
        (
            r#""previous_root":null"#,
            r#""previous_root":null,"previous_\u0072oot":null"#,
        ),
        (
            r#""kind":"candidate_content""#,
            r#""kind":"candidate_content","kind":"candidate_content""#,
        ),
    ] {
        let duplicate = encoded.replacen(original_key, duplicate_key, 1);
        assert_ne!(duplicate, encoded);
        assert!(Basis::from_json(duplicate.as_bytes()).is_err());
    }
    let mut duplicate_rows = json!(&original);
    duplicate_rows["participants"] = json!([declared_author(), declared_author()]);
    assert_eq!(
        Basis::from_json(&serde_json::to_vec(&duplicate_rows).unwrap()).unwrap_err(),
        "declared_participant_order"
    );
    let mut reversed_rows = json!(&next);
    reversed_rows["participants"]
        .as_array_mut()
        .unwrap()
        .reverse();
    assert_eq!(
        Basis::from_json(&serde_json::to_vec(&reversed_rows).unwrap()).unwrap_err(),
        "declared_participant_order"
    );
}

#[test]
fn declared_basis_rejects_rehashed_shrink_and_wrong_predecessor() {
    use crate::identity::DeclaredParticipantBasisV1 as Basis;
    let original = declared_initial();
    let generation = declared_generation('1');
    let next = Basis::extend(
        generation.clone(),
        Some(&original),
        support::digest('4'),
        vec![declared_worker()],
    )
    .unwrap();
    // Build a root-consistent wire value independently of the production
    // constructor. Pure decoding succeeds, but actual predecessor validation
    // must refuse the missing recorded author.
    assert_eq!(
        independent_digest(DECLARED_SHRINK_PREIMAGE),
        DECLARED_SHRINK_ROOT
    );
    let decoded = Basis::from_json(DECLARED_SHRINK_FULL.as_bytes()).unwrap();
    assert_eq!(decoded.root().as_str(), DECLARED_SHRINK_ROOT);
    assert_eq!(decoded.participants(), &[declared_worker()]);
    assert_eq!(decoded.previous_root(), Some(original.root()));
    assert!(
        decoded
            .validate_successor(
                Some(&original),
                &generation,
                &support::digest('4'),
                &[declared_worker()]
            )
            .is_err()
    );
    let wrong_previous = Basis::extend(
        generation.clone(),
        None,
        support::digest('9'),
        vec![declared_author()],
    )
    .unwrap();
    assert!(
        next.validate_successor(
            Some(&wrong_previous),
            &generation,
            &support::digest('4'),
            &[declared_worker()]
        )
        .is_err()
    );
    assert!(
        next.validate_successor(
            None,
            &generation,
            &support::digest('4'),
            &[declared_worker()]
        )
        .is_err()
    );
    assert!(
        next.validate_successor(
            Some(&original),
            &declared_generation('9'),
            &support::digest('4'),
            &[declared_worker()]
        )
        .is_err()
    );
    assert!(
        next.validate_successor(
            Some(&original),
            &generation,
            &support::digest('9'),
            &[declared_worker()]
        )
        .is_err()
    );
    assert!(
        next.validate_successor(Some(&original), &generation, &support::digest('4'), &[])
            .is_err(),
        "decoded additions must match owner command, not the supplied basis itself"
    );
    let mut wrong_operation = declared_worker();
    wrong_operation.source_operation_id = support::digest('9');
    assert!(
        next.validate_successor(
            Some(&original),
            &generation,
            &support::digest('4'),
            &[wrong_operation]
        )
        .is_err()
    );
    // A self-consistent fresh root cannot reset the actual recorded lineage.
    let reset = Basis::extend(
        generation.clone(),
        None,
        support::digest('4'),
        vec![declared_worker()],
    )
    .unwrap();
    assert!(
        reset
            .validate_successor(
                Some(&original),
                &generation,
                &support::digest('4'),
                &[declared_worker()]
            )
            .is_err()
    );
    assert_eq!(original, declared_initial(), "all validation is immutable");
}

#[test]
fn declared_exclusion_uses_exact_refs_and_owner_supplied_exclusions() {
    use crate::identity::{
        DeclaredParticipantBasisV1 as Basis, declared_reference_is_excluded as excluded,
    };
    let generation = declared_generation('1');
    let first = declared_initial();
    let second = Basis::extend(
        generation.clone(),
        None,
        support::digest('4'),
        vec![declared_worker()],
    )
    .unwrap();
    for name in ["Org/Author", "Org/Worker"] {
        assert!(excluded(&generation, &declared_ref(name), &[&first, &second], &[]).unwrap());
    }
    for name in ["org/Author", "Org/author", "Org/Author/Child", "Org/Other"] {
        assert!(
            !excluded(&generation, &declared_ref(name), &[&first, &second], &[]).unwrap(),
            "only complete strings compare, not namespaces or session-like prefixes"
        );
    }
    let used_slot = declared_ref("Review/One");
    let pass_reviewer = declared_ref("Review/Pass");
    let human = declared_ref("Human/Approver");
    let additional = vec![used_slot.clone(), pass_reviewer.clone(), human.clone()];
    for reference in &additional {
        assert!(!excluded(&generation, reference, &[&first, &second], &[]).unwrap());
        assert!(excluded(&generation, reference, &[&first, &second], &additional).unwrap());
    }
    assert!(
        excluded(
            &generation,
            &used_slot,
            &[],
            &[used_slot.clone(), used_slot.clone()]
        )
        .unwrap()
    );
    assert!(!excluded(&generation, &declared_ref("review/One"), &[], &additional).unwrap());
    assert!(
        !excluded(&generation, &declared_ref("Unused"), &[], &[]).unwrap(),
        "not excluded is not proof of a mandatory author or owner review eligibility"
    );
    let foreign = Basis::extend(
        declared_generation('9'),
        None,
        support::digest('4'),
        vec![declared_worker()],
    )
    .unwrap();
    for bases in [vec![&foreign], vec![&first, &foreign]] {
        assert_eq!(
            excluded(
                &generation,
                &declared_ref("Org/Author"),
                &bases,
                &[declared_ref("Org/Author")]
            )
            .unwrap_err(),
            "declared_participant_generation_mismatch",
            "neither an earlier participant match nor an extra exclusion hides a foreign basis"
        );
    }
    assert_eq!(first.participants(), &[declared_author()]);
    assert_eq!(
        second.participants(),
        &[declared_worker()],
        "PASS reviewers and approvers are not rewritten as contributors"
    );
}

#[test]
fn review_and_transport_do_not_change_production_participation() {
    use crate::identity::{
        DeclaredParticipantBasisV1 as Basis, declared_reference_is_excluded as excluded,
    };
    let generation = declared_generation('1');
    let original = declared_initial();
    let before = serde_json::to_vec(&original).unwrap();
    let reviewer = declared_ref("Review/One");
    for courier in [
        declared_ref("Courier/One"),
        declared_ref("Courier/Two"),
        declared_ref("Org/Author"),
    ] {
        // A synthetic owner keeps the two declared review/audit references
        // separately. Neither is an argument to basis construction.
        let audit = json!({"reviewer_reference": reviewer, "courier_reference": courier});
        assert_eq!(audit["reviewer_reference"], json!("Review/One"));
        assert!(
            !excluded(&generation, &reviewer, &[&original], &[]).unwrap(),
            "repeat/correction of a review does not by itself create production authorship"
        );
        assert_eq!(
            excluded(&generation, &courier, &[&original], &[]).unwrap(),
            courier == declared_ref("Org/Author"),
            "a courier already recorded as producer stays excluded"
        );
        assert_eq!(serde_json::to_vec(&original).unwrap(), before);
    }
    let mut contribution = declared_worker();
    contribution.declared_reference = reviewer.clone();
    let next = Basis::extend(
        generation.clone(),
        Some(&original),
        support::digest('4'),
        vec![contribution.clone()],
    )
    .unwrap();
    assert!(excluded(&generation, &reviewer, &[&next], &[]).unwrap());
    assert!(next.participants().contains(&declared_author()));
    assert!(next.participants().contains(&contribution));
    assert_ne!(next.root(), original.root());
    assert_eq!(serde_json::to_vec(&original).unwrap(), before);
    let retained = Basis::extend(
        generation.clone(),
        Some(&next),
        support::digest('6'),
        vec![],
    )
    .unwrap();
    assert_eq!(retained.participants(), next.participants());
    assert!(excluded(&generation, &reviewer, &[&retained], &[]).unwrap());
    // This is the common retention primitive, not execution of Abort,
    // continue_from, review correction, slots or release owner policy.
}
