//! P16b: a withdrawal can follow the wrong decision across a branch merge.

use super::fixture::{DEC2, Demo, put, ruling};
use super::planned::{decide, rebase_demo};
use super::{WITH_PASS, codes, receipts, taken, with_run};
use serde_json::json;

fn withdrawal_target(demo: &Demo, accepted: bool) -> String {
    let target = decide(demo, "approve", "demo", &[]);
    if accepted {
        rebase_demo(demo);
    }
    target
}

#[test]
fn p16b_a_withdrawal_can_bind_a_new_or_previously_accepted_decision() {
    for accepted in [false, true] {
        let demo = Demo::new("p16b", false, |_| {});
        let target = withdrawal_target(&demo, accepted);
        decide(&demo, "withdraw", &target, &[]);
        let report = with_run(&demo, &[]).report(0);
        assert_eq!(report["findings"], json!([]));
        assert_eq!(taken(&demo), "emit.py\n");
        assert_eq!(receipts(&demo.dir.join(".keelume")).len(), 1);
    }
}

#[test]
fn p16b_a_mismatched_withdrawal_alone_blocks_execution_even_with_evidence() {
    for accepted in [false, true] {
        let demo = Demo::new("p16b-mismatch", false, |_| {});
        // Neither decision is needed to authorize this change.
        let target = withdrawal_target(&demo, accepted);
        let root = demo.dir.join(".keelume");

        // Keep the receipt local whether or not the target is already in the base.
        with_run(&demo, &[]).report(0);
        assert_eq!(taken(&demo), "emit.py\n");
        let saved = receipts(&root);
        assert_eq!(saved.len(), 1);

        let stale = ruling("DEC-0002", "withdraw", &target, None, &"0".repeat(64));
        put(&demo, DEC2, &stale);
        let no_history = ["--no-auto-receipts"];
        let missing = with_run(&demo, &no_history).report(2);
        let imported = with_run(&demo, &[&no_history[..], &WITH_PASS].concat()).report(1);
        let reused = with_run(&demo, &[]).report(1);
        assert_eq!(missing["verdict"], "INCOMPLETE");
        assert_eq!(missing["inputs"], json!([]));
        assert_eq!(imported["inputs"][0]["source"], "unbound_import");
        assert_eq!(reused["inputs"][0]["source"], "automatic_receipt");
        for report in [missing, imported, reused] {
            assert_eq!(codes(&report, "findings"), ["withdrawal_mismatch DEC-0002"]);
            assert_eq!(report["execution"]["run"], "blocked");
            assert_eq!(report["execution"]["checks"], json!([]));
        }
        assert_eq!(taken(&demo), "");
        assert_eq!(receipts(&root), saved);
    }
}
