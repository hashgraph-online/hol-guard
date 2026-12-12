use super::{
    outcome_code, outcome_slot, DirectHookCounters, HarnessSlot, HARNESS_NAMES, HARNESS_SLOTS,
    OTHER_HARNESS, OUTCOMES, OUTCOME_SLOTS,
};
use crate::hook_direct::{HookDirectDefer, DIRECT_HARNESSES};
use crate::hook_direct_evidence::{
    commit_test_batch, drain, DirectEvidenceQueue, HookDirectEvidenceDrainRequestV1,
};
use crate::policy_store::policy_store_direct_lane::DirectLaneDefer;
use serde_json::{json, Value};
use std::collections::BTreeSet;

#[test]
fn every_harness_name_has_its_own_slot() {
    let names: BTreeSet<&str> = HARNESS_NAMES.iter().copied().collect();
    assert_eq!(names.len(), HARNESS_SLOTS);
    for (slot, name) in HARNESS_NAMES.iter().enumerate().take(OTHER_HARNESS) {
        assert_eq!(HarnessSlot::of(name), HarnessSlot(slot), "{name}");
    }
    for harness in DIRECT_HARNESSES {
        assert_ne!(
            HarnessSlot::of(harness),
            HarnessSlot(OTHER_HARNESS),
            "{harness}"
        );
    }
    assert_eq!(DIRECT_HARNESSES.len(), OTHER_HARNESS);
}

#[test]
fn any_other_harness_string_counts_as_other() {
    for harness in ["", "gemini", "Codex", "codex ", "/usr/bin/codex", "other"] {
        assert_eq!(
            HarnessSlot::of(harness),
            HarnessSlot(OTHER_HARNESS),
            "{harness:?}"
        );
    }
}

#[test]
fn every_outcome_has_its_own_slot_and_code() {
    assert_eq!(OUTCOMES.len(), OUTCOME_SLOTS);
    let mut codes = BTreeSet::new();
    for (slot, outcome) in OUTCOMES.iter().enumerate() {
        assert_eq!(outcome_slot(*outcome), slot, "{outcome:?}");
        assert!(codes.insert(outcome_code(*outcome)), "{outcome:?}");
    }
    assert_eq!(outcome_code(None), "answer");
    assert_eq!(
        outcome_code(Some(HookDirectDefer::Lane(
            DirectLaneDefer::WorkspaceUnknown
        ))),
        "direct_lane_workspace_unknown"
    );
}

#[test]
fn a_snapshot_names_only_the_nonzero_counts() {
    let counters = DirectHookCounters::default();
    assert_eq!(counters.snapshot(), json!({ "by_harness": {} }));
    let lane = Some(HookDirectDefer::Lane(DirectLaneDefer::WorkspaceUnknown));
    counters.record(HarnessSlot::of("codex"), None);
    counters.record(HarnessSlot::of("codex"), None);
    counters.record(HarnessSlot::of("codex"), lane);
    counters.record(
        HarnessSlot::of("gemini"),
        Some(HookDirectDefer::HarnessUnsupported),
    );
    assert_eq!(
        counters.snapshot(),
        json!({ "by_harness": {
            "codex": { "answer": 2, "direct_lane_workspace_unknown": 1 },
            "other": { "direct_hook_harness_unsupported": 1 },
        }})
    );
}

#[test]
fn a_drain_page_carries_the_counters_beside_the_records() {
    let queue = DirectEvidenceQueue::default();
    let request = HookDirectEvidenceDrainRequestV1 {
        guard_home: "/guard".to_owned(),
        max_records: None,
        ack_through: None,
        ack_epoch: None,
    };
    let page: Value = serde_json::from_slice(&drain(&request, &queue, None).unwrap()).unwrap();
    assert_eq!(page["counters"], json!({ "by_harness": {} }));
    assert_eq!(page["records"], json!([]));
    queue
        .counters()
        .record(HarnessSlot::of("cursor"), Some(HookDirectDefer::NotAllow));
    let page: Value = serde_json::from_slice(&drain(&request, &queue, None).unwrap()).unwrap();
    assert_eq!(
        page["counters"],
        json!({ "by_harness": { "cursor": { "direct_hook_not_allow": 1 } } })
    );
    assert_eq!(page["schema"], "guard-hook-direct-evidence.v1");
    assert!(page["epoch"]
        .as_str()
        .is_some_and(|epoch| !epoch.is_empty()));
}

#[test]
fn an_evidence_batch_identifies_the_bounded_counter_projection() {
    let queue = DirectEvidenceQueue::default();
    queue.counters().record(HarnessSlot::of("codex"), None);
    queue.counters().record(
        HarnessSlot::of("unrecognized"),
        Some(HookDirectDefer::NotAllow),
    );
    let home = tempfile::tempdir().unwrap();
    let bytes = commit_test_batch(home.path().to_str().unwrap(), &queue, None).unwrap();
    let batch: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(batch["record_count"], 0);
    assert_eq!(
        batch["counters"],
        json!({
            "schema": "guard-hook-direct-route-counters.v1",
            "by_harness": {"codex": {"answer": 1}, "other": {"direct_hook_not_allow": 1}},
        })
    );
}

fn counted_request(payload: Value) -> crate::hook_direct::HookDirectRequestV1 {
    serde_json::from_value(json!({
        "harness": "omp",
        "guard_home": "/unused",
        "payload": payload,
    }))
    .unwrap()
}

fn answered(
    _request: crate::hook_direct::HookDirectRequestV1,
    _store: &crate::policy_store::PolicySnapshotStore,
) -> Result<Value, HookDirectDefer> {
    Ok(json!({}))
}

#[test]
fn a_sink_receipt_question_is_not_counted_as_a_hook_answer() {
    let root = crate::policy_store::tests::test_root("direct-counters-receipt-only");
    crate::policy_store::tests::install_test_key(&root, 41);
    let store = crate::policy_store::PolicySnapshotStore::new(&root, &"a".repeat(64)).unwrap();
    let hook = json!({ "hook_event_name": "PreToolUse", "tool_name": "bash" });
    let mut receipt_question = hook.clone();
    receipt_question["guard_containment_receipt_only"] = json!(true);
    super::counted(counted_request(receipt_question), &store, answered).unwrap();
    assert_eq!(
        store.direct_evidence().counters().snapshot(),
        json!({ "by_harness": {} })
    );
    super::counted(counted_request(hook), &store, answered).unwrap();
    assert_eq!(
        store.direct_evidence().counters().snapshot(),
        json!({ "by_harness": { "omp": { "answer": 1 } } })
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn the_daemons_own_requests_are_counted_apart_from_the_harness() {
    let counters = DirectHookCounters::default();
    counters.record(HarnessSlot::of("omp"), None);
    counters.record_via_daemon(HarnessSlot::of("omp"), None);
    counters.record_via_daemon(HarnessSlot::of("omp"), None);
    counters.record_via_daemon(
        HarnessSlot::of("omp"),
        Some(HookDirectDefer::Lane(DirectLaneDefer::Unbound)),
    );
    assert_eq!(
        counters.snapshot(),
        json!({
            "by_harness": { "omp": { "answer": 1 } },
            "via_daemon": { "omp": { "answer": 2, "direct_lane_unbound": 1 } },
        })
    );
}
