use super::*;
use serde_json::json;
use std::cell::RefCell;

fn post() -> Value {
    json!({"event":"PostToolUse", "harness":"codex", "payload":{"tool_name":"mcp__composio__discover"}})
}

#[test]
fn post_discovery_accepted_activity_retried_no_duplicate() {
    let mut record = post();
    let mut progress = DirectActivityProgress::default();
    let calls = RefCell::new(Vec::new());
    assert!(!submit_with(
        &record,
        &mut progress,
        |_, _, _| {
            calls.borrow_mut().push("discovery");
            EvidenceSubmission::Accepted
        },
        |request| {
            assert_eq!(request.event, "PostToolUse");
            calls.borrow_mut().push("activity-refused");
            EvidenceSubmission::Retryable
        }
    ));
    assert!(progress.pending(&record, true));
    assert!(progress.partial_post(&record, true));
    assert!(record.get(DIRECT_ACTIVITY_RECORDED).is_none());
    assert!(submit_with(
        &record,
        &mut progress,
        |_, _, _| panic!("discovery was accepted already"),
        |_| {
            calls.borrow_mut().push("activity-accepted");
            EvidenceSubmission::Accepted
        }
    ));
    record[DIRECT_ACTIVITY_RECORDED] = json!(true);
    assert!(!progress.pending(&record, true));
    assert!(!progress.partial_post(&record, true));
    assert!(!submit_with(
        &record,
        &mut progress,
        |_, _, _| panic!("already done"),
        |_| panic!("already done")
    ));
    assert_eq!(
        &*calls.borrow(),
        &["discovery", "activity-refused", "activity-accepted"]
    );
}

#[test]
fn discovery_refusal_retains_activity_and_preserves_order() {
    let record = post();
    let mut progress = DirectActivityProgress::default();
    assert!(!submit_with(
        &record,
        &mut progress,
        |_, _, _| EvidenceSubmission::Retryable,
        |_| panic!("activity cannot overtake discovery")
    ));
    assert!(progress.pending(&record, true));
    assert!(!progress.partial_post(&record, true));
    let calls = RefCell::new(Vec::new());
    assert!(submit_with(
        &record,
        &mut progress,
        |_, _, _| {
            calls.borrow_mut().push("discovery");
            EvidenceSubmission::Accepted
        },
        |_| {
            calls.borrow_mut().push("activity");
            EvidenceSubmission::Accepted
        }
    ));
    assert_eq!(&*calls.borrow(), &["discovery", "activity"]);
}

#[test]
fn pre_tool_retry_and_terminal_status_do_not_claim_recorded_activity() {
    let record = json!({"event":"PreToolUse","harness":"claude-code","payload":{"tool_name":"Bash"},
        "receipt":{"decision_id":"receipt-1"}, "harness_response":{"policy_action":"allow"}});
    let mut progress = DirectActivityProgress::default();
    assert!(!submit_with(
        &record,
        &mut progress,
        |_, _, _| panic!("pre has no discovery"),
        |request| {
            assert_eq!(request.receipt_id, Some("receipt-1"));
            assert_eq!(request.policy_action, Some("allow"));
            EvidenceSubmission::Retryable
        }
    ));
    assert!(progress.pending(&record, true));
    assert!(!submit_with(
        &record,
        &mut progress,
        |_, _, _| panic!("pre has no discovery"),
        |_| EvidenceSubmission::Terminal
    ));
    assert!(!progress.pending(&record, true));
    assert!(record.get(DIRECT_ACTIVITY_RECORDED).is_none());
    assert!(!submit_with(
        &record,
        &mut progress,
        |_, _, _| panic!("pre has no discovery"),
        |_| panic!("terminal must not retry")
    ));
}
