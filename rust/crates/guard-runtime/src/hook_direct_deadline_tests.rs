use super::super::defer::settled_too_late;
use super::super::{evaluate, HookDirectRequestV1};
use super::{allowed_payload, deferred, drain, lane, Lane, HOME};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

/// Whether an answer settled `elapsed_ms` after its request arrived, with
/// `budget_ms` to answer in, is too late.
fn late(budget_ms: u64, elapsed_ms: u64) -> bool {
    let started = Instant::now();
    settled_too_late(
        started,
        budget_ms,
        started + Duration::from_millis(elapsed_ms),
    )
}

#[test]
fn an_answer_inside_the_budget_and_its_margin_is_in_time() {
    assert!(!late(750, 0));
    assert!(!late(750, 699));
}

#[test]
fn an_answer_within_the_margin_of_the_budget_is_too_late() {
    assert!(late(750, 700));
    assert!(late(750, 750));
    assert!(late(750, 4_000));
}

#[test]
fn a_short_budget_keeps_most_of_itself_for_the_answer() {
    // A quarter of 40 ms, not the full 50 ms margin, which would leave none.
    assert!(!late(40, 29));
    assert!(late(40, 30));
}

fn claude_request(lane: &Lane, budget_ms: u64, session: &str) -> HookDirectRequestV1 {
    let mut payload = allowed_payload(lane);
    payload["session_id"] = Value::String(session.to_owned());
    HookDirectRequestV1 {
        harness: "claude-code".to_owned(),
        guard_home: lane.fixture.root.to_str().unwrap().to_owned(),
        home_dir: Some(HOME.to_owned()),
        workspace: None,
        deadline_budget_ms: Some(budget_ms),
        deadline_at_unix_micros: None,
        emergency_safe_only: false,
        lifecycle_only: false,
        include_worker_route: false,
        include_worker_continuation: false,
        via_daemon: false,
        payload,
    }
}

fn answer(lane: &Lane, request: HookDirectRequestV1) -> Value {
    serde_json::from_slice(&evaluate(request, &lane.fixture.store).unwrap()).unwrap()
}

/// The session files the loop and fan-out stops count in.
fn counted_sessions(lane: &Lane) -> usize {
    let directory = Path::new(&lane.fixture.root)
        .join("native-runtime")
        .join("session-cascade.v1");
    fs::read_dir(directory).map_or(0, |entries| entries.flatten().count())
}

#[test]
fn an_answer_in_time_is_counted_and_recorded() {
    let lane = lane("deadline-in-time", serde_json::json!({}));
    let result = answer(&lane, claude_request(&lane, 9_000, "in-time"));
    assert_eq!(result["outcome"], "answer", "{result}");
    assert_eq!(counted_sessions(&lane), 1);
    assert_eq!(drain(&lane, None)["records"].as_array().unwrap().len(), 1);
}

#[test]
fn an_answer_settled_after_the_bridge_gave_up_is_left_to_the_daemon() {
    let lane = lane("deadline-missed", serde_json::json!({}));
    // No direct answer is settled inside a millisecond.
    let mut request = claude_request(&lane, 1, "late");
    request.deadline_at_unix_micros = Some(1);
    let result = answer(&lane, request);
    assert_eq!(deferred(&result), "direct_hook_deadline_missed");
    // The daemon counts and records the call; the resident keeps none of it.
    assert_eq!(counted_sessions(&lane), 0);
    assert!(drain(&lane, None)["records"].as_array().unwrap().is_empty());
}
