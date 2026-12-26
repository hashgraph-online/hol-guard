use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::super::tests::facts;
use super::super::{defer, Commits, ResidentRelayAuthority, RESULT_SCHEMA};
use super::ready_answer;
use crate::mcp_relay_lane::{Kick, LaneKick};
use crate::mcp_relay_ready::MCP_RELAY_READY_SCHEMA;

/// Answers each kick with `answer` and counts them.
struct FakeKick {
    answer: Kick,
    kicks: std::rc::Rc<std::cell::Cell<usize>>,
}

impl LaneKick for FakeKick {
    fn kick(&mut self, _deadline: Instant) -> Kick {
        self.kicks.set(self.kicks.get() + 1);
        self.answer
    }
}

fn kicked(answer: Kick) -> (ResidentRelayAuthority, std::rc::Rc<std::cell::Cell<usize>>) {
    let kicks = std::rc::Rc::default();
    let authority = ResidentRelayAuthority {
        facts: Some(facts()),
        resident: None,
        feed: None,
        page_loads: false,
        unfed: Default::default(),
        clean: Default::default(),
        first_click: super::super::first_click::FirstClick::of_launch(false),
        commits: Commits::default(),
        kick: None,
        warming: false,
        report: None,
        inline_available: false,
        inline_answer: None,
        page: Default::default(),
    }
    .with_kick(Box::new(FakeKick {
        answer,
        kicks: std::rc::Rc::clone(&kicks),
    }));
    (authority, kicks)
}

fn bytes(value: Value) -> Vec<u8> {
    serde_json::to_vec(&value).unwrap()
}

fn deferred(reason: &str) -> Vec<u8> {
    bytes(json!({"schema": RESULT_SCHEMA, "outcome": "defer", "reason": reason}))
}

fn budget() -> Instant {
    Instant::now() + Duration::from_millis(250)
}

#[test]
fn a_lane_defer_the_daemon_took_is_retried() {
    let (mut authority, kicks) = kicked(Kick::Requested);
    assert!(authority.rekick(Some(deferred("direct_lane_unbound").as_slice()), budget()));
    assert!(authority.rekick(
        Some(deferred("mcp_relay_harness_unbound").as_slice()),
        budget()
    ));
    assert_eq!(kicks.get(), 2);
}

#[test]
fn other_answers_are_refused_without_a_retry() {
    let (mut authority, kicks) = kicked(Kick::Requested);
    assert!(!authority.rekick(None, budget()));
    assert!(!authority.rekick(Some(deferred("mcp_relay_policy_need").as_slice()), budget()));
    assert!(!authority.rekick(
        Some(deferred("direct_lane_unsupported").as_slice()),
        budget()
    ));
    assert!(!authority.rekick(Some(&b"not json"[..]), budget()));
    assert_eq!(kicks.get(), 0);
    // A daemon that refused or was unreachable within the kick interval is
    // not waited on.
    for answer in [Kick::Refused, Kick::DaemonUnreachable, Kick::Skipped] {
        let (mut authority, kicks) = kicked(answer);
        assert!(!authority.rekick(Some(deferred("direct_lane_unbound").as_slice()), budget()));
        assert_eq!(kicks.get(), 1);
    }
}

/// The lane closes while the daemon republishes its snapshot: the ACK is
/// withdrawn before the next one is written. A daemon that took a request
/// within the kick interval is not asked again, and the call is decided again
/// after a pause until the retry budget is spent, rather than refused at once.
#[test]
fn a_lane_closed_for_a_republish_is_retried_within_the_budget() {
    let (mut authority, kicks) = kicked(Kick::Pending);
    let missing = deferred("direct_lane_ack_missing");
    let deadline = Instant::now() + Duration::from_secs(1);
    let started = Instant::now();
    let mut retries = 0;
    while authority.rekick(Some(missing.as_slice()), deadline) {
        retries += 1;
        assert!(retries < 100, "the budget bounds the retries");
    }
    assert!(retries >= 2, "the call waits for the lane to reopen");
    assert!(started.elapsed() >= Duration::from_millis(50));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(kicks.get(), retries + 1);
    // A spent budget refuses at once.
    let started = Instant::now();
    assert!(!authority.rekick(Some(missing.as_slice()), Instant::now()));
    assert!(started.elapsed() < Duration::from_millis(25));
}

/// An approval re-signs the store a moment before the daemon republishes the
/// generation it signed at. The call waits for the republish without asking
/// the daemon, with or without a kick, until its deadline is spent.
#[test]
fn a_store_signed_ahead_of_the_published_generation_is_waited_on() {
    let republishing = deferred("mcp_relay_saved_policy_republishing");
    for kick in [true, false] {
        let (mut authority, kicks) = kicked(Kick::Refused);
        if !kick {
            authority.kick = None;
        }
        let deadline = Instant::now() + Duration::from_millis(400);
        let mut retries = 0;
        while authority.rekick(Some(republishing.as_slice()), deadline) {
            retries += 1;
            assert!(retries < 10, "the deadline bounds the wait");
        }
        // A slow scheduler may let fewer retries fit, so only waiting at all
        // and stopping by the deadline are asserted, not a count or a time.
        assert!(retries >= 1, "the call waits for the republish");
        assert_eq!(kicks.get(), 0);
        assert!(!authority.rekick(Some(republishing.as_slice()), Instant::now()));
    }
    // Only a republish in flight waits: a store the resident cannot verify
    // is refused at once.
    let (mut authority, _) = kicked(Kick::Requested);
    let unverifiable = deferred("mcp_relay_saved_policy_unverifiable");
    assert!(!authority.rekick(Some(unverifiable.as_slice()), budget()));
}

#[test]
fn without_a_kick_a_deferral_is_never_retried() {
    let (mut authority, _) = kicked(Kick::Requested);
    authority.kick = None;
    assert!(!authority.rekick(Some(deferred("direct_lane_unbound").as_slice()), budget()));
}

#[test]
fn only_the_first_call_of_a_warming_session_waits_for_the_lane() {
    let (mut authority, kicks) = kicked(Kick::Requested);
    authority.warm_up_within(Duration::from_millis(150));
    assert_eq!(kicks.get(), 0, "a session that started ready never waits");
    let mut authority = authority.warming(true);
    let started = Instant::now();
    authority.warm_up_within(Duration::from_millis(150));
    assert!(started.elapsed() >= Duration::from_millis(150));
    assert!(kicks.get() >= 1);
    assert!(!authority.warming);
    let asked = kicks.get();
    authority.warm_up_within(Duration::from_millis(150));
    assert_eq!(kicks.get(), asked);
}

#[test]
fn a_refusing_daemon_ends_the_warm_up_but_a_pending_kick_does_not() {
    let (authority, kicks) = kicked(Kick::Refused);
    let mut authority = authority.warming(true);
    let started = Instant::now();
    authority.warm_up_within(Duration::from_secs(5));
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(kicks.get(), 1);
    let (authority, kicks) = kicked(Kick::Pending);
    let mut authority = authority.warming(true);
    let started = Instant::now();
    authority.warm_up_within(Duration::from_millis(150));
    assert!(started.elapsed() >= Duration::from_millis(150));
    assert!(kicks.get() >= 1);
}

#[test]
fn a_catalog_report_is_pending_until_the_resident_records_it() {
    let (mut authority, _) = kicked(Kick::Requested);
    let started = Instant::now();
    authority.report_server(&[json!({"name": "read"})]);
    assert!(
        started.elapsed() < Duration::from_millis(250),
        "the report never blocks the relay loop"
    );
    assert!(authority.report.is_some(), "no resident recorded it yet");
    authority.facts = None;
    authority.report = None;
    authority.report_server(&[json!({"name": "read"})]);
    assert!(authority.report.is_none(), "without facts nothing is sent");
}

#[test]
fn a_lane_no_wait_can_clear_ends_the_warm_up_at_once() {
    let (mut authority, kicks) = kicked(Kick::Requested);
    authority.facts = None;
    let mut authority = authority.warming(true);
    let started = Instant::now();
    authority.warm_up_within(Duration::from_secs(5));
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(kicks.get(), 0);
}

#[test]
fn the_probe_names_why_it_could_not_ask() {
    let mut unbound = ResidentRelayAuthority {
        facts: None,
        resident: None,
        feed: None,
        page_loads: false,
        unfed: Default::default(),
        clean: Default::default(),
        first_click: super::super::first_click::FirstClick::of_launch(false),
        commits: Commits::default(),
        kick: None,
        warming: false,
        report: None,
        inline_available: false,
        inline_answer: None,
        page: Default::default(),
    };
    let deadline = Instant::now() + Duration::from_millis(200);
    assert_eq!(
        unbound.lane_ready(deadline),
        Err(defer::FACTS_UNAVAILABLE.to_owned())
    );
    assert_eq!(unbound.lane_workspace(), None);
    let (mut unreachable, _) = kicked(Kick::Requested);
    assert!(unreachable.lane_workspace().is_some());
    assert_eq!(
        unreachable.lane_ready(deadline),
        Err(defer::RESIDENT_UNREACHABLE.to_owned())
    );
}

#[test]
fn the_readiness_answer_is_ready_or_a_code() {
    let answer = |value: Value| ready_answer(&bytes(value));
    assert_eq!(
        answer(json!({"schema": MCP_RELAY_READY_SCHEMA, "ready": true})),
        Ok(())
    );
    assert_eq!(
        answer(
            json!({"schema": MCP_RELAY_READY_SCHEMA, "ready": false, "reason": "direct_lane_unbound"})
        ),
        Err("direct_lane_unbound".to_owned())
    );
    for invalid in [
        json!({"schema": "other", "ready": true}),
        json!({"schema": MCP_RELAY_READY_SCHEMA}),
        json!({"schema": MCP_RELAY_READY_SCHEMA, "ready": false, "reason": "Not A Code"}),
        json!({"schema": MCP_RELAY_READY_SCHEMA, "ready": false}),
    ] {
        assert_eq!(answer(invalid), Err(defer::REPLY_INVALID.to_owned()));
    }
    assert_eq!(ready_answer(b"{"), Err(defer::REPLY_INVALID.to_owned()));
}
