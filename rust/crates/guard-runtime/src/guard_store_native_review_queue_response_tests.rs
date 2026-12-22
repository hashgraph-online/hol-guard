use serde_json::{json, Value};

use super::super::{LookupAsk, REPLY_BUDGET_BYTES};
use super::*;

#[test]
fn malformed_calls_are_refused() {
    let mut missing = args(json!({}));
    missing.remove("review");
    assert!(invalid(delegate(&missing)));
    let mut unknown = query(shell());
    unknown["kind"] = json!("review_request");
    assert!(invalid(delegate(&args(json!({"review": unknown})))));
    assert!(invalid(delegate(&args(json!({"hint": "hint"})))));
    assert!(invalid(delegate(&args(
        json!({"hint": {"deadline_left_ms": 2_350, "paused": {}}})
    ))));
    assert!(invalid(delegate(&args(
        json!({"hint": {"deadline_left_ms": -1}})
    ))));
    assert!(invalid(delegate(&args(json!({"silent": "yes"})))));
    assert!(invalid(delegate(&args(
        json!({"hint": {"deadline_left_ms": 2_350, "connector": local_cli()}})
    ))));
    assert!(invalid(delegate(&args(
        json!({"connector_lookup": "acme"})
    ))));
    let mut extra = launch();
    extra["shell"] = json!("/bin/sh");
    assert!(invalid(delegate(&args(json!({"connector_lookup": extra})))));
    assert!(invalid(delegate(&args(json!({
        "silent": true,
        "claude_notice": true,
        "integrity_key_b64": "a2V5",
        "integrity_key_id": "kid",
    })))));
    let mut unreadable = query(shell());
    unreadable["result"] = json!("review");
    // A well-formed call whose review cannot be built names that apart.
    assert!(matches!(
        delegate(&args(json!({"review": unreadable}))),
        Err(StoreError::Invalid(
            "native_guard_store_review_request_refused"
        ))
    ));
}

/// A Guard home with no daemon token: the link is left unsigned.
pub(super) const NO_TOKEN_HOME: &str = "/nonexistent/hol-guard";

pub(super) fn stored_reply() -> Value {
    json!({
        "request_id": "req1",
        "row": {"request_id": "req1", "approval_url": "http://127.0.0.1:4781/requests/req1"},
    })
}

#[test]
fn a_paused_review_is_rendered_with_its_stored_row() {
    let reply = delegate(&args(json!({"respond": {"paused_review": {}}})))
        .unwrap()
        .with_response(stored_reply(), NO_TOKEN_HOME);
    assert_eq!(reply["row"], stored_reply()["row"]);
    assert!(reply["response"].to_string().contains("Deletes files."));
    assert_eq!(
        reply["response"]["approval_center_url"],
        "http://127.0.0.1:4781/approvals"
    );
    assert_eq!(reply["response"]["prompted"], true);
    assert!(reply.get("connector_setup").is_none());
}

#[test]
fn a_connector_review_answers_the_agent_with_its_setup_text() {
    let call = unrecognised(json!({"respond": {"paused_review": {}}}));
    let reply = looked_up(&call, 10_000, local_cli())
        .unwrap()
        .with_response(stored_reply(), NO_TOKEN_HOME);
    // The setup text replaces the verdict's reason for the agent only.
    let text = reply["response"].to_string();
    assert!(
        text.contains("`acme` (local CLI) on this device."),
        "{text}"
    );
    assert!(!text.contains("Deletes files."), "{text}");
    let setup = &reply["connector_setup"];
    assert_eq!(setup["name"], "acme");
    assert_eq!(setup["is_local"], true);
    assert_eq!(
        setup["verdict_fields"],
        json!({"reason": setup["setup_reason"]})
    );
    assert!(setup["setup_reason"]
        .as_str()
        .is_some_and(|reason| text.contains(reason)));
}

#[test]
fn a_local_row_only_an_exact_always_releases_keeps_the_review_text() {
    let mut call = unrecognised(json!({"respond": {"paused_review": {}}}));
    call["review"]["review_binding"] = Value::Null;
    call["review"]["exact_token"] = json!("exact-1");
    let reply = looked_up(&call, 10_000, local_cli())
        .unwrap()
        .with_response(stored_reply(), NO_TOKEN_HOME);
    assert!(reply["response"].to_string().contains("Deletes files."));
    assert_eq!(reply["connector_setup"]["setup_reason"], Value::Null);
    assert!(reply["connector_setup"].get("verdict_fields").is_none());
    assert_eq!(reply["connector_setup"]["name"], "acme");
}

#[test]
fn a_silent_block_is_rendered_with_its_stored_row() {
    let delegated = delegate(&args(json!({
        "silent": true,
        "respond": {"silent_review_block": {"ask": false, "home_dir": "/home/u"}},
    })))
    .unwrap();
    let reply = delegated.with_response(stored_reply(), NO_TOKEN_HOME);
    let response = &reply["response"];
    assert_eq!(response["prompted"], false);
    assert_eq!(response["blocked_request_mode"], "safe-alternative");
}

#[test]
fn the_facts_an_older_resident_renders_from_are_ignored() {
    // The daemon keeps naming them so an older resident still queues the
    // review; this call renders from the review and its own lookup.
    let delegated = delegate(&args(json!({
        "silent": true,
        "respond": {"silent_review_block": {
            "ask": false,
            "home_dir": "/home/u",
            "setup_reason": "Set up lanectl first.",
            "retry_reuses_approval": true,
            "exact_action_allowable": true,
            "connector_is_local": true,
        }},
    })))
    .unwrap();
    let reply = delegated.with_response(stored_reply(), NO_TOKEN_HOME);
    assert!(!reply["response"]
        .to_string()
        .contains("Set up lanectl first."));
    let paused = delegate(&args(json!({
        "respond": {"paused_review": {"reason": "Set up lanectl first."}},
    })))
    .unwrap();
    let reply = paused.with_response(stored_reply(), NO_TOKEN_HOME);
    assert!(!reply["response"]
        .to_string()
        .contains("Set up lanectl first."));
}

#[test]
fn a_response_that_would_not_fit_the_reply_frame_is_left_to_the_hook() {
    let mut reply = stored_reply();
    // The row alone fits; with the rendered response it would not.
    reply["row"]["raw_command_text"] = json!("y".repeat(REPLY_BUDGET_BYTES - 200));
    let delegated = delegate(&args(json!({
        "respond": {"paused_review": {}},
    })))
    .unwrap();
    assert_eq!(delegated.with_response(reply.clone(), NO_TOKEN_HOME), reply);
}

#[test]
fn a_reply_without_its_row_or_a_respond_carries_no_response() {
    let read_back = json!({"request_id": "req1", "row_error": "native_guard_store_invalid"});
    let delegated = delegate(&args(json!({"respond": {"paused_review": {}}}))).unwrap();
    assert_eq!(
        delegated.with_response(read_back.clone(), NO_TOKEN_HOME),
        read_back
    );
    let plain = delegate(&args(json!({}))).unwrap();
    assert_eq!(
        plain.with_response(stored_reply(), NO_TOKEN_HOME),
        stored_reply()
    );
}

#[test]
fn a_respond_that_does_not_match_the_call_is_refused() {
    let silent_facts = json!({"ask": false, "home_dir": "/home/u"});
    assert!(invalid(delegate(&args(
        json!({"respond": "paused_review"})
    ))));
    assert!(invalid(delegate(&args(json!({
        "respond": {"approval_card": {}},
    })))));
    assert!(invalid(delegate(&args(json!({
        "silent": true,
        "respond": {"silent_review_block": {"home_dir": "/home/u"}},
    })))));
    // A silent block answers only a silent queue, and a paused review only a prompted one.
    assert!(invalid(delegate(&args(json!({
        "respond": {"silent_review_block": silent_facts},
    })))));
    assert!(invalid(delegate(&args(json!({
        "silent": true,
        "respond": {"paused_review": {}},
    })))));
}

#[test]
fn the_lookup_never_waits_into_the_writes_reserve() {
    for (busy_timeout_ms, lookup_ms) in [(5_000, 250), (400, 50), (351, 1), (350, 1), (1, 1)] {
        let store: guard_contracts::GuardStoreRequestV1 = serde_json::from_value(json!({
            "schema": "guard-store-request.v1",
            "request_id": "store-1",
            "store_path": "/home/u/.hol-guard/guard.db",
            "guard_home": "/home/u/.hol-guard",
            "method": METHOD,
            "source": "local",
            "busy_timeout_ms": busy_timeout_ms,
            "args": {},
        }))
        .unwrap();
        let ask: LookupAsk = serde_json::from_value(launch()).unwrap();
        assert_eq!(ask.request(&store).busy_timeout_ms, lookup_ms);
    }
}

#[test]
fn a_call_with_no_time_past_the_writes_reserve_skips_the_lookup() {
    let mut asked = false;
    let delegated = super::super::delegate(METHOD, &unrecognised(json!({})), None, 350, |_| {
        asked = true;
        None
    })
    .unwrap();

    assert!(!asked);
    assert_eq!(delegated.args["request"]["queue_group_id"], Value::Null);
    let delegated = looked_up(&unrecognised(json!({})), 351, local_cli()).unwrap();
    assert_eq!(
        delegated.args["request"]["queue_group_id"],
        local_cli()["queue_group_id"]
    );
}

#[path = "guard_store_native_review_queue_live_wait_tests.rs"]
mod live_wait_tests;
