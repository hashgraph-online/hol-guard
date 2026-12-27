use super::*;
use serde_json::json;

fn converge(
    deadline: Instant,
    call: impl FnMut(Value, Duration, Option<&RegistrationReceipt>) -> Option<Map<String, Value>>,
) -> bool {
    super::converge(deadline, call).is_ok()
}

#[test]
fn a_snapshot_covers_only_settled_workspaces_and_proven_fileless_overlays() {
    for (acknowledged, covered, pending, expected) in [
        (true, false, false, true),
        (true, true, true, true),
        (true, false, true, false),
        (false, true, false, false),
    ] {
        let reply = json!({ "workspace_preparation": {
            "acknowledged": acknowledged,
            "covered_by_ack": covered,
            "overlay_pending": pending,
        } });
        assert_eq!(ready(reply.as_object().unwrap()), expected);
    }
}

#[test]
fn previous_library_replies_work_and_invalid_facts_fail_closed() {
    assert!(ready(json!({"prepared": true}).as_object().unwrap()));
    assert!(!ready(json!({"prepared": false}).as_object().unwrap()));
    for facts in [
        Value::Null,
        json!({"acknowledged": true, "covered_by_ack": true}),
        json!({"acknowledged": true, "covered_by_ack": true, "overlay_pending": "false"}),
    ] {
        let reply = json!({"prepared": true, "workspace_preparation": facts});
        assert!(!ready(reply.as_object().unwrap()));
    }
}

fn observation(
    acknowledged: bool,
    pending: bool,
    error: Option<&str>,
    streak: u64,
) -> Map<String, Value> {
    json!({
        "workspace_preparation": {
            "acknowledged": acknowledged,
            "covered_by_ack": false,
            "overlay_pending": pending,
        },
        "workspace_convergence": {
            "closed": false,
            "can_wait": true,
            "can_nudge": true,
            "last_error": error,
            "resident_failure_streak": streak,
            "remaining_ms": 1_500,
        },
    })
    .as_object()
    .unwrap()
    .clone()
}

#[test]
fn the_daemon_waits_then_nudges_until_the_overlay_is_acknowledged() {
    let mut replies = [
        observation(true, true, None, 0),
        observation(
            true,
            true,
            Some("native_policy_snapshot_resident_changed"),
            1,
        ),
        observation(true, false, None, 0),
    ]
    .into_iter();
    let mut steps = Vec::new();
    assert!(converge(
        Instant::now() + Duration::from_secs(3),
        |step, _, receipt| {
            assert!(receipt.is_none());
            steps.push(step);
            replies.next()
        }
    ));
    assert_eq!(steps[0], json!({"action":"begin"}));
    assert_eq!(steps[1], json!({"action":"wait","wait_ms":500}));
    assert_eq!(steps[2], json!({"action":"retry","wait_ms":500}));
    assert_eq!(steps.len(), 3);
}

fn registration_observation(receipt: Value, ready: bool) -> Map<String, Value> {
    let mut reply = observation(true, !ready, None, 0);
    reply.insert("workspace_registration".into(), json!({"receipt": receipt}));
    reply
}

#[test]
fn a_ready_reply_cannot_drop_or_replace_the_wait_receipt() {
    let first = json!({"publisher": "a".repeat(32), "workspace": "/first"});
    let changed = json!({"publisher": "a".repeat(32), "workspace": "/second"});
    for stale in [
        observation(true, false, None, 0),
        registration_observation(changed, true),
    ] {
        let mut replies = [registration_observation(first.clone(), false), stale].into_iter();
        let mut actions = Vec::new();
        assert!(!converge(
            Instant::now() + Duration::from_secs(3),
            |step, _, _| {
                actions.push(step["action"].clone());
                replies.next()
            }
        ));
        assert_eq!(actions, ["begin", "wait", "begin"]);
    }
}

#[test]
fn only_the_daemon_restarts_registration_after_a_publisher_change() {
    let first =
        json!({"publisher": "0123456789abcdef0123456789abcdef", "workspace": "/workspace"});
    let replacement =
        json!({"publisher": "fedcba9876543210fedcba9876543210", "workspace": "/workspace"});
    let mut replies = [
        registration_observation(first.clone(), false),
        // A replacement can already have an ACK, but the daemon must
        // establish registration with that publisher before using it.
        registration_observation(Value::Null, true),
        registration_observation(replacement.clone(), false),
        registration_observation(replacement.clone(), false),
        registration_observation(replacement.clone(), true),
    ]
    .into_iter();
    let mut expected = [
        ("begin", Value::Null),
        ("wait", first),
        ("begin", Value::Null),
        ("wait", replacement.clone()),
        ("retry", replacement),
    ]
    .into_iter();
    assert!(converge(
        Instant::now() + Duration::from_secs(3),
        |step, _, receipt| {
            let (action, expected_receipt) = expected.next().unwrap();
            assert_eq!(step["action"], action);
            assert_eq!(json!(receipt), expected_receipt);
            replies.next()
        }
    ));
    assert!(expected.next().is_none());
}

#[test]
fn hooks_preserve_the_previous_workers_prepared_and_refused_envelopes() {
    for reply in [
        Map::new(),
        json!({"fail_safe":{"reason_code":"native_policy_not_ready"}})
            .as_object()
            .unwrap()
            .clone(),
    ] {
        let mut calls = 0;
        let result = prepare_hook(Instant::now(), |action, _, receipt| {
            calls += 1;
            assert_eq!(action, json!({"action":"begin"}));
            assert!(receipt.is_none());
            Some(reply.clone())
        });
        let result = result.unwrap();
        assert_eq!(result.reply, reply);
        assert!(!result.observed_workspace_policy);
        assert_eq!(calls, 1);
    }
}

#[test]
fn hooks_return_ready_or_render_the_terminal_observation_without_another_call() {
    let refusal = json!({"fail_safe":{
        "reason":"HOL Guard could not prepare the native policy safely. This is usually temporary. Retry this action.",
        "reason_code":"native_policy_not_ready",
        "policy_failure":{"last_error":"native_client_timed_out","resident_failure_streak":4},
    }})
    .as_object()
    .unwrap()
    .clone();
    let contract: Value =
        serde_json::from_str(crate::hook_fail_closed_envelopes::ENVELOPES).unwrap();
    for key in ["reason", "reason_code"] {
        assert_eq!(
            contract["library_refusals"]["prepare"][key],
            refusal["fail_safe"][key]
        );
    }
    for (last_observation, expected) in [
        (observation(true, false, None, 0), Map::new()),
        (
            observation(false, true, Some("native_client_timed_out"), 4),
            refusal.clone(),
        ),
    ] {
        let refused = !expected.is_empty();
        let mut replies = [observation(false, true, None, 0), last_observation].into_iter();
        let mut steps = Vec::new();
        let result = prepare_hook(Instant::now() + Duration::from_secs(2), |action, _, _| {
            steps.push(action);
            replies.next()
        });
        let result = result.unwrap();
        assert_eq!(result.reply, expected);
        assert_eq!(result.observed_workspace_policy, !refused);
        assert_eq!(steps[0], json!({"action":"begin"}));
        assert_eq!(steps[1], json!({"action":"wait","wait_ms":500}));
        assert_eq!(steps.len(), 2);
    }
}

#[test]
fn an_expired_modern_hook_observation_cannot_become_a_legacy_success() {
    let mut calls = 0;
    let result = prepare_hook(Instant::now(), |action, _, _| {
        calls += 1;
        match action["action"].as_str() {
            Some("begin") => Some(Map::from_iter([(
                "workspace_convergence".into(),
                Value::Null,
            )])),
            _ => panic!("unexpected policy preparation action"),
        }
    });
    assert!(result.is_none());
    assert_eq!(calls, 1);
}

#[test]
fn a_hook_can_use_readiness_delivered_during_its_transport_grace() {
    let mut calls = 0;
    let result = prepare_hook(Instant::now(), |action, _, _| {
        calls += 1;
        assert_eq!(action, json!({"action":"begin"}));
        Some(observation(true, false, None, 0))
    });
    let result = result.unwrap();
    assert!(result.reply.is_empty());
    assert!(result.observed_workspace_policy);
    assert_eq!(calls, 1);
}

#[test]
fn a_terminal_publication_error_stops_without_another_nudge() {
    let mut replies = [
        observation(false, true, None, 0),
        observation(false, true, Some("native_client_timed_out"), 4),
    ]
    .into_iter();
    let mut steps = Vec::new();
    assert!(!converge(
        Instant::now() + Duration::from_secs(3),
        |step, _, _| {
            steps.push(step);
            replies.next()
        }
    ));
    assert_eq!(steps.len(), 2);
}

#[test]
fn terminal_observations_need_only_one_call() {
    let previous = json!({"prepared":true}).as_object().unwrap().clone();
    let malformed = json!({"publisher": "invalid", "workspace": "/workspace"});
    for (reply, ready) in [
        (previous, true),
        (observation(true, false, None, 0), true),
        (registration_observation(Value::Null, true), false),
        (registration_observation(malformed, true), false),
    ] {
        let mut reply = Some(reply);
        assert_eq!(
            converge(Instant::now() + Duration::from_secs(3), |step, _, _| {
                assert_eq!(step, json!({"action":"begin"}));
                Some(reply.take().expect("registration was already attempted"))
            }),
            ready,
        );
    }
    assert!(!converge(Instant::now(), |_, _, _| panic!(
        "expired request called the worker"
    )));
}
