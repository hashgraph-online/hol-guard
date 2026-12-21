use serde_json::{json, Map, Value};

#[test]
fn standalone_verdict_denies_and_redacts_unsigned_approval_links() {
    let url = "http://127.0.0.1:8080/approval";
    for (verdict, expected_reason) in [
        (
            json!({"decision": "allow", "minimum_action": "allow", "reason": "Allowed"}),
            "HOL Guard could not complete native review safely.",
        ),
        (
            json!({"decision": "deny", "minimum_action": "review", "reason": format!("Approve it here: {url}.")}),
            "Approve it here.",
        ),
    ] {
        let input = json!({"harness": "codex", "verdict": verdict, "approval_url": url});
        let output = super::cli(&serde_json::to_vec(&input).unwrap()).unwrap();
        assert_eq!(output["policy_action"], "block");
        assert_eq!(output["hookSpecificOutput"]["permissionDecision"], "deny");
        assert_eq!(
            output["hookSpecificOutput"]["permissionDecisionReason"],
            expected_reason
        );
        assert!(!output.to_string().contains(url));
    }
}

#[test]
fn standalone_request_rejects_mixed_event_and_verdict_fields() {
    let input = br#"{"harness":"codex","payload":{},"verdict":{},"watch_continue":true}"#;
    assert_eq!(
        super::cli(input).unwrap_err(),
        "hook_unavailable_event_request_invalid"
    );
}

#[test]
fn cli_outage_resolves_the_missing_worker_destination() {
    let params = Map::from_iter([
        ("event_name".into(), json!("PostToolUse")),
        ("reason".into(), json!("Worker unavailable.")),
        (
            "reason_code".into(),
            json!("native_hook_worker_unavailable"),
        ),
    ]);
    let ordinary = super::availability_harness_response("pi-agent", &params).unwrap();
    assert!(!ordinary.contains_key("structured_outage"));
    let mut missing = params;
    missing.insert("missing_worker".to_owned(), json!(true));
    let mut rendered = super::availability_harness_response("pi-agent", &missing).unwrap();
    let mut request = missing.clone();
    request.insert("harness".to_owned(), json!("pi-agent"));
    let input = serde_json::to_vec(&request).unwrap();
    assert_eq!(super::cli(&input).unwrap(), json!(rendered));
    assert_eq!(
        rendered.remove("structured_outage").unwrap(),
        json!({
            "structured_content_mediation": {
                "schema": "guard-structured-content-mediation.v1",
                "action": "withhold",
                "reason_code": "structured_native_edge_unavailable",
            },
        })
    );
    assert_eq!(rendered, ordinary);
    let other = super::availability_harness_response("codex", &missing).unwrap();
    assert_eq!(other["structured_outage"], json!({}));

    missing.insert("delivery".into(), json!(true));
    request.insert("delivery".into(), json!(true));
    let current = super::availability_harness_response("pi-agent", &missing).unwrap();
    let standalone = super::cli(&serde_json::to_vec(&request).unwrap()).unwrap();
    assert_eq!(standalone, json!(current));
    let mut expected = ordinary;
    expected.insert(
        "structured_content_mediation".into(),
        json!({
            "schema": "guard-structured-content-mediation.v1",
            "action": "withhold",
            "reason_code": "structured_native_edge_unavailable"
        }),
    );
    assert_eq!(standalone, json!({"delivery": expected}));
    let delivered = super::availability_harness_response("codex", &missing).unwrap();
    assert!(delivered["delivery"]
        .get("structured_content_mediation")
        .is_none());
    assert!(delivered["delivery"].get("structured_outage").is_none());
}

/// A resident that could not answer leaves the action blocked, and the text
/// tells the agent to retry the same action instead of rewriting a command
/// that did nothing wrong.
#[test]
fn an_unavailable_resident_asks_for_one_retry_of_the_same_action() {
    for harness in ["codex", "claude-code"] {
        let rendered = super::response(harness, "PreToolUse", false, &Map::new())
            .expect("the fallback renders");
        let output = &rendered["hookSpecificOutput"];
        assert_eq!(
            output["permissionDecision"], "deny",
            "{harness}: {rendered}"
        );
        assert_eq!(
            output["permissionDecisionReason"],
            super::UNAVAILABLE_REASON,
            "{harness}: {rendered}"
        );
        assert_eq!(rendered["policy_action"], "block", "{harness}: {rendered}");
        let reason = output["permissionDecisionReason"]
            .as_str()
            .unwrap_or_default();
        assert!(
            reason.contains("Retry the same action once."),
            "{harness}: {reason}"
        );
        assert!(
            !reason.contains("could not identify this hook event safely"),
            "{harness}: {reason}"
        );
    }
}

/// Offline transport has no runtime to call. Project the complete lookup table
/// from the native rules and reject any drift in the packaged copy.
#[test]
fn offline_availability_matches_native_rules() {
    use crate::hook_direct::pi;
    use crate::hook_payload_facts_op as facts;

    let contract: Value =
        serde_json::from_str(crate::hook_fail_closed_envelopes::ENVELOPES).unwrap();
    let prompt_aliases: Map<String, Value> = facts::PROMPT_EVENTS
        .iter()
        .map(|&alias| {
            let payload = Map::from_iter([("event".into(), json!(alias))]);
            (alias.into(), json!(facts::runtime_event(&payload)))
        })
        .collect();
    let worker_aliases: Map<String, Value> = facts::POST_EVENTS
        .iter()
        .chain(facts::PERMISSION_EVENTS)
        .map(|&alias| {
            let payload = Map::from_iter([("event".into(), json!(alias))]);
            (alias.into(), json!(facts::runtime_event(&payload)))
        })
        .collect();
    let permission: Map<String, Value> = super::PERMISSION_HOSTS
        .iter()
        .copied()
        .chain(["claude-code"])
        .map(|host| {
            (
                host.into(),
                super::response(host, "PermissionRequest", true, &Map::new()).unwrap(),
            )
        })
        .collect();
    let structured: Vec<_> = pi::PI_HARNESSES
        .into_iter()
        .chain(pi::PI_ALIASES.map(|(alias, _)| alias))
        .collect();
    let overlay = pi::outage_overlay("pi", "PostToolUse", None);
    assert!(!overlay.is_empty());
    for host in &structured {
        assert_eq!(pi::outage_overlay(host, "PostToolUse", None), overlay);
    }
    // Preserve Copilot's wire label only on the offline worker route.
    let mut copilot = permission["copilot"].clone();
    copilot["hookSpecificOutput"]["hookEventName"] = json!("copilotPermissionRequest");
    let delivery = super::cli(br#"{"kind":"structured_delivery_plan"}"#).unwrap();
    assert!(super::cli(br#"{"kind":"structured_delivery_plan","payload":{}}"#).is_err());
    let expected = json!({
        "schema": "hol-guard.hook-offline-availability.v1",
        "worker_aliases": worker_aliases,
        "default_event": facts::runtime_event(&Map::new()),
        "wire_aliases": prompt_aliases,
        "passive": facts::PASSIVE_EVENTS,
        "passive_prefix": facts::PASSIVE_PREFIX,
        "activity": super::POST_ACTIVITY,
        "reason": super::UNAVAILABLE_REASON,
        "codes": {
            "*": super::unavailable_code("unknown"),
            "PreToolUse": super::unavailable_code("PreToolUse"),
            "PostToolUse": super::unavailable_code("PostToolUse"),
        },
        "permission": {
            "PermissionRequest": permission,
            "copilotPermissionRequest": {"copilot": copilot},
        },
        "structured": {"PostToolUse": structured},
        "structured_delivery": delivery,
        "review_refresh": super::cli(br#"{"kind":"review_refresh_plan"}"#).unwrap(),
        "overlay": overlay,
    });
    assert_eq!(contract["offline_availability"], expected);
}

/// After a tool has run there is nothing to retry: the post-tool fallback
/// carries no reason text at all, so the retry hint cannot reach the agent
/// and invite it to run a finished command again.
#[test]
fn a_post_tool_fallback_never_asks_to_retry_the_action() {
    for harness in ["codex", "claude-code"] {
        for event in ["PostToolUse", "PostToolUseFailure"] {
            let rendered =
                super::response(harness, event, false, &Map::new()).expect("the fallback renders");
            assert!(
                !rendered.to_string().contains("Retry"),
                "{harness} {event}: {rendered}"
            );
            assert_eq!(
                rendered["continue"],
                Value::Bool(true),
                "{harness} {event}: {rendered}"
            );
            assert_eq!(
                rendered["policy_action"], "allow",
                "{harness} {event}: {rendered}"
            );
        }
    }
}

#[test]
fn restart_refusal_names_repair_only_for_events_that_can_be_retried() {
    for (event, names_repair) in [
        ("PreToolUse", true),
        ("UserPromptSubmit", true),
        ("PostToolUse", false),
    ] {
        let input = json!({
            "harness": "codex",
            "payload": {"hook_event_name": event},
            "reason_code": "native_hook_event_unavailable",
            "failure_code": crate::managed_resident::RESTART_CIRCUIT_OPEN,
        });
        let standalone = super::cli(&serde_json::to_vec(&input).unwrap()).unwrap();
        let resident = super::response("codex", event, false, input.as_object().unwrap()).unwrap();
        assert_eq!(standalone["response"], resident);
        assert_eq!(
            resident.to_string().contains("hol-guard repair"),
            names_repair,
            "{event}: {resident}"
        );
    }
}
