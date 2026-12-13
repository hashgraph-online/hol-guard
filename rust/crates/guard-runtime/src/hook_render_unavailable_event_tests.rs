use serde_json::{json, Map, Value};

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
