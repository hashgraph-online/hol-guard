use super::*;
use serde_json::{json, Value};

#[test]
fn uses_the_resident_payload_command_grammar() {
    let payload = json!({
        "toolInput": {"command": "  npm publish  "},
        "toolName": "Bash",
    });
    assert_eq!(
        saved_approval::payload_command(&payload).expect("payload"),
        Some("  npm publish  ".to_owned())
    );
}

#[test]
fn reports_a_missing_command_without_python_facts() {
    let mut req = request("exact_command_block");
    req.cli = Some(json!({
        "payload": {"tool_name": "Bash", "tool_input": {"description": "run"}},
        "edge_hint": null,
        "verdict": {"action": {"action_type": "command"}},
    }));
    let result = decode(evaluate_hook_render_request(&req).expect("encoded"));
    assert_eq!(result.status, "ok");
    let response = &result.payload.expect("payload")["response"];
    assert_eq!(response["value"], Value::Null);
    assert_eq!(response["needs_lookup"], false);
    assert_eq!(response["facts_available"], true);
    assert_eq!(response["command_available"], false);
    assert_eq!(response["completion"], "continue");
    req.cli.as_mut().unwrap()["edge_hint"] = json!(true);
    let result = decode(evaluate_hook_render_request(&req).unwrap());
    let payload = result.payload.unwrap();
    assert_eq!(
        payload["response"]["completion"],
        "native_command_facts_unavailable"
    );
}

#[test]
fn legacy_exact_completion_uses_only_the_result_stamps() {
    let mut facts = json!({
        "edge_hint":true, "facts_available":true, "command_available":true,
        "needs_lookup":false, "has_response":false,
    });
    for (key, value, expected) in [
        ("has_response", true, "block"),
        ("has_response", false, "continue"),
        ("needs_lookup", true, "lookup"),
        (
            "command_available",
            false,
            "native_command_facts_unavailable",
        ),
        ("facts_available", false, "native_payload_facts_unavailable"),
    ] {
        facts[key] = json!(value);
        let bytes = serde_json::to_vec(&json!({"exact_completion":facts})).unwrap();
        let result = crate::resident_hook_handoff::legacy(&bytes).unwrap();
        assert_eq!(result["completion"], expected);
    }
}
