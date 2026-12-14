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
}
