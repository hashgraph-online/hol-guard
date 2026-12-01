use super::*;
use serde_json::json;

fn payload(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => unreachable!(),
    }
}

#[test]
fn a_reviewed_browser_call_files_its_intent_and_categories() {
    let hook = payload(json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "mcp__playwright__browser_type",
        "tool_input": {"element": "Search the docs", "ref": "e2", "text": "install"},
    }));
    let intent = browser_intent("claude-code", &hook).expect("browser intent");
    assert_eq!(intent["risk_categories"], json!(["browser_interaction"]));
    assert_eq!(intent["mcp_server_name"], json!("playwright"));
}

#[test]
fn other_calls_file_no_intent() {
    let notes = payload(json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "mcp__notes__read_page",
        "tool_input": {},
    }));
    assert_eq!(browser_intent("claude-code", &notes), None);
    let shell = payload(json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "ls"},
    }));
    assert_eq!(browser_intent("claude-code", &shell), None);
}
