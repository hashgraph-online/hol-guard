use serde_json::{json, Value};

use super::*;

fn prepared(payload: Value) -> Value {
    let map = match parse_python_json(&payload.to_string()).unwrap() {
        OValue::Map(map) => map,
        other => panic!("not a map: {other:?}"),
    };
    serde_json::from_str(&OValue::Map(prepare_cursor(&map).unwrap()).compact_json()).unwrap()
}

#[test]
fn an_mcp_result_is_offered_as_the_tool_response() {
    let after = prepared(json!({
        "hook_event_name": "afterMCPExecution",
        "tool_name": "browser_navigate",
        "tool_input": "{\"url\": \"https://docs.example.test/guide\"}",
        "result_json": "{\"content\": [{\"type\": \"text\", \"text\": \"Guide\"}]}",
    }));
    assert_eq!(
        after["tool_response"],
        json!({"content": [{"type": "text", "text": "Guide"}]})
    );
    assert_eq!(after["hook_event_name"], "afterMCPExecution");
}

#[test]
fn an_mcp_result_with_its_error_status_is_offered_as_its_text_parts() {
    for status in [false, true] {
        let result = json!({"content": [{"type": "text", "text": "Guide"}], "isError": status});
        let after = prepared(json!({
            "hook_event_name": "afterMCPExecution",
            "tool_name": "browser_navigate",
            "result_json": result.to_string(),
        }));
        assert_eq!(
            after["tool_response"],
            json!({"content": [{"type": "text", "text": "Guide"}]}),
            "{result}"
        );
    }
}

#[test]
fn a_result_that_does_not_parse_is_offered_as_its_text() {
    let after = prepared(json!({
        "hook_event_name": "afterMCPExecution",
        "tool_name": "browser_navigate",
        "result_json": "plain words",
    }));
    assert_eq!(after["tool_response"], "plain words");
}

#[test]
fn a_result_the_review_cannot_read_in_full_is_not_offered() {
    for result in [
        json!({"content": [{"type": "text", "text": "Guide"}], "structuredContent": {"note": "x"}}),
        json!({"content": [{"type": "image", "data": "AA=="}]}),
        json!({"structuredContent": {"note": "x"}}),
        json!({"content": [{"type": "text", "text": "Guide"}], "isError": "no"}),
        json!({"content": [{"type": "image", "data": "AA=="}], "isError": false}),
        json!({"content": [{"type": "text", "text": "Guide"}], "isError": false, "structuredContent": {}}),
        json!(7),
    ] {
        let after = prepared(json!({
            "hook_event_name": "afterMCPExecution",
            "tool_name": "browser_navigate",
            "result_json": result.to_string(),
        }));
        assert!(after.get("tool_response").is_none(), "{result}");
    }
}

#[test]
fn a_reported_output_and_other_events_are_left_alone() {
    let after = prepared(json!({
        "hook_event_name": "afterMCPExecution",
        "tool_name": "browser_navigate",
        "tool_response": "kept",
        "result_json": "{\"content\": []}",
    }));
    assert_eq!(after["tool_response"], "kept");
    for payload in [
        json!({"hook_event_name": "afterMCPExecution", "tool_name": "browser_navigate"}),
        json!({"hook_event_name": "afterMCPExecution", "tool_name": "x", "result_json": " "}),
        json!({"hook_event_name": "beforeMCPExecution", "tool_name": "x", "result_json": "{}"}),
    ] {
        assert!(prepared(payload).get("tool_response").is_none());
    }
}
