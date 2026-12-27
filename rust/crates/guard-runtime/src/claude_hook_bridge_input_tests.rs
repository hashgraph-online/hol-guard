//! Which oversized Claude Code hook inputs fit once the unshown pre-edit file
//! is dropped, and which keep the size block.

use std::io::Cursor;

use serde_json::{json, Value};

use super::*;

fn big_file() -> String {
    "x".repeat(MAX_HOOK_INPUT_BYTES + 10)
}

fn edit_result(event: &str, tool: &str, original_key: &str) -> Value {
    json!({
        "hook_event_name": event,
        "session_id": "s1",
        "tool_name": tool,
        "tool_input": {"file_path": "src/one.ts", "old_string": "a", "new_string": "b"},
        "tool_response": {
            "filePath": "src/one.ts",
            "oldString": "a",
            "newString": "b",
            original_key: big_file(),
            "structuredPatch": [{"lines": ["-a", "+b"]}],
        },
    })
}

fn read(payload: &Value, allow_unshown_drop: bool) -> (String, bool) {
    let bytes = serde_json::to_vec(payload).unwrap();
    read_hook_input(&mut Cursor::new(bytes), allow_unshown_drop)
}

#[test]
fn an_oversized_edit_result_fits_without_its_pre_edit_file() {
    for tool in ["Edit", "Write"] {
        for key in ["originalFile", "original_file"] {
            let (body, oversized) = read(&edit_result("PostToolUse", tool, key), true);
            assert!(!oversized, "{tool} {key}");
            let parsed: Value = serde_json::from_str(&body).unwrap();
            let response = &parsed["tool_response"];
            assert!(response.get(key).is_none(), "{tool} {key}");
            assert_eq!(response["newString"], "b");
            assert_eq!(response["structuredPatch"][0]["lines"][1], "+b");
            assert_eq!(parsed["tool_input"]["new_string"], "b");
            assert_eq!(parsed["session_id"], "s1");
        }
    }
}

#[test]
fn a_small_input_is_read_unchanged() {
    let text = r#"{"hook_event_name":"PostToolUse","tool_name":"Edit","tool_response":{"originalFile":"a"}}"#;
    let mut input = b"\xEF\xBB\xBF".to_vec();
    input.extend_from_slice(text.as_bytes());
    assert_eq!(
        read_hook_input(&mut Cursor::new(input), true),
        (text.to_owned(), false)
    );
}

#[test]
fn other_oversized_inputs_keep_the_size_block() {
    // A Cursor run, another event, another tool, or a pre-edit file that is
    // not text.
    assert!(read(&edit_result("PostToolUse", "Edit", "originalFile"), false).1);
    assert!(read(&edit_result("PreToolUse", "Edit", "originalFile"), true).1);
    let multi_edit = edit_result("PostToolUse", "MultiEdit", "originalFile");
    assert!(read(&multi_edit, true).1);
    assert!(read(&edit_result("PostToolUse", "Bash", "originalFile"), true).1);
    let mut not_text = edit_result("PostToolUse", "Edit", "originalFile");
    not_text["tool_response"]["originalFile"] = json!([big_file()]);
    assert!(read(&not_text, true).1);
    // Text the model is shown keeps the block on its own.
    let mut shown = edit_result("PostToolUse", "Edit", "originalFile");
    shown["tool_response"]["newString"] = Value::String(big_file());
    assert!(read(&shown, true).1);
    let mut shown_elsewhere = edit_result("PostToolUse", "Edit", "originalFile");
    shown_elsewhere["tool_input"]["content"] = Value::String(big_file());
    assert!(read(&shown_elsewhere, true).1);
    // Input that is not JSON.
    let (_, oversized) = read_hook_input(&mut Cursor::new(big_file().into_bytes()), true);
    assert!(oversized);
}

#[test]
fn input_past_the_hard_cap_keeps_the_size_block() {
    let mut payload = edit_result("PostToolUse", "Edit", "originalFile");
    payload["tool_response"]["originalFile"] =
        Value::String("x".repeat(MAX_RAW_HOOK_INPUT_BYTES + 1));
    assert!(read(&payload, true).1);
}

#[test]
fn a_qoder_edit_of_a_large_file_fits_and_nothing_else_does() {
    let bytes = |payload: &Value| serde_json::to_vec(payload).unwrap();
    for tool in ["Edit", "Write"] {
        let edited = fitted_edit(bytes(&edit_result("PostToolUse", tool, "originalFile")));
        assert!(edited.len() <= MAX_HOOK_INPUT_BYTES, "{tool}");
        let parsed: Value = serde_json::from_slice(&edited).unwrap();
        assert!(parsed["tool_response"].get("originalFile").is_none());
        assert_eq!(parsed["tool_response"]["newString"], "b");
    }
    let mut shown = edit_result("PostToolUse", "Edit", "originalFile");
    shown["tool_response"]["newString"] = Value::String(big_file());
    for payload in [
        shown,
        edit_result("PreToolUse", "Edit", "originalFile"),
        edit_result("PostToolUse", "Bash", "originalFile"),
    ] {
        let raw = bytes(&payload);
        assert_eq!(fitted_edit(raw.clone()), raw);
    }
    let small = b"{\"tool_name\":\"Edit\"}".to_vec();
    assert_eq!(fitted_edit(small.clone()), small);
}
