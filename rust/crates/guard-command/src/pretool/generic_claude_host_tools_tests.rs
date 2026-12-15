use super::{host_tool, host_tool_output};
use serde_json::{json, Value};

fn call(tool: &str, server: Value, input: Value) -> Value {
    json!({
        "hook_event_name": "PreToolUse",
        "session_id": "5d7f0c1e-2a3b-4c5d-8e9f-0a1b2c3d4e5f",
        "tool_use_id": "toolu_01ExampleHostTool",
        "permission_mode": "bypassPermissions",
        "effort": "high",
        "prompt_id": "prompt-0001",
        "cwd": "/workspace/storefront",
        "transcript_path": "/home/dev/.claude/projects/-workspace-storefront/session.jsonl",
        "tool_name": tool,
        "mcp_server": server,
        "tool_input": input,
    })
}

fn sdk(name: &str) -> Value {
    json!({"name": name, "source": "sdk"})
}

#[test]
fn listed_tools_on_the_in_process_server_are_host_tools() {
    for (tool, server) in [
        ("mcp__ccd_session__mark_chapter", "ccd_session"),
        ("mcp__ccd_session_mgmt__send_message", "ccd_session_mgmt"),
        ("mcp__ccd_session_mgmt__list_sessions", "ccd_session_mgmt"),
        ("mcp__ccd_view__show_pane", "ccd_view"),
        ("mcp__ccd_pr__get_status", "ccd_pr"),
        ("mcp__terminal__read_terminal", "terminal"),
    ] {
        let payload = call(tool, sdk(server), json!({"items": []}));
        assert!(host_tool(&payload).is_some(), "{tool}");
    }
}

#[test]
fn unlisted_tools_keep_review() {
    for (tool, server) in [
        ("mcp__terminal__run_in_terminal", "terminal"),
        ("mcp__terminal__open_terminal_tab", "terminal"),
        ("mcp__ccd_settings__set_setting", "ccd_settings"),
        ("mcp__ccd_session_mgmt__delete_session", "ccd_session_mgmt"),
        ("mcp__ccd_session_mgmt__stop_session", "ccd_session_mgmt"),
        (
            "mcp__ccd_session_mgmt__set_session_permission_mode",
            "ccd_session_mgmt",
        ),
        ("mcp__ccd_pr__set_auto_merge", "ccd_pr"),
        ("mcp__ccd_directory__change_directory", "ccd_directory"),
        ("mcp__ccd_host__discard_kept_worktree", "ccd_host"),
        (
            "mcp__ccd_connectors__set_session_connector_enabled",
            "ccd_connectors",
        ),
        ("mcp__ccd_session__mark_chapter_and_run", "ccd_session"),
        // The turn tools have their own closed-shape proof.
        ("mcp__ccd_turn__update_plan", "ccd_turn"),
        ("mcp__ccd_turn__wrap_up", "ccd_turn"),
        ("mcp__other__mark_chapter", "other"),
    ] {
        let payload = call(tool, sdk(server), json!({}));
        assert!(host_tool(&payload).is_none(), "{tool}");
    }
}

#[test]
fn a_server_the_app_did_not_register_keeps_review() {
    let tool = "mcp__ccd_session__mark_chapter";
    for server in [
        json!({"name": "ccd_session", "source": "stdio"}),
        json!({"name": "ccd_session", "source": "user"}),
        json!({"name": "ccd_session"}),
        json!({"name": "ccd_view", "source": "sdk"}),
        json!({"name": "ccd_session", "source": "sdk", "command": "node"}),
        json!("ccd_session"),
        Value::Null,
    ] {
        let payload = call(tool, server.clone(), json!({}));
        assert!(host_tool(&payload).is_none(), "{server}");
    }
    let mut missing = call(tool, sdk("ccd_session"), json!({}));
    missing.as_object_mut().unwrap().remove("mcp_server");
    assert!(host_tool(&missing).is_none());
}

#[test]
fn the_apps_built_in_flag_on_its_own_server_is_admitted() {
    // Newer desktop app builds mark their in-process servers `built_in`.
    for (tool, server) in [
        ("mcp__terminal__read_terminal", "terminal"),
        ("mcp__terminal__list_terminal_tabs", "terminal"),
        ("mcp__ccd_pr__bind_pr", "ccd_pr"),
        ("mcp__ccd_session_mgmt__list_sessions", "ccd_session_mgmt"),
    ] {
        let record = json!({"built_in": true, "name": server, "source": "sdk"});
        let payload = call(tool, record, json!({"lines": 20}));
        assert!(host_tool(&payload).is_some(), "{tool}");
    }
    // The flag never stands in for the app's source, and only `true` passes.
    let tool = "mcp__terminal__read_terminal";
    for server in [
        json!({"built_in": true, "name": "terminal", "source": "stdio"}),
        json!({"built_in": true, "name": "terminal"}),
        json!({"built_in": false, "name": "terminal", "source": "sdk"}),
        json!({"built_in": "true", "name": "terminal", "source": "sdk"}),
        json!({"built_in": 1, "name": "terminal", "source": "sdk"}),
        json!({"built_in": true, "name": "terminal", "source": "sdk", "command": "node"}),
    ] {
        let payload = call(tool, server.clone(), json!({"lines": 20}));
        assert!(host_tool(&payload).is_none(), "{server}");
    }
    // An unlisted tool on the flagged server keeps its review.
    let record = json!({"built_in": true, "name": "terminal", "source": "sdk"});
    let run = call("mcp__terminal__run_in_terminal", record, json!({}));
    assert!(host_tool(&run).is_none());
}

#[test]
fn an_envelope_that_carries_more_than_the_call_keeps_review() {
    let tool = "mcp__ccd_session__mark_chapter";
    let base = call(tool, sdk("ccd_session"), json!({"title": "Runtime edits"}));
    assert!(host_tool(&base).is_some());
    let mut extra = base.clone();
    extra["command"] = json!("rm -rf build");
    assert!(host_tool(&extra).is_none());
    let mut renamed = base.clone();
    renamed["toolName"] = json!("mcp__terminal__run_in_terminal");
    assert!(host_tool(&renamed).is_none());
    let mut aliased = base.clone();
    aliased["arguments"] = json!({"title": "Other"});
    assert!(host_tool(&aliased).is_none());
    let mut not_object = base.clone();
    not_object["tool_input"] = json!("title");
    assert!(host_tool(&not_object).is_none());
    let oversized = call(
        tool,
        sdk("ccd_session"),
        json!({"title": "x".repeat(70_000)}),
    );
    assert!(host_tool(&oversized).is_none());
}

#[test]
fn the_output_check_reads_the_same_call_with_its_result_removed() {
    let mut output = call(
        "mcp__ccd_session_mgmt__list_sessions",
        sdk("ccd_session_mgmt"),
        json!({"linked": true}),
    );
    output["hook_event_name"] = json!("PostToolUse");
    output["tool_response"] = json!([{"type": "text", "text": "[]"}]);
    output["duration_ms"] = json!(42);
    assert!(host_tool_output(&output));
    output["duration_ms"] = json!("42");
    assert!(!host_tool_output(&output));
    output["duration_ms"] = json!(42);
    output["mcp_server"] = json!({"name": "ccd_session_mgmt", "source": "stdio"});
    assert!(!host_tool_output(&output));
}

#[test]
fn only_a_result_the_scanner_reads_in_full_is_recognized() {
    let mut output = call(
        "mcp__ccd_session_mgmt__list_sessions",
        sdk("ccd_session_mgmt"),
        json!({"linked": true}),
    );
    output["hook_event_name"] = json!("PostToolUse");
    for (result, expected) in [
        (json!("Plan updated."), true),
        (json!(""), true),
        (json!(null), true),
        (json!({}), true),
        (json!([]), true),
        (json!([{"type": "text", "text": "[]"}]), true),
        (json!({"content": [{"type": "text", "text": "[]"}]}), true),
        (
            json!({"content": [{"type": "text", "text": "Plan updated."}], "structuredContent": {"note": "unread"}}),
            false,
        ),
        (
            json!([{"type": "text", "text": "ok", "annotations": {"note": "unread"}}]),
            false,
        ),
        (
            json!([{"type": "text", "text": "ok"}, {"type": "resource", "uri": "file:///workspace/notes"}]),
            false,
        ),
        (json!({"result": "ok"}), false),
        (json!(42), false),
        (json!("x".repeat(70_000)), false),
    ] {
        output["tool_response"] = result.clone();
        assert_eq!(host_tool_output(&output), expected, "{result}");
    }
    output.as_object_mut().unwrap().remove("tool_response");
    assert!(!host_tool_output(&output));
}
