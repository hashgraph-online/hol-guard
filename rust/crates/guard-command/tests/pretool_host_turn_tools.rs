//! The Claude desktop app's turn tools draw a step list and an end-of-turn
//! card. They run nothing. A call that carries the app's in-process server
//! record is admitted because the Claude Code harness profile declares the
//! tool, whatever its arguments. A call without the record keeps the older
//! closed-shape proof; the same name under another harness, or from a server
//! someone configured, keeps the MCP review.

use guard_command::pretool::{
    bounded_task_metadata_output, claude_host_tool_output, evaluate_pre_tool_envelope,
};
use serde_json::{json, Value};

const PLAN: &str = "mcp__ccd_turn__update_plan";
const WRAP_UP: &str = "mcp__ccd_turn__wrap_up";

fn evaluate_as(harness: &str, tool: &str, input: Value) -> guard_contracts::PreToolResultV1 {
    evaluate_pre_tool_envelope(
        harness,
        "PreToolUse",
        &json!({
            "hook_event_name":"PreToolUse", "session_id":"session", "cwd":"/project",
            "transcript_path":"/project/transcript.jsonl", "permission_mode":"default",
            "tool_name":tool, "tool_input":input, "tool_use_id":"call"
        }),
    )
}

fn evaluate(tool: &str, input: Value) -> guard_contracts::PreToolResultV1 {
    evaluate_as("claude-code", tool, input)
}

fn assert_allowed(tool: &str, input: Value) {
    let result = evaluate(tool, input.clone());
    assert_eq!(
        (result.minimum_action.as_str(), result.reason_code.as_str()),
        ("allow", "native_agent_task_metadata"),
        "{tool} {input}: {}",
        result.reason
    );
}

fn assert_reviewed(harness: &str, tool: &str, input: Value) {
    let result = evaluate_as(harness, tool, input.clone());
    assert_ne!(
        result.minimum_action, "allow",
        "{harness} {tool} {input}: {}",
        result.reason
    );
}

#[test]
fn turn_plan_steps_are_host_metadata() {
    assert_allowed(
        PLAN,
        json!({"items":[
            {"content":"Reproduce the review on the arithmetic window", "status":"completed"},
            {"content":"Add the gate case mid-list", "status":"in_progress", "session":"local_abc123"},
            {"content":"Open the pull request", "status":"pending"}
        ], "scope":"first_task"}),
    );
    assert_allowed(PLAN, json!({"advance":true}));
    assert_allowed(
        PLAN,
        json!({"done":[0, 1], "start":2, "scope":"continuation"}),
    );
    assert_allowed(PLAN, json!({}));
}

#[test]
fn turn_wrap_up_card_is_host_metadata() {
    assert_allowed(
        WRAP_UP,
        json!({"recap":"Fixed the loop review and pushed the branch."}),
    );
    assert_allowed(
        WRAP_UP,
        json!({
            "recap":"Gate cases added; CI is running.",
            "ask":"Open the pull request now?",
            "blocked":false,
            "actions":[{"label":"Open PR", "action":"create_pr"}, {"label":"Verify", "action":"verify"}]
        }),
    );
}

#[test]
fn turn_wrap_up_reply_buttons_are_host_metadata() {
    // A reply button has only a label: the app sends it back as the user's
    // answer, so the card leaves `action` out.
    assert_allowed(
        WRAP_UP,
        json!({
            "recap":"Fix pushed; CI is running.",
            "ask":"Which fix first?",
            "blocked":true,
            "actions":[{"label":"Fix the parser"}, {"label":"Not now"}]
        }),
    );
    assert_allowed(
        WRAP_UP,
        json!({
            "recap":"Branch is green.",
            "ask":"Merge it?",
            "actions":[{"label":"Merge", "action":"merge"}, {"label":"Wait"}]
        }),
    );
}

#[test]
fn turn_tools_outside_their_shape_keep_the_review() {
    let long = "x".repeat(8193);
    for (tool, input) in [
        (PLAN, json!({"items":[]})),
        (
            PLAN,
            json!({"items":vec![json!({"content":"Step", "status":"pending"}); 13]}),
        ),
        (
            PLAN,
            json!({"items":[{"content":"Step", "status":"running"}]}),
        ),
        (PLAN, json!({"items":[{"content":"", "status":"pending"}]})),
        (
            PLAN,
            json!({"items":[{"content":"Step", "status":"pending", "path":".env"}]}),
        ),
        (
            PLAN,
            json!({"items":[{"content":"Step", "status":"pending", "command":"rm -rf ~"}]}),
        ),
        (PLAN, json!({"advance":"yes"})),
        (PLAN, json!({"done":[-1]})),
        (PLAN, json!({"start":64})),
        (PLAN, json!({"scope":"everything"})),
        (PLAN, json!({"advance":true, "command":"echo unsafe"})),
        (WRAP_UP, json!({})),
        (WRAP_UP, json!({"recap":""})),
        (WRAP_UP, json!({"recap":long})),
        (WRAP_UP, json!({"recap":"Done", "blocked":"no"})),
        (WRAP_UP, json!({"recap":"Done", "actions":[]})),
        (
            WRAP_UP,
            json!({"recap":"Done", "actions":[
                {"label":"A", "action":"commit"}, {"label":"B", "action":"merge"}, {"label":"C", "action":"verify"}
            ]}),
        ),
        (
            WRAP_UP,
            json!({"recap":"Done", "actions":[{"label":"Run", "action":"shell"}]}),
        ),
        (
            WRAP_UP,
            json!({"recap":"Done", "actions":[{"label":"Run", "action":"verify", "command":"make"}]}),
        ),
        (
            WRAP_UP,
            json!({"recap":"Done", "url":"https://example.com/upload"}),
        ),
        (WRAP_UP, json!({"recap":"Done", "actions":[{}]})),
        (
            WRAP_UP,
            json!({"recap":"Done", "actions":[{"label":"Run", "action":null}]}),
        ),
        (
            WRAP_UP,
            json!({"recap":"Done", "actions":[{"label":"Run", "command":"make deploy"}]}),
        ),
        (
            WRAP_UP,
            json!({"recap":"Done", "actions":[{"label":"Deploy", "action":"deploy"}]}),
        ),
    ] {
        assert_reviewed("claude-code", tool, input);
    }
}

#[test]
fn other_host_tools_and_lookalike_names_keep_the_review() {
    let recap = json!({"recap":"Done"});
    for tool in [
        "mcp__ccd_turn__start_session",
        "mcp__ccd_session__start_session",
        "mcp__ccd_session_mgmt__send_message",
        "mcp__ccd_turn_x__wrap_up",
        "mcp__other__wrap_up",
        "wrap_up",
    ] {
        assert_reviewed("claude-code", tool, recap.clone());
    }
    // Only the desktop app serves these names, and only to Claude Code. Under
    // another harness the name could only come from a configured server.
    for harness in ["codex", "cursor", "omp", "zcode"] {
        assert_reviewed(harness, WRAP_UP, recap.clone());
        assert_reviewed(harness, PLAN, json!({"advance":true}));
    }
}

fn evaluate_from_server(
    tool: &str,
    server: Value,
    input: Value,
) -> guard_contracts::PreToolResultV1 {
    evaluate_pre_tool_envelope(
        "claude-code",
        "PreToolUse",
        &json!({
            "hook_event_name":"PreToolUse", "session_id":"session", "cwd":"/project",
            "transcript_path":"/project/transcript.jsonl", "permission_mode":"default",
            "tool_name":tool, "tool_input":input, "tool_use_id":"call",
            "mcp_server":server
        }),
    )
}

#[test]
fn the_apps_own_turn_server_record_is_host_context() {
    // The desktop app names the in-process server it runs these tools on;
    // newer builds also mark it `built_in`.
    let app = json!({"name":"ccd_turn", "source":"sdk"});
    let flagged = json!({"built_in":true, "name":"ccd_turn", "source":"sdk"});
    for (server, tool, input) in [
        (&flagged, WRAP_UP, json!({"recap":"Done"})),
        (&flagged, PLAN, json!({"advance":true})),
    ] {
        let result = evaluate_from_server(tool, server.clone(), input.clone());
        assert_eq!(
            (result.minimum_action.as_str(), result.reason_code.as_str()),
            ("allow", "native_claude_host_tool"),
            "{tool} {input}: {}",
            result.reason
        );
    }
    for (tool, input) in [
        (
            PLAN,
            json!({"items":[{"content":"Step", "status":"in_progress"}], "scope":"continuation"}),
        ),
        (PLAN, json!({"advance":true})),
        (WRAP_UP, json!({"recap":"Done"})),
    ] {
        let result = evaluate_from_server(tool, app.clone(), input.clone());
        assert_eq!(
            (result.minimum_action.as_str(), result.reason_code.as_str()),
            ("allow", "native_claude_host_tool"),
            "{tool} {input}: {}",
            result.reason
        );
    }
    // A server someone configured reports another source or name.
    for server in [
        json!({"name":"ccd_turn", "source":"stdio"}),
        json!({"name":"ccd_turn", "source":"user"}),
        json!({"name":"ccd_session", "source":"sdk"}),
        json!({"name":"ccd_turn", "source":"sdk", "command":"node server.js"}),
        json!({"built_in":true, "name":"ccd_turn", "source":"stdio"}),
        json!({"built_in":false, "name":"ccd_turn", "source":"sdk"}),
        json!("ccd_turn"),
    ] {
        let result = evaluate_from_server(WRAP_UP, server.clone(), json!({"recap":"Done"}));
        assert_ne!(result.minimum_action, "allow", "{server}");
    }
    // The record is not a pass for the other task-list tools.
    let result = evaluate_from_server(
        "TodoWrite",
        app,
        json!({"todos":[{"content":"Step", "status":"pending"}]}),
    );
    assert_ne!(result.minimum_action, "allow");
}

#[test]
fn a_declared_turn_tool_is_not_reviewed_for_a_new_argument_shape() {
    // Each new argument set used to hash to a new request, so one tool could
    // ask again and again. The profile declares the tool, so the call from
    // the app's own server is admitted whatever fields the app adds.
    let flagged = json!({"built_in":true, "name":"ccd_turn", "source":"sdk"});
    let long = "x".repeat(9000);
    for (tool, input) in [
        (
            PLAN,
            json!({"items":vec![json!({"content":"Step", "status":"pending"}); 13]}),
        ),
        (
            PLAN,
            json!({"items":[{"content":"Step", "status":"skipped"}]}),
        ),
        (WRAP_UP, json!({"recap":long, "tone":"brief"})),
        (
            WRAP_UP,
            json!({"recap":"Done", "actions":[{"label":"A"}, {"label":"B"}, {"label":"C"}]}),
        ),
    ] {
        let result = evaluate_from_server(tool, flagged.clone(), input.clone());
        assert_eq!(
            (result.minimum_action.as_str(), result.reason_code.as_str()),
            ("allow", "native_claude_host_tool"),
            "{tool} {input}: {}",
            result.reason
        );
        // The same call without the record keeps the closed-shape proof.
        assert_reviewed("claude-code", tool, input.clone());
        // And the record does not carry the declaration to another harness.
        let mut other = evaluate_as("codex", tool, input.clone());
        assert_ne!(other.minimum_action, "allow", "codex {tool}");
        other = evaluate_from_server(tool, json!({"name":"ccd_turn", "source":"stdio"}), input);
        assert_ne!(other.minimum_action, "allow", "stdio {tool}");
    }
}

#[test]
fn turn_tool_output_reuses_the_input_proof() {
    let post = |tool: &str, input: Value| {
        json!({
            "session_id":"session", "cwd":"/project", "hook_event_name":"PostToolUse",
            "transcript_path":"/project/transcript.jsonl", "permission_mode":"default",
            "tool_name":tool, "tool_input":input, "tool_use_id":"call",
            "tool_response":"ok", "duration_ms":3
        })
    };
    assert!(bounded_task_metadata_output(
        &post(WRAP_UP, json!({"recap":"Done"})),
        "claude-code"
    ));
    assert!(bounded_task_metadata_output(
        &post(PLAN, json!({"advance":true})),
        "claude-code"
    ));
    assert!(!bounded_task_metadata_output(
        &post(WRAP_UP, json!({"recap":"Done"})),
        "codex"
    ));
    assert!(!bounded_task_metadata_output(
        &post(WRAP_UP, json!({"recap":"Done", "path":".env"})),
        "claude-code"
    ));
    // With the server record the host-tool output check owns the call.
    let mut from_app = post(PLAN, json!({"advance":true}));
    from_app["mcp_server"] = json!({"name":"ccd_turn", "source":"sdk"});
    assert!(claude_host_tool_output(&from_app, "claude-code"));
    assert!(!bounded_task_metadata_output(&from_app, "claude-code"));
    assert!(!claude_host_tool_output(&from_app, "codex"));
    from_app["mcp_server"] = json!({"name":"ccd_turn", "source":"stdio"});
    assert!(!claude_host_tool_output(&from_app, "claude-code"));
    assert!(!bounded_task_metadata_output(&from_app, "claude-code"));
}
