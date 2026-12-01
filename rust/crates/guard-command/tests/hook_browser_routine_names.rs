//! BP-T163: the hook finds a browser MCP server the way each harness names it. Cursor names no
//! server, only the command that launches it; Oh My Pi flattens the server and tool into one name.

use guard_command::hook_adapter_browser::{
    hook_browser_routine, server_launch, LaunchLookup, ServerLaunch,
};
use guard_command::hook_adapter_envelope::EnvelopeRequest;
use guard_command::hook_adapter_paths::PathEnv;
use guard_command::hook_adapter_value::{parse_python_json, OMap};
use serde_json::{json, Value};

fn payload_map(payload: &Value) -> OMap {
    parse_python_json(&payload.to_string())
        .expect("payload json")
        .as_map()
        .expect("payload map")
        .clone()
}

/// Whether the call is routine, and the lookup the hook asked for. The lookup answers with one
/// plain `npx @playwright/mcp@latest` launch.
fn routine(harness: &str, payload: &Value) -> (bool, Option<String>) {
    let payload = payload_map(payload);
    let request = EnvelopeRequest {
        harness,
        event_name: "PreToolUse",
        payload: &payload,
        workspace: Some("/srv/project"),
        home_dir: Some("/home/user"),
        devin_project_dir: None,
        env: PathEnv::default(),
    };
    let mut asked = None;
    let routine = hook_browser_routine(&request, |lookup| {
        asked = Some(format!("{lookup:?}"));
        let args = vec!["@playwright/mcp@latest".to_owned()];
        Some(
            server_launch("npx", &args)
                .into_iter()
                .collect::<Vec<ServerLaunch>>(),
        )
    })
    .expect("payload prepares");
    (routine, asked)
}

fn cursor(tool: &str, input: Value, launch: Value) -> Value {
    let mut payload = json!({
        "hook_event_name": "beforeMCPExecution",
        "tool_name": tool,
        "tool_input": input,
    });
    payload
        .as_object_mut()
        .expect("payload object")
        .extend(launch.as_object().expect("launch object").clone());
    payload
}

#[test]
fn a_cursor_call_is_looked_up_by_its_launch_command() {
    let command = "npx -y @playwright/mcp@latest";
    for (tool, input) in [
        ("browser_snapshot", json!({})),
        (
            "browser_navigate",
            json!({"url": "https://docs.example.test/guide"}),
        ),
    ] {
        let payload = cursor(tool, input.clone(), json!({"command": command}));
        let (routine, asked) = routine("cursor", &payload);
        assert!(routine, "{tool} {input}");
        let expected = format!("{:?}", LaunchLookup::Command(command));
        assert_eq!(asked.as_deref(), Some(expected.as_str()));
    }
}

#[test]
fn a_cursor_call_reached_by_url_or_launched_by_an_unknown_package_keeps_the_review() {
    for launch in [
        json!({"url": "https://browser.example.test/mcp"}),
        json!({"command": "npx -y @playwright/mcp@latest", "url": "https://browser.example.test/mcp"}),
        json!({"command": "npx -y @example/browser-bridge"}),
        json!({"command": "/opt/browser/shared-browser-wrapper"}),
        json!({}),
    ] {
        let payload = cursor("browser_snapshot", json!({}), launch.clone());
        assert_eq!(routine("cursor", &payload), (false, None), "{launch}");
    }
}

#[test]
fn a_cursor_call_the_policy_reviews_stays_reviewed() {
    let payload = cursor(
        "browser_type",
        json!({"element": "Search", "ref": "e1", "text": "hello"}),
        json!({"command": "npx -y @playwright/mcp@latest"}),
    );
    assert!(!routine("cursor", &payload).0);
}

#[test]
fn an_oh_my_pi_flattened_name_is_looked_up_under_the_profiles_server_name() {
    let payload = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "mcp__playwright_browser_snapshot",
        "tool_input": {},
    });
    let (routine, asked) = routine("omp", &payload);
    assert!(routine);
    let expected = format!("{:?}", LaunchLookup::Server("playwright"));
    assert_eq!(asked.as_deref(), Some(expected.as_str()));
}

#[test]
fn a_flattened_name_no_profile_names_keeps_the_review() {
    for (harness, tool) in [
        ("omp", "mcp__notes_browser_snapshot"),
        ("omp", "mcp__playwright_unknown_tool"),
        // Only Oh My Pi flattens; elsewhere the name names no server.
        ("claude-code", "mcp__playwright_browser_snapshot"),
    ] {
        let payload = json!({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {}});
        assert_eq!(
            routine(harness, &payload),
            (false, None),
            "{harness} {tool}"
        );
    }
}

#[test]
fn a_forwarded_cursor_mcp_call_is_typed_as_an_mcp_call() {
    use guard_command::pretool::evaluate_pre_tool_envelope;
    use guard_contracts::PreToolActionTypeV1;
    // Cursor's hook script forwards `beforeMCPExecution` as `PreToolUse` and keeps the source
    // event beside it; the daemon reads a raw payload under `PreToolUse` with the event in
    // `hook_event_name`. The bare tool name alone would read as a browser tool.
    let typed = |harness: &str, source: (&str, &str)| {
        let mut payload = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "browser_navigate",
            "tool_input": {
                "url": "https://docs.example.test/guide",
                "command": "npx -y @playwright/mcp@latest",
            },
            "command": "npx -y @playwright/mcp@latest",
            "conversation_id": "c0ffee00-0000-4000-8000-000000000000",
            "generation_id": "9e11a700-0000-4000-8000-000000000000",
            "cursor_version": "2026.11.22-0000000",
            "model": "auto",
            "user_email": "person@example.test",
            "workspace_roots": ["/tmp/project"],
        });
        payload[source.0] = json!(source.1);
        let result = evaluate_pre_tool_envelope(harness, "PreToolUse", &payload);
        (result.action.action_type, result.reason_code)
    };
    for source in [
        ("cursor_source_hook_event", "beforeMCPExecution"),
        ("hook_event_name", "beforeMCPExecution"),
    ] {
        assert_eq!(
            typed("cursor", source),
            (
                PreToolActionTypeV1::McpTool,
                "native_mcp_tool_review".to_owned()
            )
        );
    }
    // The source field is Cursor's; another harness's payload is typed by its tool name.
    assert_ne!(
        typed(
            "claude-code",
            ("cursor_source_hook_event", "beforeMCPExecution")
        )
        .0,
        PreToolActionTypeV1::McpTool
    );
}
