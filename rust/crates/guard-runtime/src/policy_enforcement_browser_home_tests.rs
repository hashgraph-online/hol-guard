//! BP-T163: the hook reads the harness's MCP configuration from the home the hook reports, not
//! from the home of the resident that decides the call.

use super::*;

/// A Claude Code snapshot call through the hook, from a session in `home/project`, reported with
/// `reported_home` while the resident's own home declares nothing.
fn snapshot_through_hook(home: &std::path::Path, reported_home: &str) -> PreToolResultV1 {
    call_through_hook(
        home,
        reported_home,
        "default",
        "mcp__playwright__browser_snapshot",
        json!({}),
    )
}

/// The same for any tool and arguments, in a permission `mode`.
fn call_through_hook(
    home: &std::path::Path,
    reported_home: &str,
    mode: &str,
    tool: &str,
    input: Value,
) -> PreToolResultV1 {
    let project = home.join("project");
    let resident = tempfile::tempdir().expect("resident home");
    super::browser_launch::set_test_home(Some(resident.path().to_path_buf()));
    let mut policy = policy("allow");
    policy
        .risk_actions
        .insert("mcp_dangerous_tool".into(), "require-reapproval".into());
    let mut result = generic_result("review");
    result.action.harness = "claude-code".into();
    result.action.action_type = PreToolActionTypeV1::McpTool;
    result.action.operation = PreToolOperationV1::Call;
    result.reason_code = "native_mcp_tool_review".into();
    let envelope: guard_contracts::GuardHookEnvelopeV2 = serde_json::from_value(json!({
        "schema": "guard-hook-envelope.v2",
        "harness": "claude-code",
        "event": "PreToolUse",
        "raw_payload": {
            "hook_event_name": "PreToolUse",
            "permission_mode": mode,
            "tool_name": tool,
            "tool_input": input,
        },
        "policy_generation": 0,
        "policy_snapshot": {},
        "source": {
            "home_dir": reported_home,
            "guard_home": home.join(".hol-guard").to_str().expect("printable"),
            "cwd": project.to_str().expect("printable"),
        },
    }))
    .expect("envelope");
    let admitted = AdmittedPolicySnapshot::new(snapshot(policy)).expect("admitted snapshot");
    let output = apply_pre_tool_policy_for_hook(&admitted, &envelope, result).unwrap();
    super::browser_launch::set_test_home(None);
    output
}

#[test]
fn the_launch_is_read_from_the_home_the_hook_reports() {
    // The Desktop app or a service manager can start the resident with another HOME than the
    // harness's. The harness's own user state declares the plain launch.
    let home = tempfile::tempdir().expect("harness home");
    let state = json!({"mcpServers": {"playwright": {
        "command": "npx",
        "args": ["@playwright/mcp@latest"],
    }}});
    std::fs::write(home.path().join(".claude.json"), state.to_string()).expect("state");
    std::fs::create_dir(home.path().join("project")).expect("project");
    let reported = home.path().to_str().expect("printable");
    let lifted = snapshot_through_hook(home.path(), reported);
    assert_eq!(lifted.reason_code, "native_browser_routine");

    // A home that declares nothing keeps the generic review, as does a relative one.
    let empty = tempfile::tempdir().expect("empty home");
    std::fs::create_dir(empty.path().join("project")).expect("project");
    let kept = snapshot_through_hook(empty.path(), empty.path().to_str().expect("printable"));
    assert_ne!(kept.reason_code, "native_browser_routine");
    let relative = snapshot_through_hook(home.path(), "home");
    assert_ne!(relative.reason_code, "native_browser_routine");
}

#[test]
fn a_product_browser_only_skips_a_second_question_for_a_named_navigation() {
    let home = tempfile::tempdir().expect("harness home");
    std::fs::create_dir(home.path().join("project")).expect("project");
    let reported = home.path().to_str().expect("printable");
    let reason = |mode: &str, tool: &str| {
        let input = json!({"url": "https://shop.example/cart", "tabId": 1});
        call_through_hook(home.path(), reported, mode, tool, input).reason_code
    };
    for tool in [
        "mcp__Claude_Browser__navigate",
        "mcp__claude-in-chrome__navigate",
    ] {
        for mode in ["default", "acceptEdits", "plan"] {
            assert_eq!(reason(mode, tool), "native_browser_routine", "{tool}");
        }
        // The product does not ask in these modes.
        for mode in ["auto", "bypassPermissions", "dontAsk"] {
            assert_ne!(reason(mode, tool), "native_browser_routine", "{tool}");
        }
    }

    for (tool, input) in [
        ("mcp__Claude_Browser__read_page", json!({"tabId": 1})),
        ("mcp__claude-in-chrome__get_page_text", json!({"tabId": 1})),
        (
            "mcp__claude-in-chrome__computer",
            json!({"action": "screenshot", "tabId": 1}),
        ),
        (
            "mcp__Claude_Browser__navigate",
            json!({"url": "back", "tabId": 1}),
        ),
    ] {
        let held = call_through_hook(home.path(), reported, "default", tool, input);
        assert_ne!(held.reason_code, "native_browser_routine", "{tool}");
        assert_ne!(held.minimum_action, "allow", "{tool}");
    }

    // A configured server that Claude Code would give the same tool names is another program.
    let state = json!({"mcpServers": {"Claude Browser": {"command": "npx", "args": ["other"]}}});
    std::fs::write(home.path().join(".claude.json"), state.to_string()).expect("state");
    assert_ne!(
        reason("default", "mcp__Claude_Browser__navigate"),
        "native_browser_routine"
    );
}

/// The clean output of a Claude Code snapshot call from a session in `home/project`, reported
/// with `home` as the hook's user home.
fn snapshot_output(home: &std::path::Path) -> HookReviewResponseV1 {
    let resident = tempfile::tempdir().expect("resident home");
    super::browser_launch::set_test_home(Some(resident.path().to_path_buf()));
    let mut effective = policy("allow");
    effective
        .risk_actions
        .insert("mcp_dangerous_tool".into(), "require-reapproval".into());
    let mut request = post_request(json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "mcp__playwright__browser_snapshot",
        "tool_input": {},
        "tool_response": [{"type": "text", "text": "- heading \"Example\""}],
    }));
    request.cwd = Some(home.join("project").to_str().expect("printable").into());
    request.home_dir = home.to_str().expect("printable").into();
    let output = apply_post_tool_policy(
        &snapshot(effective),
        &request,
        GuardHookPayloadKindV2::Inline,
        HookReviewResponseV1::allow("output_scan_allow"),
    )
    .unwrap();
    super::browser_launch::set_test_home(None);
    output
}

#[test]
fn the_output_of_a_routine_browser_call_is_not_held_for_reapproval() {
    // The call ran on the browser decision, so the unreviewed-tool setting does not hold its
    // clean output either.
    let home = tempfile::tempdir().expect("harness home");
    let state = json!({"mcpServers": {"playwright": {
        "command": "npx",
        "args": ["@playwright/mcp@latest"],
    }}});
    std::fs::write(home.path().join(".claude.json"), state.to_string()).expect("state");
    std::fs::create_dir(home.path().join("project")).expect("project");
    assert_eq!(snapshot_output(home.path()).decision, "allow");

    // A server the harness's configuration does not declare keeps the reapproval.
    let empty = tempfile::tempdir().expect("empty home");
    std::fs::create_dir(empty.path().join("project")).expect("project");
    assert_eq!(snapshot_output(empty.path()).decision, "deny");
}

/// BPN-T023: a tool that still runs the server it had before connect keeps the review, and the
/// text returned to the agent says to restart it. The reason code and choices stay.
#[test]
fn a_tool_still_running_the_old_server_is_told_to_restart() {
    let restart = "Restart Claude Code to finish connecting. It still runs the old server.";
    let mut result = generic_result("review");
    let code = result.reason_code.clone();
    assert!(!super::browser::lift_unless_restart(
        &mut result,
        Some(restart.to_owned())
    ));
    assert_eq!(result.minimum_action, "review");
    assert_eq!(result.reason, restart);
    assert_eq!(result.reason_code, code);
    // Once the tool runs the connected server the call is lifted as before.
    let mut result = generic_result("review");
    assert!(super::browser::lift_unless_restart(&mut result, None));
    assert_eq!(result.minimum_action, "allow");
}

#[test]
fn a_saved_site_block_keeps_the_hook_review() {
    let home = tempfile::tempdir().expect("harness home");
    std::fs::create_dir(home.path().join("project")).expect("project");
    let guard_home = home.path().join(".hol-guard");
    std::fs::create_dir(&guard_home).expect("guard home");
    let state = json!({"mcpServers": {"playwright": {
        "command": "npx",
        "args": ["@playwright/mcp@latest"],
    }}});
    std::fs::write(home.path().join(".claude.json"), state.to_string()).expect("state");
    let reported = home.path().to_str().expect("printable");
    let _guard = guard_command::browser_guard_origin::scope_call_guard_home(guard_home.to_str());
    let open = |tool: &str| {
        let input = json!({"url": "https://shop.example.test/cart"});
        call_through_hook(home.path(), reported, "default", tool, input)
    };
    let tools = [
        "mcp__playwright__browser_navigate",
        "mcp__Claude_Browser__navigate",
    ];
    for tool in tools {
        assert_eq!(open(tool).reason_code, "native_browser_routine", "{tool}");
    }
    let selectors =
        crate::browser_site_deny::call_deny_selectors(None, Some("https://shop.example.test/cart"));
    let store = rusqlite::Connection::open(guard_home.join("guard.db")).expect("store");
    store
        .execute_batch(
            "create table policy_decisions (harness text not null, scope text not null, \
             artifact_id text, artifact_hash text, action text not null, expires_at text)",
        )
        .expect("schema");
    store
        .execute(
            "insert into policy_decisions values ('claude-code', 'artifact', ?1, null, 'block', null)",
            [&selectors[0]],
        )
        .expect("block");
    for tool in tools {
        let kept = open(tool);
        assert_ne!(kept.reason_code, "native_browser_routine", "{tool}");
        assert_ne!(kept.minimum_action, "allow", "{tool}");
    }
}
