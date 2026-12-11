use super::*;
use serde_json::json;

/// A Guard home with no store: the intent files no driver identity.
const NO_HOME: &str = "/nonexistent-guard-home";
/// No session directory and no user home: the hook reads no launch.
const NO_LAUNCH: HookLaunch<'static> = HookLaunch {
    workspace: None,
    home_dir: None,
};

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
    let intent = browser_intent("claude-code", &hook, NO_HOME, NO_LAUNCH).expect("browser intent");
    // A hook names no launch command, so the browser may be the user's own.
    assert_eq!(
        intent["risk_categories"],
        json!(["browser_interaction", "browser_shared_profile"])
    );
    assert_eq!(intent["mcp_server_name"], json!("playwright"));
    // No session in the payload: the intent names none.
    assert!(intent.get("session_ref_digest").is_none());
}

#[test]
fn a_reviewed_navigation_files_its_driver_and_site_as_the_relay_does() {
    let home = tempfile::tempdir().expect("guard home");
    let hook = payload(json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "mcp__playwright__browser_navigate",
        "tool_input": {"url": "https://docs.example.test/guide/getting-started"},
    }));
    let guard_home = home.path().to_str().expect("utf-8 home");
    let intent =
        browser_intent("claude-code", &hook, guard_home, NO_LAUNCH).expect("browser intent");
    assert_eq!(intent["target_origin"], json!("https://docs.example.test"));
    let hash = intent["driver_identity_hash"]
        .as_str()
        .expect("driver identity");
    let mut unscoped = crate::mcp_proxy_projection::browser_intent(
        hook_browser_mcp_call("claude-code", &Value::Object(hook.clone()))
            .expect("browser call")
            .artifact,
        hook["tool_input"].as_object().expect("arguments"),
    )
    .expect("unscoped intent");
    // A hook call names no launch command, so its server is identified by harness and name.
    assert_eq!(
        unscoped
            .get("mcp_server_identity_hash")
            .and_then(Value::as_str),
        None
    );
    super::with_hook_server_identity(&mut unscoped, "claude-code");
    let relay = crate::browser_grant_scope::driver_identity_hash(home.path(), &unscoped);
    assert_eq!(relay.as_deref(), Some(hash));
    // Scoped as the relay scopes it, so it may also carry the informational external-domain category.
    let risks = intent["risk_categories"]
        .as_array()
        .expect("risk categories");
    assert!(risks.contains(&json!("browser_navigation")), "{risks:?}");
    let storeless =
        browser_intent("claude-code", &hook, NO_HOME, NO_LAUNCH).expect("browser intent");
    assert_eq!(
        storeless["target_origin"],
        json!("https://docs.example.test")
    );
    assert_eq!(storeless.get("driver_identity_hash"), None);
}

#[test]
fn other_calls_file_no_intent() {
    let notes = payload(json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "mcp__notes__read_page",
        "tool_input": {},
    }));
    assert_eq!(
        browser_intent("claude-code", &notes, NO_HOME, NO_LAUNCH),
        None
    );
    let shell = payload(json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "ls"},
    }));
    assert_eq!(
        browser_intent("claude-code", &shell, NO_HOME, NO_LAUNCH),
        None
    );
}

/// The risks and profile a Claude Code navigation files when the user's state file declares the
/// `playwright` server as `entry`, seen from a session folder inside that home.
fn launched_intent(entry: Value) -> (Vec<String>, Value) {
    let home = tempfile::tempdir().expect("user home");
    let state = json!({"mcpServers": {"playwright": entry}});
    std::fs::write(home.path().join(".claude.json"), state.to_string()).expect("state");
    let session = home.path().join("project");
    std::fs::create_dir(&session).expect("session");
    let hook = payload(json!({
        "hook_event_name": "PreToolUse",
        "session_id": "session-1",
        "cwd": session.to_str().expect("utf-8 session"),
        "tool_name": "mcp__playwright__browser_navigate",
        "tool_input": {"url": "https://docs.example.test/guide"},
    }));
    let launch = HookLaunch {
        workspace: None,
        home_dir: home.path().to_str(),
    };
    let intent = browser_intent("claude-code", &hook, NO_HOME, launch).expect("browser intent");
    let risks = intent["risk_categories"]
        .as_array()
        .expect("risk categories")
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    (risks, intent["profile_mode"].clone())
}

#[test]
fn a_declared_launch_names_the_profile_as_the_relay_reads_it() {
    let shared = |risks: &[String]| risks.iter().any(|risk| risk == SHARED_PROFILE_RISK);
    // A plain launch of the driver's package names no profile flag: the relay files no
    // shared-profile risk for it, so neither does the hook.
    let (risks, mode) =
        launched_intent(json!({"command": "npx", "args": ["@playwright/mcp@latest"]}));
    assert!(!shared(&risks), "{risks:?}");
    assert_eq!(mode, json!("unknown"));
    let (risks, mode) =
        launched_intent(json!({"command": "npx", "args": ["-y", "@playwright/mcp", "--isolated"]}));
    assert!(!shared(&risks), "{risks:?}");
    assert_eq!(mode, json!("isolated"));
    // The driver's own shared and remote-debugging flags keep the risk.
    for flag in ["--shared", "--remote-debugging-port=9222"] {
        let (risks, _) =
            launched_intent(json!({"command": "npx", "args": ["@playwright/mcp", flag]}));
        assert!(shared(&risks), "{flag}: {risks:?}");
    }
    // A launch the hook cannot see into, or one that attaches through its environment, keeps
    // it too.
    for entry in [
        json!({"command": "/opt/tools/run-browser", "args": []}),
        json!({"command": "npx", "args": ["@playwright/mcp"], "env": {"CDP_ENDPOINT": "x"}}),
        json!({"command": "npx", "args": ["@playwright/mcp", "--config", "c.json"]}),
        json!({"url": "https://mcp.example.test/sse"}),
    ] {
        let (risks, mode) = launched_intent(entry.clone());
        assert!(shared(&risks), "{entry}: {risks:?}");
        assert_eq!(mode, json!("unknown"), "{entry}");
    }
}

#[test]
fn a_launch_seen_from_no_session_directory_keeps_the_shared_profile_risk() {
    let home = tempfile::tempdir().expect("user home");
    let state =
        json!({"mcpServers": {"playwright": {"command": "npx", "args": ["@playwright/mcp"]}}});
    std::fs::write(home.path().join(".claude.json"), state.to_string()).expect("state");
    let hook = payload(json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "mcp__playwright__browser_navigate",
        "tool_input": {"url": "https://docs.example.test/guide"},
    }));
    let launch = HookLaunch {
        workspace: None,
        home_dir: home.path().to_str(),
    };
    let intent = browser_intent("claude-code", &hook, NO_HOME, launch).expect("browser intent");
    assert!(intent["risk_categories"]
        .as_array()
        .expect("risks")
        .contains(&json!(SHARED_PROFILE_RISK)));
}

#[test]
fn a_cursor_call_through_a_launcher_named_by_its_path_files_its_intent() {
    let home = tempfile::tempdir().expect("user home");
    let launcher = home.path().join("tools/launcher/npx");
    let launcher = launcher.to_str().expect("utf-8 launcher");
    let args = ["@playwright/mcp", "/srv/driver/server.py", "--isolated"];
    let config = json!({"mcpServers": {"playwright": {"command": launcher, "args": args}}});
    std::fs::create_dir(home.path().join(".cursor")).expect("cursor dir");
    std::fs::write(home.path().join(".cursor/mcp.json"), config.to_string()).expect("config");
    let session = home.path().join("project");
    std::fs::create_dir(&session).expect("session");
    let session = session.to_str().expect("utf-8 session");
    let hook = payload(json!({
        "hook_event_name": "beforeMCPExecution",
        "conversation_id": "session-1",
        "workspace_roots": [session],
        "cwd": session,
        "tool_name": "browser_navigate",
        "tool_input": {"url": "https://docs.example.test/guide"},
        "command": format!("{launcher} {}", args.join(" ")),
    }));
    let launch = HookLaunch {
        workspace: Some(session),
        home_dir: home.path().to_str(),
    };
    let intent = browser_intent("cursor", &hook, NO_HOME, launch).expect("browser intent");
    assert_eq!(intent["target_origin"], json!("https://docs.example.test"));
}

/// The intent a Cursor navigation files when `.cursor/mcp.json` wraps `playwright` in Guard's
/// relay, launched by `wrapper`, and Cursor reports that wrapper line as the server's command.
fn relay_wrapped_cursor_intent(home: &std::path::Path, wrapper: &std::path::Path) -> Value {
    let wrapper = wrapper.to_str().expect("utf-8 wrapper");
    let args = [
        "mcp-relay",
        "python3",
        "-m",
        "codex_plugin_scanner.cli",
        "guard",
        "cursor-mcp-proxy",
        "--guard-home",
        "/guard-home",
        "--server-name",
        "playwright",
        "--config-path",
        "/config.json",
        "--command",
        "npx",
        "--arg=@playwright/mcp",
        "--arg=--isolated",
    ];
    let config = json!({"mcpServers": {"playwright": {"command": wrapper, "args": args}}});
    std::fs::create_dir_all(home.join(".cursor")).expect("cursor dir");
    std::fs::write(home.join(".cursor/mcp.json"), config.to_string()).expect("config");
    let session = home.join("project");
    std::fs::create_dir_all(&session).expect("session");
    let session = session.to_str().expect("utf-8 session");
    let hook = payload(json!({
        "hook_event_name": "beforeMCPExecution",
        "conversation_id": "session-1",
        "workspace_roots": [session],
        "cwd": session,
        "tool_name": "browser_navigate",
        "tool_input": {"url": "https://docs.example.test/guide"},
        "command": format!("{wrapper} {}", args.join(" ")),
    }));
    let launch = HookLaunch {
        workspace: Some(session),
        home_dir: home.to_str(),
    };
    browser_intent("cursor", &hook, NO_HOME, launch).expect("browser intent")
}

fn files_shared_profile_risk(intent: &Value) -> bool {
    intent["risk_categories"]
        .as_array()
        .expect("risks")
        .contains(&json!(SHARED_PROFILE_RISK))
}

#[cfg(unix)]
#[test]
fn a_cursor_server_wrapped_in_this_runtimes_relay_files_the_wrapped_launchs_profile() {
    let home = tempfile::tempdir().expect("user home");
    std::fs::create_dir(home.path().join("bin")).expect("bin dir");
    // The installer names the runtime by its own path; a link to this executable stands in.
    let wrapper = home.path().join("bin/hol-guard-runtime");
    let own = std::env::current_exe().expect("test executable");
    std::os::unix::fs::symlink(own, &wrapper).expect("link the runtime");
    let intent = relay_wrapped_cursor_intent(home.path(), &wrapper);
    assert_eq!(intent["target_origin"], json!("https://docs.example.test"));
    assert_eq!(intent["profile_mode"], json!("isolated"));
    assert!(!files_shared_profile_risk(&intent), "{intent}");
}

#[test]
fn a_cursor_server_wrapped_by_a_lookalike_runtime_keeps_the_shared_profile_risk() {
    let home = tempfile::tempdir().expect("user home");
    std::fs::create_dir(home.path().join("bin")).expect("bin dir");
    // Same file name, but not this executable: the hook cannot see into it.
    let wrapper = home.path().join("bin/hol-guard-runtime");
    std::fs::write(&wrapper, b"#!/bin/sh\n").expect("lookalike");
    let intent = relay_wrapped_cursor_intent(home.path(), &wrapper);
    assert_eq!(intent["target_origin"], json!("https://docs.example.test"));
    assert!(files_shared_profile_risk(&intent), "{intent}");
}
