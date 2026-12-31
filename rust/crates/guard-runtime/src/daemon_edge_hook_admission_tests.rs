use serde_json::{json, Map, Value};

use super::*;

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

#[test]
fn events_normalize_to_the_four_the_daemon_tells_apart() {
    let event = |payload: Value| runtime_event(&object(payload));
    assert_eq!(event(json!({})), "PreToolUse");
    assert_eq!(
        event(json!({"event": "before_shell_execution"})),
        "PreToolUse"
    );
    assert_eq!(
        event(json!({"hookEventName": "after-read-file"})),
        "PostToolUse"
    );
    assert_eq!(
        event(json!({"hook_name": "permission_request_v2"})),
        "PermissionRequest"
    );
    assert_eq!(
        event(json!({"event": " ", "hook_event_name": "prompt"})),
        "UserPromptSubmit"
    );
    assert_eq!(event(json!({"event": "SessionStart"})), "SessionStart");
}

#[test]
fn the_reply_event_is_spelled_as_the_hook_sent_it() {
    let event = |payload: Value| reply_event(&object(payload));
    assert_eq!(event(json!({"event": "x"})), "x");
    assert_eq!(
        event(json!({"hook_event_name": 3, "event": "x"})),
        "PreToolUse"
    );
    assert_eq!(event(json!({"hook_event_name": " y "})), "y");
}

#[test]
fn decisions_take_the_first_lane() {
    assert_eq!(lane("PreToolUse"), "decision");
    assert_eq!(lane("UserPromptSubmit"), "decision");
    assert_eq!(lane("PostToolUse"), "content-security");
}

#[test]
fn hints_are_taken_out_of_the_payload() {
    let mut payload = object(json!({"guard_remaining_ms": 1500, "a": 1}));
    assert_eq!(take_hint(&mut payload), (Some(1.5), false));
    assert!(!payload.contains_key("guard_remaining_ms"));
    let mut payload = object(json!({"guard_remaining_seconds": true}));
    assert_eq!(take_hint(&mut payload), (None, false));
    assert_eq!(take_hint(&mut Map::new()), (None, true));
}

#[test]
fn deadlines_stay_inside_the_admission_window() {
    assert!((expires_at(100.0, None, true, false, false) - 102.75).abs() < 1e-9);
    assert!((expires_at(100.0, Some(9.0), false, false, false) - 103.0).abs() < 1e-9);
    assert!((expires_at(100.0, Some(0.0), false, false, false) - 100.1).abs() < 1e-9);
    assert!((expires_at(100.0, None, true, true, false) - 109.75).abs() < 1e-9);
    assert!((expires_at(100.0, Some(2.0), false, true, false) - 101.75).abs() < 1e-9);
}

#[test]
fn qoder_tool_hooks_may_use_the_budget_their_bridge_hints() {
    // The Qoder host waits 310 s for a hook that may carry an approval
    // request and its bridge waits 5 s for the daemon, so the route has to
    // admit the review for longer than the scheduler's own service estimate
    // (MAX_SERVICE_SECONDS + SERIALIZATION_RESERVE_SECONDS = 2.85 s), or the
    // daemon refuses a qoder tool hook before it starts.
    let hinted = uses_hinted_tool_budget("qoder");
    assert!(hinted);
    assert!((expires_at(100.0, Some(5.0), false, false, hinted) - 104.35).abs() < 1e-9);
    assert!(expires_at(100.0, Some(5.0), false, false, hinted) - 100.0 > 2.85);
}

#[test]
fn omp_tool_hooks_may_use_their_whole_hinted_budget() {
    // The Oh My Pi extension hints 7.35 s for a tool hook; other routes stop at 3 s.
    assert!((expires_at(100.0, Some(7.35), false, false, true) - 106.7).abs() < 1e-9);
    assert!((expires_at(100.0, Some(7.35), false, false, false) - 103.0).abs() < 1e-9);
    assert!((expires_at(100.0, Some(30.0), false, false, true) - 119.75).abs() < 1e-9);
    assert!((expires_at(100.0, None, true, false, true) - 102.75).abs() < 1e-9);
}

#[test]
fn claude_code_tool_hooks_wait_as_long_as_their_bridge_does() {
    // The Claude Code bridge waits up to 5.5 s for the daemon and hints what
    // is left; Claude Code itself gives the hook 30 s. A review that stopped at
    // 3 s denied tool calls on a loaded host while the bridge still waited.
    assert!(uses_hinted_tool_budget("claude-code"));
    assert!(uses_hinted_tool_budget("omp"));
    for route in ["pi", "cursor", "opencode", "claude", ""] {
        assert!(!uses_hinted_tool_budget(route), "{route}");
    }
    let claude = uses_hinted_tool_budget("claude-code");
    let expires = expires_at(100.0, Some(5.5), false, false, claude);
    assert!((expires - 104.85).abs() < 1e-9);
    // Even a late answer has to reach the bridge before its 5.5 s wait ends.
    assert!(expires + LATE_ANSWER_GRACE.as_secs_f64() <= 105.25 + 1e-9);
    // A tool hook's bridge now waits up to 17.5 s, and the review may use it
    // rather than stopping at 8 s and denying the call for lack of time.
    let tool = expires_at(100.0, Some(17.4), false, false, claude);
    assert!((tool - 116.75).abs() < 1e-9);
    assert!(tool + LATE_ANSWER_GRACE.as_secs_f64() <= 117.4 + 1e-9);
    assert!((expires_at(100.0, None, true, false, claude) - 102.75).abs() < 1e-9);
}

#[test]
fn codex_tool_hooks_wait_as_long_as_their_bridge_does() {
    // Codex gives a tool hook 125 s and its bridge waits 8.5 s for the daemon.
    // A review that stopped at 3 s denied git reads on a loaded host while the
    // bridge and Codex were both still waiting.
    let codex = uses_hinted_tool_budget("codex");
    assert!(codex);
    let expires = expires_at(100.0, Some(8.4), false, false, codex);
    assert!((expires - 107.75).abs() < 1e-9);
    assert!(expires + LATE_ANSWER_GRACE.as_secs_f64() <= 108.4 + 1e-9);
    // The bridge's own wait sets the hint it sends, so a bridge that stopped
    // at 4 s again would cut the review back to about 3 s.
    let bridge = crate::codex_hook_bridge::RPC_TIMEOUT.as_secs_f64();
    let hinted = expires_at(100.0, Some(bridge - 0.1), false, false, codex);
    assert!(
        hinted - 100.0 >= 7.5,
        "bridge wait leaves only {}s",
        hinted - 100.0
    );
    assert!(hinted + LATE_ANSWER_GRACE.as_secs_f64() <= 100.0 + bridge);
    assert!((expires_at(100.0, Some(8.4), false, false, false) - 103.0).abs() < 1e-9);
}

#[test]
fn grok_tool_hooks_wait_as_long_as_their_bridge_does() {
    // Grok gives a PreToolUse hook 90 s and its bridge waits up to 17.5 s for
    // the daemon and hints what is left. Stopping at 3 s denied parallel
    // read_file and run_terminal_command bursts while Grok was still waiting.
    let grok = uses_hinted_tool_budget("grok");
    assert!(grok);
    let expires = expires_at(100.0, Some(17.4), false, false, grok);
    assert!((expires - 116.75).abs() < 1e-9);
    assert!(expires + LATE_ANSWER_GRACE.as_secs_f64() <= 117.4 + 1e-9);
    assert!((expires_at(100.0, None, true, false, grok) - 102.75).abs() < 1e-9);
}

#[test]
fn the_client_key_digests_workspace_and_session() {
    let payload = object(json!({"session_id": "", "thread_id": "t"}));
    let key = client_key(&payload, Some("/w"));
    assert_eq!(key.len(), 32);
    assert_ne!(key, client_key(&payload, None));
    assert_eq!(
        key,
        client_key(&object(json!({"thread_id": "t"})), Some("/w"))
    );
}

#[test]
fn only_exec_command_names_a_workdir() {
    let named = |payload: Value| exec_workdir(&object(payload));
    assert_eq!(
        named(json!({"tool_name": " Exec_Command ", "tool_input": {"workdir": "/w"}})),
        (true, Some("/w".to_owned()))
    );
    assert_eq!(
        named(json!({"tool_name": "exec_command", "tool_input": {"workdir": 1}})),
        (true, None)
    );
    assert_eq!(
        named(json!({"tool_name": "bash", "tool_input": {"workdir": "/w"}})),
        (false, None)
    );
}

#[test]
fn truthiness_follows_python() {
    assert!(!truthy(None));
    assert!(!truthy(Some(&json!(""))));
    assert!(!truthy(Some(&json!(0))));
    assert!(truthy(Some(&json!("/w"))));
}

#[test]
fn a_workspace_rejection_is_reported_as_the_workspace() {
    let directories = Directories {
        verdicts: vec![
            json!({"parameter": "workspace-query", "trusted": false, "reason": "r"}),
            json!({"parameter": "home", "trusted": true, "path": "/h"}),
        ],
        unavailable: None,
    };
    assert_eq!(directories.require("home"), Ok(Some("/h".to_owned())));
    assert_eq!(directories.require("guard-home"), Ok(None));
    assert_eq!(
        directories.require("workspace-query"),
        Err(Rejection {
            parameter: "workspace".to_owned(),
            reason: "r".to_owned(),
        })
    );
    let unavailable = Directories {
        verdicts: Vec::new(),
        unavailable: Some("guard-home".to_owned()),
    };
    assert_eq!(
        unavailable
            .require("home")
            .map_err(|rejection| rejection.reason),
        Err(DIRECTORY_TRUST_UNAVAILABLE.to_owned())
    );
}

#[test]
fn nothing_named_settles_to_nothing() {
    let directories = Directories::settle("/g", "/h", &[("home", None, None)]);
    assert_eq!(directories.require("home"), Ok(None));
}

#[test]
fn a_payload_reference_needs_version_one_a_path_and_a_digest() {
    let digest = "A".repeat(64);
    let read = |reference: Value| {
        let payload = json!({ "guard_payload_ref": reference });
        payload_reference(payload.as_object().unwrap_or_else(|| unreachable!()))
    };
    assert_eq!(
        payload_reference(&Map::new()),
        Ok(None),
        "an inline payload names no reference"
    );
    assert_eq!(read(json!("not-an-object")), Ok(None));
    assert_eq!(
        read(json!({"version": 1, "path": "/tmp/p", "sha256": digest})),
        Ok(Some("/tmp/p".to_owned()))
    );
    assert_eq!(read(json!({"version": 1})), Err(()));
    assert_eq!(
        read(json!({"version": 2, "path": "/tmp/p", "sha256": digest})),
        Err(())
    );
    assert_eq!(
        read(json!({"version": 1, "path": "/tmp/p", "sha256": "abc"})),
        Err(())
    );
    assert_eq!(
        read(json!({"version": 1, "path": "/tmp/p", "sha256": "z".repeat(64)})),
        Err(())
    );
}

fn rejection(parameter: &str, reason: &str) -> Rejection {
    Rejection {
        parameter: parameter.to_owned(),
        reason: reason.to_owned(),
    }
}

#[test]
fn a_refused_working_directory_that_does_not_exist_is_answered_at_once() {
    let root = tempfile::tempdir().expect("temporary directory");
    let shell = object(json!({"tool_name": "Bash"}));
    let present = root.path().to_string_lossy().into_owned();
    let mistyped = root.path().join("projects-gfull-s171").join("pluggy");
    let mistyped = mistyped.to_string_lossy().into_owned();
    let outside = Rejection {
        parameter: "workspace".to_owned(),
        reason: "unexpected_root".to_owned(),
    };

    let reason = missing_workdir(
        "PreToolUse",
        &shell,
        &outside,
        &[Some(&mistyped), Some(&present), None],
    )
    .expect("a missing working directory is named");
    assert!(reason.contains("working directory does not exist"));
    assert!(reason.contains(&mistyped));
    // The payload `cwd` is the one refused when no workdir was named.
    assert!(missing_workdir(
        "PreToolUse",
        &shell,
        &outside,
        &[None, Some(&mistyped), None]
    )
    .is_some());
}

#[test]
fn a_refused_working_directory_that_exists_still_goes_to_review() {
    let root = tempfile::tempdir().expect("temporary directory");
    let shell = object(json!({"tool_name": "Bash"}));
    let present = root.path().to_string_lossy().into_owned();
    let missing = root.path().join("absent").to_string_lossy().into_owned();
    let outside = rejection("workspace", "unexpected_root");

    assert_eq!(
        missing_workdir(
            "PreToolUse",
            &shell,
            &outside,
            &[Some(&present), Some(&missing), None]
        ),
        None
    );
    assert_eq!(
        missing_workdir(
            "PreToolUse",
            &shell,
            &outside,
            &[None, Some("relative/dir"), None]
        ),
        None
    );
    assert_eq!(
        missing_workdir("PreToolUse", &shell, &outside, &[None, None, None]),
        None
    );
    assert_eq!(
        missing_workdir(
            "UserPromptSubmit",
            &shell,
            &outside,
            &[Some(&missing), None, None]
        ),
        None
    );
    assert_eq!(
        missing_workdir(
            "PostToolUse",
            &shell,
            &outside,
            &[Some(&missing), None, None]
        ),
        None
    );
    let home = rejection("home", "unexpected_root");
    assert_eq!(
        missing_workdir("PreToolUse", &shell, &home, &[Some(&missing), None, None]),
        None
    );
    let unresolvable = rejection("workspace", "invalid_action_workdir");
    assert_eq!(
        missing_workdir(
            "PreToolUse",
            &shell,
            &unresolvable,
            &[Some(&missing), None, None]
        ),
        None
    );
}

#[test]
fn a_call_that_starts_no_command_needs_no_working_directory() {
    let root = tempfile::tempdir().expect("temporary directory");
    let missing = root.path().join("absent").to_string_lossy().into_owned();
    let outside = rejection("workspace", "unexpected_root");
    let refused = |payload: Value| {
        missing_workdir(
            "PreToolUse",
            &object(payload),
            &outside,
            &[None, Some(&missing), None],
        )
        .is_some()
    };
    for name in ["Read", "Write", "Glob", "mcp__folders__change_directory"] {
        assert!(!refused(json!({"tool_name": name})), "{name}");
    }
    for name in [
        "Bash",
        "bash",
        "shell",
        "exec",
        "exec_command",
        "functions.exec_command",
    ] {
        assert!(refused(json!({"tool_name": name})), "{name}");
    }
    assert!(refused(json!({"toolName": "Bash"})));
    assert!(refused(json!({"tool_name": " ", "toolName": "Bash"})));
    assert!(!refused(json!({"tool_name": " ", "toolName": "Read"})));
    assert!(refused(json!({"tool_input": {"command": "pwd"}})));
}

#[test]
fn an_app_that_leaves_a_missing_folder_by_itself_is_not_held_there() {
    use crate::daemon_edge::reads::HANDSHAKE_SCHEMA;

    let root = tempfile::tempdir().expect("temporary directory");
    let home = std::fs::canonicalize(root.path()).expect("the directory exists");
    let handshake = json!({
        "schema": HANDSHAKE_SCHEMA,
        "auth_token": "missing-folder-test-value",
        "guard_home": home.to_str().unwrap(),
        "store_path": home.join("guard.db").to_str().unwrap(),
        "source": "default",
        "busy_timeout_ms": 2000,
    });
    let config = ReadConfig::from_line(&serde_json::to_vec(&handshake).unwrap()).unwrap();
    assert!(app_carries_on(&config, "claude-code"));
    assert!(app_carries_on(&config, "claude"));
    // Cursor's hook arrives on Claude Code's route, under its own name.
    for harness in ["cursor", "codex", "devin", "qoder", "zcode", ""] {
        assert!(!app_carries_on(&config, harness), "{harness}");
    }
    crate::hook_watch_posture::tests::sign_postures(&home, "enforce", &[("codex", "watch")]);
    assert!(app_carries_on(&config, "codex"));
    assert!(!app_carries_on(&config, "qoder"));
}
