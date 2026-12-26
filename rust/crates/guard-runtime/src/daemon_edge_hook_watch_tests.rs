use std::fs;
use std::path::Path;
use std::time::Duration;

use serde_json::{json, Map, Value};

use super::super::admission::{MISSING_WORKDIR_CODE, PAYLOAD_REFERENCE_KEY};
use super::super::{Hook, NativeReads, ReadConfig};
use super::{goes_on, may_be_held, passing_code, unless_watched};
use crate::hook_watch_posture::tests::sign_postures;
use crate::package_authority_config::HOME_CONFIG_FILENAME;

const NOT_READY: &str = "native_policy_not_ready";

struct Home {
    _root: tempfile::TempDir,
    path: std::path::PathBuf,
}

/// A Guard home whose signed posture and settings each put every app of
/// `signed` and `set` in the posture named beside it, and protect the rest.
fn home(signed: &[(&str, &str)], set: &[(&str, &str)]) -> Home {
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = crate::test_paths::real(root.path());
    sign_postures(&path, "enforce", signed);
    let mut text = "protection_posture = \"protected\"\n[harness_postures]\n".to_owned();
    for (harness, posture) in set {
        text.push_str(&format!("{harness} = \"{posture}\"\n"));
    }
    fs::write(path.join(HOME_CONFIG_FILENAME), text).unwrap();
    Home { _root: root, path }
}

fn watched() -> Home {
    let apps = [
        ("claude-code", "watch"),
        ("codex", "watch"),
        ("cursor", "watch"),
        ("devin", "watch"),
    ];
    home(&apps, &apps)
}

#[test]
fn a_watched_app_goes_on_when_the_daemon_reached_no_verdict() {
    let home = watched();
    for harness in ["claude-code", "claude", "codex"] {
        for code in super::STARTUP_TRANSIENT_CODES {
            assert!(goes_on(&home.path, harness, code), "{harness} {code}");
        }
    }
}

#[test]
fn a_lasting_fault_or_a_verdict_stays_refused_in_watch() {
    let home = watched();
    for code in [
        "",
        "native_policy_rollback_detected",
        "native_command_review_required",
        "hook_guard_home_mismatch",
        MISSING_WORKDIR_CODE,
    ] {
        assert!(!goes_on(&home.path, "claude-code", code), "{code}");
    }
}

#[test]
fn an_app_that_needs_an_answer_keeps_the_refusal() {
    let home = watched();
    for harness in ["cursor", "devin", "unknown", ""] {
        assert!(!goes_on(&home.path, harness, NOT_READY), "{harness}");
    }
}

#[test]
fn a_protected_app_keeps_the_refusal() {
    let protected = [("claude-code", "protected"), ("codex", "watch")];
    let home = home(&protected, &protected);
    assert!(!goes_on(&home.path, "claude-code", NOT_READY));
    assert!(goes_on(&home.path, "codex", NOT_READY));
}

#[test]
fn both_the_signed_posture_and_the_settings_must_say_watch() {
    let watch = [("claude-code", "watch")];
    let protected = [("claude-code", "protected")];
    let refused = |home: &Path| !goes_on(home, "claude-code", NOT_READY);
    // Protection was turned back on and the new policy is not published yet.
    assert!(refused(&home(&watch, &protected).path));
    assert!(refused(&home(&watch, &[]).path));
    // Watch was turned on and is not signed yet.
    assert!(refused(&home(&protected, &watch).path));

    let unreadable = home(&watch, &watch);
    assert!(!refused(&unreadable.path));
    fs::write(unreadable.path.join(HOME_CONFIG_FILENAME), "not = [toml").unwrap();
    assert!(refused(&unreadable.path));

    let unsigned = home(&watch, &watch);
    fs::remove_dir_all(unsigned.path.join("native-runtime")).unwrap();
    assert!(refused(&unsigned.path));
}

/// What the user or the agent can do about Guard itself is said in the
/// refusal: Claude Code's answer allows or explains a recovery command, and
/// Codex's bridge reads the code to let the command run.
#[test]
fn a_recovery_command_keeps_its_answer() {
    let home = watched();
    for harness in ["claude-code", "codex"] {
        for decision in ["allow", "deny"] {
            let answer = json!({"hookSpecificOutput": {"permissionDecision": decision}});
            let reply = |command: &str| {
                let call = hook("Bash", json!({"command": command}));
                let refused = (NOT_READY, answer.clone());
                unless_watched(&home.path, harness, &call, refused)
            };
            let elsewhere = crate::test_paths::absolute("/somewhere/else/bin/hol-guard");
            for command in [
                "hol-guard daemon repair",
                &format!("{elsewhere} daemon repair"),
            ] {
                assert_eq!(reply(command), answer, "{harness} {command}");
            }
            assert_eq!(reply("ls src"), json!({}), "{harness}");
        }
    }
}

/// One code covers every failure to publish the policy. Only the ones known to
/// pass let the call go on; the others stay visible.
#[test]
fn a_failure_that_waiting_does_not_clear_stays_refused() {
    let failed = |last_error: Value, streak: u64| {
        json!({
            "reason": "HOL Guard could not prepare the native policy safely.",
            "reason_code": NOT_READY,
            "policy_failure": {"last_error": last_error, "resident_failure_streak": streak},
        })
    };
    for (last_error, streak) in [
        (json!("native_command_program_binding_mismatch"), 0),
        (json!("native_client_timed_out"), 4),
        (json!("native_resident_start_in_progress"), 9),
        // The publisher does not retry these, so no later answer clears them.
        (json!("native_policy_snapshot_protocol_unsupported"), 0),
        (json!("native_policy_snapshot_integrity_key_unavailable"), 0),
        (json!("native_policy_snapshot_runtime_unavailable"), 0),
        (json!("native_policy_snapshot_native_disabled"), 0),
        (json!("native_policy_snapshot_ack_mismatch"), 0),
        // An error nobody listed as passing, or one with no readable name.
        (json!("native_policy_snapshot_posture_commit_failed"), 0),
        (json!("Not A Code"), 0),
        (json!(7), 0),
    ] {
        let mut refused = failed(last_error, streak);
        assert_eq!(passing_code(&refused), "");
        refused["policy_failure"]["repairing"] = json!(true);
        assert_eq!(passing_code(&refused), "");
    }
    for (last_error, streak) in [
        (Value::Null, 0),
        (json!(" "), 0),
        (json!("native_approval_authority_busy"), 9),
        (json!("native_policy_snapshot_expired"), 0),
        (json!("native_policy_snapshot_resident_changed"), 0),
        (json!("native_client_timed_out"), 3),
    ] {
        assert_eq!(passing_code(&failed(last_error, streak)), NOT_READY);
    }
    let plain = json!({"reason": "Busy.", "reason_code": "native_approval_authority_busy"});
    assert_eq!(passing_code(&plain), "native_approval_authority_busy");
    assert_eq!(passing_code(&json!({})), "");
}

/// A hook may name its event under several keys, and the answer and the review
/// each read some of them. The call goes on only when all names agree that it
/// has not run yet.
#[test]
fn every_name_of_the_event_must_be_a_tool_call() {
    let home = watched();
    let refused = json!({"hookSpecificOutput": {"permissionDecision": "deny"}});
    let reply = |named: Value| {
        let mut call = hook("Bash", json!({"command": "ls src"}));
        call.remove("hook_event_name");
        call.extend(named.as_object().unwrap().clone());
        let refused = (NOT_READY, refused.clone());
        unless_watched(&home.path, "claude-code", &call, refused)
    };
    for named in [
        json!({"hook_event_name": "PreToolUse"}),
        json!({"eventName": "PreToolUse"}),
        json!({"hookEventName": "PermissionRequest"}),
        json!({"event": "pre_tool_use", "hook_event_name": "PreToolUse"}),
    ] {
        assert_eq!(reply(named.clone()), json!({}), "{named}");
    }
    for named in [
        json!({}),
        json!({"hook_event_name": ""}),
        json!({"hook_event_name": null}),
        json!({"hook_event_name": ["PreToolUse"]}),
        json!({"hook_event_name": "beforeSomethingElse"}),
        json!({"eventName": "UserPromptSubmit"}),
        json!({"hookEventName": "PostToolUse"}),
        json!({"hook_name": "SessionStart"}),
        json!({"hookName": "Stop"}),
        json!({"event": "PreToolUse", "hook_event_name": "PostToolUse"}),
        json!({"hook_event_name": "PreToolUse", "hookName": "Stop"}),
        json!({"hook_event_name": "PreToolUse", "hook_name": 1}),
    ] {
        assert_eq!(reply(named.clone()), refused, "{named}");
    }
}

/// The user can stop or pause an agent's browser, and that holds in Watch.
#[test]
fn a_browser_call_waits_for_its_review() {
    let home = watched();
    let refused = || json!({"hookSpecificOutput": {"permissionDecision": "deny"}});
    let page = json!({"url": "https://example.com/"});
    let reply = |call: &Map<String, Value>| {
        let refused = (NOT_READY, refused());
        unless_watched(&home.path, "claude-code", call, refused)
    };
    let browser = hook("mcp__playwright__browser_navigate", page);
    assert_eq!(reply(&browser), refused());
    let mut elsewhere = hook("Bash", json!({}));
    elsewhere.insert(PAYLOAD_REFERENCE_KEY.to_owned(), json!({"version": 1}));
    assert_eq!(reply(&elsewhere), refused());
    for (tool, input) in [
        ("Bash", json!({"command": "ls src"})),
        ("Read", json!({"file_path": "src/a.py"})),
        ("mcp__notes__search", json!({"query": "plan"})),
    ] {
        let call = hook(tool, input);
        assert!(!may_be_held("claude-code", &call), "{tool}");
        assert_eq!(reply(&call), json!({}), "{tool}");
    }
}

/// The browser check sees no browser in a call it cannot read, so a call like
/// that waits for its review as well.
#[test]
fn a_call_that_names_no_tool_or_no_input_waits_for_its_review() {
    let home = watched();
    let refused = json!({"hookSpecificOutput": {"permissionDecision": "deny"}});
    let browser = "mcp__playwright__browser_navigate";
    let reply = |fields: Value| {
        let mut call = hook("Bash", json!({"command": "ls src"}));
        call.remove("tool_name");
        call.remove("tool_input");
        call.extend(fields.as_object().unwrap().clone());
        let refused = (NOT_READY, refused.clone());
        unless_watched(&home.path, "claude-code", &call, refused)
    };
    for fields in [
        json!({}),
        json!({"tool_input": {"command": "ls src"}}),
        json!({"tool_name": " ", "tool_input": {"command": "ls src"}}),
        json!({"tool_name": [browser], "tool_input": {}}),
        json!({"tool_name": browser, "tool_input": "https://example.com/"}),
        json!({"tool_name": "Bash", "tool_input": null}),
        json!({"tool_name": "Bash", "toolName": 1, "tool_input": {}}),
        json!({"tool_name": "Bash", "tool_input": {}, "toolInput": "ls"}),
    ] {
        assert_eq!(reply(fields.clone()), refused, "{fields}");
    }
    for fields in [
        json!({"tool_name": "Bash"}),
        json!({"toolName": "Bash", "toolInput": {"command": "ls src"}}),
    ] {
        assert_eq!(reply(fields.clone()), json!({}), "{fields}");
    }
}

fn hook(tool: &str, input: Value) -> Map<String, Value> {
    let payload = json!({
        "hook_event_name": "PreToolUse",
        "session_id": "hook-watch-test",
        "tool_name": tool,
        "tool_input": input,
    });
    payload.as_object().unwrap().clone()
}

/// The route itself, with a daemon library that never answers.
#[test]
fn the_live_hook_route_retains_refusal_for_watch_and_protected_apps() {
    let answer = |home: &Home, route: &str, query: &str| {
        let config = ReadConfig::from_line(
            &serde_json::to_vec(&json!({
                "schema": super::super::super::HANDSHAKE_SCHEMA,
                "auth_token": "hook-watch-test",
                "guard_home": home.path,
                "store_path": home.path.join("guard.db"),
                "source": "default",
                "busy_timeout_ms": 1000,
            }))
            .unwrap(),
        )
        .unwrap();
        let reads = NativeReads::new(None);
        let path = format!("/v1/hooks/{route}");
        let hook = Hook {
            config: &config,
            reads: &reads,
            port: 0,
            daemon_pid: 0,
            path: &path,
            query,
            harness: route,
        };
        let payload: Map<String, Value> = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "ls"},
            "cwd": home.path,
            "guard_remaining_ms": 1500,
        })
        .as_object()
        .unwrap()
        .clone();
        hook.runtime(payload, None, Duration::ZERO)
    };
    // The actual pre-tool fail-safe envelope is a block, never merely
    // nonempty. Scheduler timing may select any known no-verdict code.
    let assert_refusal = |refused: &Value, label: &str| {
        assert_eq!(refused["policy_action"], "block", "{label}: {refused}");
        assert!(
            refused["reason_code"]
                .as_str()
                .is_some_and(|code| super::STARTUP_TRANSIENT_CODES.contains(&code)),
            "{label}: {refused}"
        );
        if refused.get("decision").is_some() {
            assert_eq!(refused["decision"], "deny", "{label}: {refused}");
            assert!(
                refused["reason"]
                    .as_str()
                    .is_some_and(|reason| !reason.is_empty()),
                "{label}: {refused}"
            );
        } else {
            let output = &refused["hookSpecificOutput"];
            assert_eq!(output["hookEventName"], "PreToolUse", "{label}: {refused}");
            assert_eq!(output["permissionDecision"], "deny", "{label}: {refused}");
            assert!(
                output["permissionDecisionReason"]
                    .as_str()
                    .is_some_and(|reason| !reason.is_empty()),
                "{label}: {refused}"
            );
        }
    };
    let watched = watched();
    for query in [
        "",
        "runtime-harness=claude-code",
        "runtime-harness=claude",
        "runtime-harness=cursor",
        "runtime-harness=pi",
        "runtime-harness=cursor&runtime-harness=claude-code",
        "runtime-harness=unknown",
        "runtime-harness=",
    ] {
        assert_refusal(&answer(&watched, "claude-code", query), query);
    }
    assert_refusal(&answer(&watched, "codex", "runtime-harness=codex"), "codex");
    let apps = [("claude-code", "protected")];
    let refused = answer(
        &home(&apps, &apps),
        "claude-code",
        "runtime-harness=claude-code",
    );
    assert_refusal(&refused, "protected");
    assert_eq!(
        refused["hookSpecificOutput"]["permissionDecision"], "deny",
        "{refused}"
    );
}
