use std::fs;
use std::path::Path;
use std::time::Duration;

use serde_json::{json, Map, Value};

use super::super::admission::{MISSING_WORKDIR_CODE, PAYLOAD_REFERENCE_KEY};
use super::super::{Hook, NativeReads, ReadConfig};
use super::{goes_on, may_be_held, unless_watched};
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
    let path = root.path().canonicalize().unwrap();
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
        for event in ["PreToolUse", "PermissionRequest"] {
            for code in super::STARTUP_TRANSIENT_CODES {
                assert!(
                    goes_on(&home.path, harness, event, code),
                    "{harness} {event} {code}"
                );
            }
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
        assert!(
            !goes_on(&home.path, "claude-code", "PreToolUse", code),
            "{code}"
        );
    }
}

#[test]
fn only_tool_calls_go_on() {
    let home = watched();
    for event in ["UserPromptSubmit", "SessionStart", "Stop", ""] {
        assert!(
            !goes_on(&home.path, "claude-code", event, NOT_READY),
            "{event}"
        );
    }
}

#[test]
fn an_app_that_needs_an_answer_keeps_the_refusal() {
    let home = watched();
    for harness in ["cursor", "devin", "unknown", ""] {
        assert!(
            !goes_on(&home.path, harness, "PreToolUse", NOT_READY),
            "{harness}"
        );
    }
}

#[test]
fn a_protected_app_keeps_the_refusal() {
    let protected = [("claude-code", "protected"), ("codex", "watch")];
    let home = home(&protected, &protected);
    assert!(!goes_on(&home.path, "claude-code", "PreToolUse", NOT_READY));
    assert!(goes_on(&home.path, "codex", "PreToolUse", NOT_READY));
}

#[test]
fn both_the_signed_posture_and_the_settings_must_say_watch() {
    let watch = [("claude-code", "watch")];
    let protected = [("claude-code", "protected")];
    let refused = |home: &Path| !goes_on(home, "claude-code", "PreToolUse", NOT_READY);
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

#[test]
fn an_answer_that_lets_a_recovery_command_run_is_kept() {
    let home = watched();
    let answer = |decision: &str| json!({"hookSpecificOutput": {"permissionDecision": decision}});
    let call = hook("Bash", json!({"command": "hol-guard daemon repair"}));
    let reply = |refused| unless_watched(&home.path, "claude-code", &call, NOT_READY, refused);
    assert_eq!(reply(answer("allow")), answer("allow"));
    assert_eq!(reply(answer("deny")), json!({}));
}

/// The user can stop or pause an agent's browser, and that holds in Watch.
#[test]
fn a_browser_call_waits_for_its_review() {
    let home = watched();
    let refused = || json!({"hookSpecificOutput": {"permissionDecision": "deny"}});
    let page = json!({"url": "https://example.com/"});
    let reply = |call: &Map<String, Value>| {
        unless_watched(&home.path, "claude-code", call, NOT_READY, refused())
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
fn the_hook_route_lets_a_watched_app_go_on_and_refuses_a_protected_one() {
    let answer = |home: &Home, harness: &str| {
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
        let query = format!("runtime-harness={harness}");
        let hook = Hook {
            config: &config,
            reads: &reads,
            port: 0,
            daemon_pid: 0,
            path: "/v1/hooks/claude-code",
            query: &query,
            harness: "claude-code",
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
    let watched = watched();
    assert_eq!(answer(&watched, "claude-code"), json!({}));
    assert_ne!(answer(&watched, "cursor"), json!({}));
    let apps = [("claude-code", "protected")];
    let refused = answer(&home(&apps, &apps), "claude-code");
    assert_eq!(
        refused["hookSpecificOutput"]["permissionDecision"], "deny",
        "{refused}"
    );
}
