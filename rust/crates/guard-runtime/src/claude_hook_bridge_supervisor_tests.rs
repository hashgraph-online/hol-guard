use super::*;
use crate::claude_hook_bridge_fixture::GuardHome;
use crate::hook_watch_posture::tests::sign_postures;

fn body(event: &str) -> (String, bool) {
    let input = serde_json::json!({"hook_event_name": event, "tool_name": "Bash"});
    (input.to_string(), false)
}

/// The hook timeout Guard installs for `PreToolUse` in Claude Code.
const HOOK_TIMEOUT: Duration = Duration::from_secs(30);
/// The guard's wait for a program that is being replaced, and its second look
/// at the posture.
const SHELL_WAITS: Duration = Duration::from_secs(6);

#[test]
fn guard_answers_before_claude_code_gives_up() {
    assert!(limit(false) + SHELL_WAITS < HOOK_TIMEOUT);
    // The bridge's own deadlines, so it can explain an outage itself.
    assert!(limit(false) > Duration::from_secs(20));
    assert!(limit(true) > Duration::from_secs(8));
}

#[test]
fn only_a_hook_that_can_stop_a_call_gets_a_second_process() {
    let config = &serde_json::json!({
        "state_path": "/g/daemon-state.json",
        "fallback_daemon_url": "http://127.0.0.1:9",
        "fallback_command": ["/bin/sh", "-c", "exit 3"],
        "query": "",
    })
    .to_string();
    let parses = parse_config(config).is_some();
    assert_eq!(supervised(config, &body("PreToolUse")), parses);
    assert!(parses, "the test config must be readable");
    for event in [
        "PostToolUse",
        "UserPromptSubmit",
        "Stop",
        "PermissionRequest",
    ] {
        assert!(!supervised(config, &body(event)), "{event}");
    }
    assert!(!supervised("not json", &body("PreToolUse")));
    assert!(!supervised(config, &(String::new(), true)));
}

#[test]
fn an_unfinished_check_denies_unless_the_signed_posture_is_watch() {
    let watched = GuardHome::new("unfinished-watch");
    sign_postures(&watched.home, "enforce", &[("claude-code", "watch")]);
    let protected = GuardHome::new("unfinished-protected");
    sign_postures(&protected.home, "enforce", &[("cursor", "watch")]);
    let unsigned = GuardHome::new("unfinished-unsigned");
    let config = |home: &GuardHome| {
        serde_json::json!({
            "state_path": home.state_path,
            "fallback_daemon_url": "http://127.0.0.1:9",
            "fallback_command": ["/bin/sh", "-c", "exit 3"],
            "query": format!("guard-home={}", home.home_text().replace('/', "%2F")),
            "recovery_command": [],
        })
        .to_string()
    };
    let input = body("PreToolUse").0;
    assert_eq!(unfinished(&config(&watched), &input, false), "{}");
    assert_eq!(unfinished(&config(&protected), &input, true), "{}");
    for (home, cursor) in [(&watched, true), (&protected, false), (&unsigned, false)] {
        // The input may be what never arrived.
        for input in [input.as_str(), "{}"] {
            let answer = unfinished(&config(home), input, cursor);
            let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
            assert_eq!(answer["hookSpecificOutput"]["permissionDecision"], "deny");
        }
    }
    assert!(unfinished("not json", &input, false).contains("deny"));
}
