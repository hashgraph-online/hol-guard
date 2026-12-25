//! How long the bridge waits for each kind of Claude hook.

use super::*;

/// Claude Code's own timeout for Guard's tool hooks, from
/// `claude-hook-groups.v1.json`. Past it Claude gives up on the hook and the
/// tool runs with no verdict at all.
const CLAUDE_TOOL_HOOK_TIMEOUT: Duration = Duration::from_secs(30);

#[test]
fn tool_hooks_wait_longer_than_other_hooks_on_a_loaded_host() {
    for event in ["PreToolUse", "PostToolUse"] {
        let (deadline, io) = timeouts(event, false);
        assert_eq!(deadline, TOOL_HOOK_DEADLINE, "{event}");
        assert_eq!(io, TOOL_DAEMON_IO_TIMEOUT, "{event}");
        // A review that takes 10 s under load now gets its answer back
        // instead of a deny for running out of time.
        assert!(io > Duration::from_secs(10), "{event}");
    }
    for event in [
        "UserPromptSubmit",
        "PermissionRequest",
        "Notification",
        "Stop",
        "SessionEnd",
        "",
    ] {
        assert_eq!(
            timeouts(event, false),
            (HOOK_DEADLINE, DAEMON_IO_TIMEOUT),
            "{event}"
        );
    }
}

#[test]
fn cursor_keeps_the_short_deadline_for_every_hook() {
    for event in ["PreToolUse", "PostToolUse", "UserPromptSubmit"] {
        assert_eq!(
            timeouts(event, true),
            (HOOK_DEADLINE, DAEMON_IO_TIMEOUT),
            "{event}"
        );
    }
}

/// The longer wait must still end well before Claude's own timeout, leave a
/// recovery window after one full daemon request, and fit the daemon's cap on
/// the time a hinted tool review may run.
#[test]
fn tool_hook_timeouts_stay_inside_claudes_tool_hook_timeout() {
    assert!(TOOL_HOOK_DEADLINE + Duration::from_secs(5) <= CLAUDE_TOOL_HOOK_TIMEOUT);
    assert!(TOOL_DAEMON_IO_TIMEOUT + MINIMUM_RECOVERY <= TOOL_HOOK_DEADLINE);
    assert!(RECOVERY_TIMEOUT <= TOOL_HOOK_DEADLINE);
    assert!(TOOL_DAEMON_IO_TIMEOUT.as_secs_f64() <= 20.0);
}

/// A daemon that takes the call and never answers is a refusal, given while
/// Claude Code is still waiting for its hook.
#[test]
fn a_daemon_that_never_answers_stops_the_call_before_claude_gives_up() {
    use crate::claude_hook_bridge_fixture::{home_with_daemon, Exchange};

    let hold = Exchange::Held(CLAUDE_TOOL_HOOK_TIMEOUT, 200, "{}".to_owned());
    let (home, daemon) = home_with_daemon("claude-stalled", vec![hold]);
    let nothing = ["/bin/sh", "-c", "cat >/dev/null; exit 1"];
    let config = serde_json::json!({
        "state_path": home.state_path.to_str().unwrap(),
        "fallback_daemon_url": "http://127.0.0.1:9",
        "query": format!("guard-home={}", home.home_text().replace('/', "%2F")),
        "fallback_command": nothing,
        "recovery_command": nothing,
    })
    .to_string();
    let call = br#"{"hook_event_name":"PreToolUse","tool_name":"mcp__Claude_Browser__navigate","tool_input":{"url":"https://shop.example/"}}"#;
    let started = Instant::now();
    let answer = hook_response(&config, &mut std::io::Cursor::new(call.to_vec()));
    let took = started.elapsed();
    drop(daemon);
    assert!(took < CLAUDE_TOOL_HOOK_TIMEOUT, "{took:?}");
    // No answer text is the bridge's exit 2, which also stops the call.
    if let Some(text) = answer {
        assert!(text.contains(r#""permissionDecision":"deny""#), "{text}");
    }
}
