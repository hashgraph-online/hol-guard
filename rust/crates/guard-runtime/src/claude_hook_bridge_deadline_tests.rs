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
