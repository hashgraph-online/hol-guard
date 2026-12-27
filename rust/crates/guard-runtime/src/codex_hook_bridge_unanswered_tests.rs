//! What the bridge answers while the daemon is starting, and when no daemon
//! answers at all: only a proven Watch posture lets the call through.

use std::time::{Duration, Instant};

use super::{codex_home, config, STOP};
use crate::claude_hook_bridge_fixture::Exchange;
use crate::codex_hook_bridge::{route_hook, Route};

/// What Guard writes as Codex's own limit for a tool hook.
const CODEX_HOOK_TIMEOUT: Duration = Duration::from_secs(30);

#[test]
fn a_daemon_that_is_still_starting_is_asked_again() {
    let starting = crate::codex_hook_response::STARTING_REASON;
    let refused = format!(
        r#"{{"hookSpecificOutput":{{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"{starting}"}}}}"#
    );
    let answer = r#"{"continue":true,"systemMessage":"ok"}"#;
    let (home, daemon) = codex_home(
        "codex-starting",
        vec![
            Exchange::Hook(200, refused),
            Exchange::Hook(200, answer.to_owned()),
        ],
    );
    let (route, _) = route_hook(&config(&home), STOP, Instant::now());
    assert_eq!(route, Route::Respond(answer.to_owned()));
    assert_eq!(daemon.join().unwrap().len(), 2);
}

/// A daemon that takes the call and never answers is a refusal, given while
/// Codex is still waiting for its hook.
#[test]
fn a_daemon_that_never_answers_stops_the_call_before_codex_gives_up() {
    let call = r#"{"hook_event_name":"PreToolUse","tool_name":"mcp__browser__browser_navigate","tool_input":{"url":"https://shop.example/"}}"#;
    let hold = Exchange::Held(CODEX_HOOK_TIMEOUT, 200, "{}".to_owned());
    let (home, daemon) = codex_home("codex-stalled", vec![hold]);
    let started = Instant::now();
    let (route, _) = route_hook(&config(&home), call, started);
    let took = started.elapsed();
    drop(daemon);
    let Route::Respond(text) = route else {
        panic!("expected a response");
    };
    assert!(text.contains(r#""permissionDecision":"deny""#), "{text}");
    assert!(took < CODEX_HOOK_TIMEOUT, "{took:?}");
}

/// What a PreToolUse hook answers when its daemon fails, after `prepare` set
/// up the Guard home.
fn unanswered_call(label: &str, prepare: impl FnOnce(&std::path::Path)) -> String {
    let call =
        r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}"#;
    let (home, daemon) = codex_home(label, vec![Exchange::Hook(503, "down".to_owned())]);
    prepare(&home.home);
    let (route, _) = route_hook(&config(&home), call, Instant::now());
    drop(daemon);
    let Route::Respond(text) = route else {
        panic!("expected a response");
    };
    text
}

fn sign_watch(home: &std::path::Path) {
    crate::hook_watch_posture::tests::sign_postures(home, "enforce", &[("codex", "watch")]);
}

#[test]
fn a_hook_no_daemon_answers_is_not_denied_under_proven_watch() {
    assert_eq!(unanswered_call("codex-down-watch", sign_watch), "{}");
}

#[test]
fn a_hook_no_daemon_answers_is_denied_when_watch_is_missing() {
    let text = unanswered_call("codex-down-missing", |_| {});
    assert!(text.contains(r#""permissionDecision":"deny""#), "{text}");
}

#[test]
fn a_hook_no_daemon_answers_is_denied_when_watch_is_unreadable() {
    use std::os::unix::fs::PermissionsExt;
    let text = unanswered_call("codex-down-unreadable", |home| {
        sign_watch(home);
        let sidecar = home.join("native-runtime/harness-postures-v1.json");
        std::fs::set_permissions(sidecar, std::fs::Permissions::from_mode(0o000)).unwrap();
    });
    assert!(text.contains(r#""permissionDecision":"deny""#), "{text}");
}

#[test]
fn a_hook_no_daemon_answers_is_denied_when_watch_fails_its_check() {
    let text = unanswered_call("codex-down-forged", |home| {
        sign_watch(home);
        let key = home.join("native-runtime/policy-verifier.key");
        let mut bytes = std::fs::read(&key).unwrap();
        bytes[0] ^= 1;
        std::fs::write(key, bytes).unwrap();
    });
    assert!(text.contains(r#""permissionDecision":"deny""#), "{text}");
}
