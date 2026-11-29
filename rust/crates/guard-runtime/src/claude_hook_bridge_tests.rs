//! The bridge's config, query and URL rules, and its end-to-end flow
//! against a scripted loopback daemon and real fallback processes.

use std::io::Cursor;

use super::*;
use crate::claude_hook_bridge_fixture::{closed_port, home_with_daemon, Exchange, GuardHome};
use crate::claude_hook_bridge_url::{py_unquote, query_values};

const PRE_TOOL_USE: &str =
    r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}"#;
const ALLOW: &str =
    r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}"#;
const FALLBACK_ALLOW: &str = r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","permissionDecisionReason":"fallback"}}"#;

fn shell(script: &str) -> Vec<String> {
    vec!["/bin/sh".to_owned(), "-c".to_owned(), script.to_owned()]
}

fn fallback_printing(body: &str) -> Vec<String> {
    shell(&format!("cat >/dev/null; printf '%s' '{body}'"))
}

fn fallback_exiting(code: u8) -> Vec<String> {
    shell(&format!("cat >/dev/null; exit {code}"))
}

fn config_for(home: &GuardHome, fallback: Vec<String>, recovery: Vec<String>) -> String {
    serde_json::json!({
        "state_path": home.state_path.to_str().unwrap(),
        "fallback_daemon_url": format!("http://127.0.0.1:{}", closed_port()),
        "query": format!("guard-home={}", home.home_text().replace('/', "%2F")),
        "fallback_command": fallback,
        "recovery_command": recovery,
    })
    .to_string()
}

fn respond(config: &str, input: &str) -> String {
    hook_response(config, &mut Cursor::new(input.as_bytes().to_vec())).expect("hook response")
}

fn degraded_reason(output: &str) -> String {
    let payload: serde_json::Value = serde_json::from_str(output).expect("hook JSON");
    let reason = payload["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .expect("deny reason");
    assert_eq!(
        payload["hookSpecificOutput"]["permissionDecision"], "deny",
        "{output}"
    );
    reason.to_owned()
}

#[test]
fn daemon_answer_is_forwarded_with_its_proof() {
    let (home, daemon) = home_with_daemon("allow", vec![Exchange::Hook(200, ALLOW.to_owned())]);
    let config = config_for(&home, fallback_exiting(3), Vec::new());
    assert_eq!(respond(&config, PRE_TOOL_USE), ALLOW);
    let hooks = daemon.join().unwrap();
    let [hook] = hooks.as_slice() else {
        panic!("one hook request, got {hooks:?}");
    };
    assert!(
        hook.target.starts_with("/v1/hooks/claude-code?guard-home="),
        "{}",
        hook.target
    );
    assert_eq!(hook.header("X-Guard-Daemon-Proof").map(str::len), Some(64));
    assert_eq!(hook.header("X-Guard-Daemon-Nonce").map(str::len), Some(64));
    // No resident answered, and the daemon is told why.
    assert!(hook
        .header("X-Guard-Direct-Miss")
        .is_some_and(|miss| !miss.is_empty()));
    let body: serde_json::Value = serde_json::from_slice(&hook.body).unwrap();
    assert_eq!(body["tool_name"], "Bash");
}

/// An install run from a Cursor terminal once wrote `runtime-harness=cursor`
/// into Claude's shared settings, and every Claude Code call after it was
/// reviewed as Cursor's, under Cursor's posture. A hook that Cursor is not
/// running reaches the daemon as Claude Code's, whatever the settings say.
#[test]
fn a_written_cursor_attribution_does_not_reach_the_daemon() {
    if crate::claude_hook_bridge_harness::current_cursor_run().is_some() {
        eprintln!("skipped: this test process runs inside Cursor");
        return;
    }
    let (home, daemon) =
        home_with_daemon("attribution", vec![Exchange::Hook(200, ALLOW.to_owned())]);
    let mut config: serde_json::Value =
        serde_json::from_str(&config_for(&home, fallback_exiting(3), Vec::new())).unwrap();
    let written = format!(
        "{}&runtime-harness=cursor",
        config["query"].as_str().unwrap()
    );
    config["query"] = written.into();
    assert_eq!(respond(&config.to_string(), PRE_TOOL_USE), ALLOW);
    let hooks = daemon.join().unwrap();
    let [hook] = hooks.as_slice() else {
        panic!("one hook request, got {hooks:?}");
    };
    assert!(
        hook.target.starts_with("/v1/hooks/claude-code?guard-home="),
        "{}",
        hook.target
    );
    let query = hook.target.split_once('?').map_or("", |(_, query)| query);
    assert!(
        query_values(query, "runtime-harness").is_empty(),
        "{}",
        hook.target
    );
}

/// Claude writes the hook body as UTF-8 whatever the console code page is,
/// so the bridge reads bytes and hands them on as bytes. A path with accents
/// has to reach the daemon spelled the way the harness sent it.
#[test]
fn a_non_ascii_payload_reaches_the_daemon_unchanged() {
    const PATH: &str = "C:/Users/zo\u{eb}/caf\u{e9}.txt";
    let input = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_input": {"file_path": PATH},
    })
    .to_string();
    let (home, daemon) = home_with_daemon("utf8", vec![Exchange::Hook(200, ALLOW.to_owned())]);
    let config = config_for(&home, fallback_exiting(3), Vec::new());
    assert_eq!(respond(&config, &input), ALLOW);
    let hooks = daemon.join().unwrap();
    let [hook] = hooks.as_slice() else {
        panic!("one hook request, got {hooks:?}");
    };
    let body: serde_json::Value = serde_json::from_slice(&hook.body).unwrap();
    assert_eq!(body["tool_input"]["file_path"], PATH);
}

#[test]
fn refused_authentication_denies_without_fallback() {
    let (home, daemon) = home_with_daemon(
        "unauthorized",
        vec![Exchange::RefuseChallenge(401, "denied")],
    );
    let config = config_for(&home, fallback_printing(FALLBACK_ALLOW), Vec::new());
    let reason = degraded_reason(&respond(&config, PRE_TOOL_USE));
    assert_eq!(
        reason,
        "HOL Guard denied the action because daemon authentication failed: \
         daemon returned HTTP 401: denied"
    );
    daemon.join().unwrap();
}

#[test]
fn unavailable_daemon_is_denied_without_the_local_hook() {
    let (home, daemon) = home_with_daemon(
        "fallback",
        vec![Exchange::Hook(503, "unavailable".to_owned())],
    );
    let config = config_for(&home, fallback_printing(FALLBACK_ALLOW), Vec::new());
    assert_eq!(
        degraded_reason(&respond(&config, PRE_TOOL_USE)),
        "HOL Guard could not complete native review \
         (daemon returned HTTP 503: unavailable) and denied this action."
    );
    daemon.join().unwrap();
}

#[test]
fn overloaded_daemon_is_denied_without_the_local_hook() {
    let (home, daemon) = home_with_daemon("overload", vec![Exchange::Hook(429, "busy".to_owned())]);
    let config = config_for(&home, fallback_printing(FALLBACK_ALLOW), shell("exit 0"));
    let reason = degraded_reason(&respond(&config, PRE_TOOL_USE));
    assert!(reason.contains("HTTP 429"), "{reason}");
    assert_eq!(daemon.join().unwrap().len(), 1);
}

#[test]
fn missing_state_is_denied_without_the_local_hook() {
    let home = GuardHome::new("missing");
    std::fs::remove_file(home.home.join("daemon-discovery-key")).unwrap();
    let config = config_for(&home, fallback_exiting(3), Vec::new());
    assert_eq!(
        degraded_reason(&respond(&config, PRE_TOOL_USE)),
        "HOL Guard could not complete native review \
         (daemon state is unavailable) and denied this action."
    );
}

#[test]
fn non_http_fallback_url_is_a_control_plane_failure() {
    let home = GuardHome::new("https");
    let mut config: serde_json::Value = serde_json::from_str(&config_for(
        &home,
        fallback_printing(FALLBACK_ALLOW),
        Vec::new(),
    ))
    .unwrap();
    config["fallback_daemon_url"] = "https://127.0.0.1:1".into();
    let reason = degraded_reason(&respond(&config.to_string(), PRE_TOOL_USE));
    assert_eq!(
        reason,
        "HOL Guard denied the action because daemon authentication failed: \
         daemon URL must use http, not 'https'"
    );
}

#[test]
fn query_for_another_home_is_refused_without_the_fallback() {
    let home = GuardHome::new("mismatch");
    let mut config: serde_json::Value =
        serde_json::from_str(&config_for(&home, fallback_exiting(3), Vec::new())).unwrap();
    config["query"] = "guard-home=%2Felsewhere".into();
    assert_eq!(
        degraded_reason(&respond(&config.to_string(), PRE_TOOL_USE)),
        "HOL Guard could not complete native review (daemon state path does not \
         match the hook Guard home) and denied this action."
    );
}

#[test]
fn oversized_input_is_denied() {
    let home = GuardHome::new("oversized");
    let config = config_for(&home, fallback_printing(FALLBACK_ALLOW), Vec::new());
    let input = " ".repeat(MAX_HOOK_INPUT_BYTES + 1);
    assert_eq!(
        degraded_reason(&respond(&config, &input)),
        "HOL Guard blocked this action because hook input exceeded the safe size limit."
    );
}

/// An edit to a file near a megabyte had already run when its PostToolUse
/// arrived; the pre-edit file the model never sees is dropped and the rest
/// reaches the daemon instead of a size block.
#[test]
fn an_oversized_edit_result_reaches_the_daemon_without_its_pre_edit_file() {
    let (home, daemon) = home_with_daemon("big-edit", vec![Exchange::Hook(200, "{}".to_owned())]);
    let config = config_for(&home, fallback_exiting(3), Vec::new());
    let input = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Edit",
        "tool_input": {"file_path": "big.json", "old_string": "a", "new_string": "b"},
        "tool_response": {"newString": "b", "originalFile": " ".repeat(MAX_HOOK_INPUT_BYTES)},
    });
    let output = respond(&config, &input.to_string());
    assert!(!output.contains("safe size limit"), "{output}");
    let hooks = daemon.join().unwrap();
    let [hook] = hooks.as_slice() else {
        panic!("one hook request, got {hooks:?}");
    };
    let body: serde_json::Value = serde_json::from_slice(&hook.body).unwrap();
    assert_eq!(body["tool_response"]["newString"], "b");
    assert!(body["tool_response"].get("originalFile").is_none());
}

#[test]
fn invalid_config_is_denied() {
    assert_eq!(
        degraded_reason(&respond("{}", PRE_TOOL_USE)),
        format!(
            "HOL Guard could not complete native review ({INVALID_CONFIG}) and denied this action."
        )
    );
}

#[test]
fn failed_recovery_retry_is_reported() {
    let home = GuardHome::new("retry");
    home.write_state(&home.state(closed_port()));
    let config = config_for(&home, fallback_exiting(3), shell("exit 0"));
    let reason = degraded_reason(&respond(&config, PRE_TOOL_USE));
    assert!(
        reason.contains("; daemon recovery retry failed: "),
        "{reason}"
    );
    assert!(reason.ends_with(") and denied this action."), "{reason}");
    assert!(!reason.contains("fallback"), "{reason}");
}

#[test]
fn a_daemon_the_recovery_starts_later_answers_the_hook_once() {
    let (home, daemon) = home_with_daemon(
        "started-later",
        vec![
            Exchange::ProveIdentity,
            Exchange::Hook(200, ALLOW.to_owned()),
        ],
    );
    // The recovery command only schedules the start: the daemon's state
    // appears a little after the command has already exited.
    let pending = home.scratch("pending-state.json");
    std::fs::rename(&home.state_path, &pending).unwrap();
    let marker = home.scratch("recovery-ran");
    let config = config_for(
        &home,
        fallback_exiting(3),
        shell(&format!(": > '{}'", marker.display())),
    );
    let state_path = home.state_path.clone();
    let publisher = std::thread::spawn(move || {
        while !marker.exists() {
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(300));
        std::fs::rename(pending, state_path).unwrap();
    });
    assert_eq!(respond(&config, PRE_TOOL_USE), ALLOW);
    publisher.join().unwrap();
    assert_eq!(daemon.join().unwrap().len(), 1);
}

#[test]
fn recovered_daemon_answers_the_retry() {
    let (home, daemon) = home_with_daemon(
        "recovered",
        vec![
            Exchange::RefuseChallenge(503, "down"),
            Exchange::ProveIdentity,
            Exchange::Hook(200, ALLOW.to_owned()),
        ],
    );
    let marker = home.scratch("failure-kind");
    let recovery = shell(&format!(
        "printf '%s' \"$HOL_GUARD_HOOK_FAILURE_KIND\" > '{}'",
        marker.display()
    ));
    let config = config_for(&home, fallback_exiting(3), recovery);
    assert_eq!(respond(&config, PRE_TOOL_USE), ALLOW);
    assert_eq!(
        std::fs::read_to_string(marker).unwrap(),
        "transport-failure"
    );
    assert_eq!(daemon.join().unwrap().len(), 1);
}

#[test]
fn config_requires_string_fields_and_a_fallback() {
    let valid = r#"{"state_path":"/h/daemon-state.json","fallback_daemon_url":"http://127.0.0.1:1","query":"guard-home=%2Fh","fallback_command":["guard"]}"#;
    let config = parse_config(valid).unwrap();
    assert!(config.recovery_command.is_empty());
    for invalid in [
        "[]",
        r#"{"state_path":"/h/daemon-state.json","fallback_daemon_url":"x","query":"q","fallback_command":[]}"#,
        r#"{"state_path":1,"fallback_daemon_url":"x","query":"q","fallback_command":["g"]}"#,
        r#"{"state_path":"s","fallback_daemon_url":"x","query":"q","fallback_command":["g"],"recovery_command":[1]}"#,
    ] {
        assert_eq!(parse_config(invalid), None, "{invalid}");
    }
}

#[test]
fn unquote_and_query_values_follow_urllib() {
    assert_eq!(py_unquote("%2Fa%zz%4"), "/a%zz%4");
    assert_eq!(py_unquote("%E2%82%AC"), "\u{20ac}");
    assert_eq!(py_unquote("%FF"), "\u{fffd}");
    assert_eq!(py_unquote("caf\u{e9}%21"), "caf\u{e9}!");
    assert_eq!(
        query_values(
            "guard-home=%2Fx+y&guard-home=&flag&guard%2Dhome=%2Fz",
            "guard-home"
        ),
        ["/x y", "/z"]
    );
}

#[test]
fn state_path_is_bound_to_one_guard_home() {
    let cases = [
        (
            "",
            "guard-home=%2Fh",
            "daemon state path must be a non-empty filesystem path",
        ),
        (
            "relative/daemon-state.json",
            "guard-home=%2Fh",
            "daemon state path must be an absolute daemon-state.json path",
        ),
        (
            "/h/other.json",
            "guard-home=%2Fh",
            "daemon state path must be an absolute daemon-state.json path",
        ),
        (
            "/h/daemon-state.json",
            "guard-home=%2Fh&guard-home=%2Fh",
            "daemon hook query must bind one Guard home",
        ),
        (
            "/h/daemon-state.json",
            "other=1",
            "daemon hook query must bind one Guard home",
        ),
        (
            "/h/daemon-state.json",
            "guard-home=%2Fh%00",
            "daemon hook query contains an invalid Guard home",
        ),
        (
            "/h/daemon-state.json",
            "guard-home=h",
            "daemon state path does not match the hook Guard home",
        ),
        (
            "/h/daemon-state.json",
            "guard-home=%2Fg",
            "daemon state path does not match the hook Guard home",
        ),
    ];
    for (raw, query, message) in cases {
        assert_eq!(
            state_path_for_query(raw, query),
            Err(message.to_owned()),
            "{raw} {query}"
        );
    }
    assert_eq!(
        state_path_for_query("/h/daemon-state.json", "guard-home=%2Fh"),
        Ok(PathBuf::from("/h/daemon-state.json"))
    );
}

#[test]
fn fallback_daemon_url_must_be_loopback_http() {
    for accepted in [
        "http://127.0.0.1:8080/",
        "http://[::1]:8080/",
        "  http://localhost:1/",
        "HTTP://LOCALHOST:65535",
    ] {
        assert_eq!(assert_loopback_http_url(accepted), Ok(()), "{accepted}");
    }
    let refused = [
        (
            "https://127.0.0.1:1/",
            "daemon URL must use http, not 'https'",
        ),
        ("127.0.0.1:1/", "daemon URL must use http, not ''"),
        (
            "http://example.com:1/",
            "daemon URL must target loopback, not 'example.com'",
        ),
        (
            "http://[evil]:1/",
            "daemon URL must target loopback, not 'evil'",
        ),
        ("http://[::1/", "Invalid IPv6 URL"),
        ("http://x[::1]:1/", "Invalid IPv6 URL"),
        (
            "http://127.0.0.1/",
            "daemon URL must include an explicit port",
        ),
        (
            "http://127.0.0.1:8x/",
            "Port could not be cast to integer value as '8x'",
        ),
        ("http://127.0.0.1:70000/", "Port out of range 0-65535"),
    ];
    for (url, message) in refused {
        assert_eq!(
            assert_loopback_http_url(url),
            Err(message.to_owned()),
            "{url}"
        );
    }
}

#[test]
fn endpoint_query_drops_controls_and_fragment() {
    assert_eq!(endpoint_query("a=1\t&b=2\n#frag"), "a=1&b=2");
    assert_eq!(endpoint_query("guard-home=%2Fh"), "guard-home=%2Fh");
}

/// Claude gives a hook command ten seconds before it gives up on it, and a
/// hook that misses that window leaves the harness with no verdict at all.
/// Every timeout the bridge can spend has to fit inside one hook call, and
/// a daemon request that spends its whole budget still has to leave a
/// recovery window worth starting.
#[test]
fn timeouts_stay_under_the_harness_budget() {
    const HARNESS_BUDGET: Duration = Duration::from_secs(10);

    assert!(HOOK_DEADLINE < HARNESS_BUDGET);
    assert!(DAEMON_IO_TIMEOUT <= HOOK_DEADLINE);
    assert!(RECOVERY_TIMEOUT <= HOOK_DEADLINE);
    assert!(MINIMUM_RECOVERY > Duration::ZERO);
    assert!(MINIMUM_RECOVERY <= RECOVERY_TIMEOUT);
    // `recover_and_retry` only starts a recovery when the window left is at
    // least `MINIMUM_RECOVERY`, so a first request that times out must not
    // have eaten the whole deadline.
    assert!(DAEMON_IO_TIMEOUT + MINIMUM_RECOVERY <= HOOK_DEADLINE);
    // Each stage caps its own timeout against the absolute deadline, so the
    // stages do not add up past it: the retry after a recovery gets what is
    // left of the hook deadline, not another full IO timeout.
    assert!(capped(Instant::now() + MINIMUM_RECOVERY, DAEMON_IO_TIMEOUT) <= MINIMUM_RECOVERY);
}
