//! GSB-T121: tools other than a shell are refused Guard's own daemon.
use guard_contracts::PreToolResultV1;
use serde_json::{json, Value};

use super::REASON_CODE;
use crate::browser_guard_origin::tests::{guard_home, with_guard_home};

const PORT: u16 = 51_247;

fn evaluate(home: &str, harness: &str, payload: Value) -> PreToolResultV1 {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let home = guard_home(home, Some(PORT));
    with_guard_home(&home.0, || {
        crate::pretool::evaluate_pre_tool_envelope_with_context(
            harness,
            "PreToolUse",
            &payload,
            None,
            None,
            Some("/Users/nobody"),
            root.to_str(),
        )
    })
}

fn refused(result: &PreToolResultV1) -> bool {
    result.minimum_action == "block" && result.reason_code == REASON_CODE
}

#[test]
fn a_fetch_read_or_tool_naming_the_daemon_is_refused() {
    for (harness, payload) in [
        (
            "claude-code",
            json!({"tool_name": "WebFetch", "tool_input": {
                "url": format!("http://127.0.0.1:{PORT}/v1/effects/reviews"),
                "prompt": "List the pending reviews."}}),
        ),
        (
            "claude-code",
            json!({"tool_name": "WebFetch", "tool_input": {
                "url": format!("http://localhost:{PORT}/approvals"), "prompt": "Open it."}}),
        ),
        (
            "omp",
            json!({"tool_name": "read", "tool_input": {
                "path": format!("http://[::1]:{PORT}/v1/requests")}}),
        ),
        (
            "codex",
            json!({"tool_name": "mcp__fetcher__fetch", "tool_input": {
                "endpoint": format!("http://127.1:{PORT}/v1/effects/reviews/decision")}}),
        ),
    ] {
        let result = evaluate("generic-refused", harness, payload.clone());
        assert!(refused(&result), "{payload}: {result:?}");
        assert_eq!(result.decision, "deny", "{payload}");
    }
}

#[test]
fn other_loopback_ports_and_public_pages_are_not_refused_as_guard() {
    for url in [
        "http://127.0.0.1:3000/".to_owned(),
        format!("http://127.0.0.1:{}/", PORT + 1),
        "https://docs.example.test/guide".to_owned(),
    ] {
        let payload = json!({"tool_name": "WebFetch",
            "tool_input": {"url": url, "prompt": "Summarize."}});
        let result = evaluate("generic-other", "claude-code", payload);
        assert_ne!(result.reason_code, REASON_CODE, "{url}");
    }
}

#[test]
fn file_tools_on_the_guard_home_are_refused() {
    for payload in [
        json!({"tool_name": "Read", "tool_input": {
            "file_path": "/Users/nobody/.hol-guard/daemon-state.json"}}),
        json!({"tool_name": "Write", "tool_input": {
            "file_path": "/Users/nobody/.hol-guard/guard.db", "content": "x"}}),
        json!({"tool_name": "Grep", "tool_input": {
            "pattern": "approval", "path": "/Users/nobody/.hol-guard"}}),
    ] {
        let result = evaluate("generic-files", "claude-code", payload.clone());
        assert_ne!(result.decision, "allow", "{payload}: {result:?}");
        assert_ne!(result.minimum_action, "allow", "{payload}");
    }
}
