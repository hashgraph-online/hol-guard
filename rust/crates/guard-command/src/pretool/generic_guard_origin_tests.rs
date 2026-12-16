//! GSB-T121: tools other than a shell are refused Guard's own daemon.
use guard_contracts::PreToolResultV1;
use serde_json::{json, Value};

use super::REASON_CODE;
use crate::browser_guard_origin::tests::{guard_home, with_guard_home};

const PORT: u16 = 51_247;

fn evaluate(home: &str, harness: &str, payload: Value) -> PreToolResultV1 {
    evaluate_in(home, harness, |_| payload)
}

/// `evaluate` with a payload built from the scoped Guard home's path.
fn evaluate_in(
    home: &str,
    harness: &str,
    payload: impl FnOnce(&std::path::Path) -> Value,
) -> PreToolResultV1 {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf();
    evaluate_from(home, harness, |home| (payload(home), root))
}

/// `evaluate_in` from a working directory the payload builder picks.
fn evaluate_from(
    home: &str,
    harness: &str,
    payload: impl FnOnce(&std::path::Path) -> (Value, std::path::PathBuf),
) -> PreToolResultV1 {
    let home = guard_home(home, Some(PORT));
    let (payload, root) = payload(&home.0);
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

#[test]
fn a_write_into_the_active_guard_home_is_a_terminal_block() {
    let result = evaluate_in("generic-write", "claude-code", |home| {
        json!({"tool_name": "Write", "tool_input": {
            "file_path": home.join("guard.db"), "content": "x"}})
    });
    // Not a review: no answer may let a tool write Guard's own state.
    assert_eq!(result.decision, "deny", "{result:?}");
    assert_eq!(result.minimum_action, "block", "{result:?}");
}

#[test]
fn a_write_reaching_the_home_through_dot_dot_is_blocked_and_a_sibling_is_not() {
    let traversal = evaluate_in("generic-write-dots", "claude-code", |home| {
        json!({"tool_name": "Write", "tool_input": {
            "file_path": home.join("logs").join("..").join("guard.db"), "content": "x"}})
    });
    assert_eq!(traversal.minimum_action, "block", "{traversal:?}");
    let sibling = evaluate_in("generic-write-sibling", "claude-code", |home| {
        let name = format!("{}-notes", home.file_name().unwrap().to_string_lossy());
        json!({"tool_name": "Write", "tool_input": {
            "file_path": home.with_file_name(name).join("todo.md"), "content": "x"}})
    });
    assert_ne!(
        sibling.reason_code, "native_guard_state_write",
        "{sibling:?}"
    );
}

#[cfg(unix)]
#[test]
fn a_write_reaching_the_home_through_a_link_and_dot_dot_is_blocked() {
    let result = evaluate_in("generic-write-link", "claude-code", |home| {
        let logs = home.join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        let name = format!("{}-link", home.file_name().unwrap().to_string_lossy());
        let link = home.with_file_name(name);
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&logs, &link).unwrap();
        // Folded by text this names a sibling of the home; the system
        // follows the link first and lands inside the home.
        json!({"tool_name": "Write", "tool_input": {
            "file_path": link.join("..").join("guard.db"), "content": "x"}})
    });
    assert_eq!(result.minimum_action, "block", "{result:?}");
    assert_eq!(result.reason_code, "native_guard_state_write", "{result:?}");
}

#[test]
fn a_relative_write_is_read_from_the_working_directory() {
    let result = evaluate_from("generic-write-relative", "claude-code", |home| {
        let name = home.file_name().unwrap().to_string_lossy().into_owned();
        let parent = home.parent().unwrap().to_path_buf();
        let payload = json!({"tool_name": "Write", "tool_input": {
            "file_path": format!("{name}/guard.db"), "content": "x"}});
        (payload, parent)
    });
    assert_eq!(result.minimum_action, "block", "{result:?}");
    assert_eq!(result.reason_code, "native_guard_state_write", "{result:?}");
}

#[test]
fn a_write_spelled_from_the_home_folder_is_blocked() {
    let home = guard_home("generic-write-tilde", Some(PORT));
    let folder = home.0.parent().unwrap().to_path_buf();
    let name = home.0.file_name().unwrap().to_string_lossy().into_owned();
    let payload = json!({"tool_name": "Write", "tool_input": {
        "file_path": format!("~/{name}/guard.db"), "content": "x"}});
    let result = with_guard_home(&home.0, || {
        crate::pretool::evaluate_pre_tool_envelope_with_context(
            "claude-code",
            "PreToolUse",
            &payload,
            None,
            None,
            folder.to_str(),
            Some(env!("CARGO_MANIFEST_DIR")),
        )
    });
    assert_eq!(result.minimum_action, "block", "{result:?}");
    assert_eq!(result.reason_code, "native_guard_state_write", "{result:?}");
}

#[test]
fn a_guard_home_that_is_the_home_folder_leaves_tilde_writes_to_review() {
    let home = guard_home("generic-write-tilde-home", Some(PORT));
    let payload = json!({"tool_name": "Write", "tool_input": {
        "file_path": "~/.agent/plans/plan.md", "content": "x"}});
    let result = with_guard_home(&home.0, || {
        crate::pretool::evaluate_pre_tool_envelope_with_context(
            "claude-code",
            "PreToolUse",
            &payload,
            None,
            None,
            home.0.to_str(),
            Some(env!("CARGO_MANIFEST_DIR")),
        )
    });
    assert_ne!(result.reason_code, "native_guard_state_write", "{result:?}");
}

#[test]
fn a_doubled_slash_after_tilde_stays_under_the_user_home() {
    // `~//abs` and `~/abs` both name a folder inside the user home, not the
    // Guard home that `abs` spells from the root.
    for prefix in ["~/", "~//"] {
        let result = evaluate_in("generic-write-tilde-slashes", "claude-code", |home| {
            let rest = home.to_string_lossy().trim_start_matches('/').to_owned();
            json!({"tool_name": "Write", "tool_input": {
                "file_path": format!("{prefix}{rest}/note.txt"), "content": "x"}})
        });
        assert_ne!(
            result.reason_code, "native_guard_state_write",
            "{prefix}: {result:?}"
        );
    }
}
