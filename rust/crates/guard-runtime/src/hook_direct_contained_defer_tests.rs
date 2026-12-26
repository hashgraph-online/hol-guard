use super::super::{route, SinkTarget};
use super::HookDirectDefer;
use serde_json::{json, Value};

fn answer(profile: &str, reason: &str) -> Value {
    json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": reason,
        "required_execution_profile": profile,
    })
}

/// Whether the resident hands `command` to the daemon for `harness`.
fn hands_over(harness: &str, response: &Value, extra: Option<&str>) -> bool {
    let workspace = std::env::temp_dir();
    let workspace = workspace.to_str().unwrap();
    let command = vec!["C:\\Guard\\hol-guard.exe".to_owned()];
    let target = SinkTarget {
        command: &command,
        harness,
        guard_home: "C:\\guard-home",
        home_dir: "C:\\home",
        workspace,
    };
    let mut payload = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "echo hi > notes.txt && cat notes.txt" },
    });
    if let Some(field) = extra {
        payload[field] = json!(true);
    }
    match route(response, payload.as_object().unwrap(), &target) {
        Ok(None) => false,
        Err(defer) => {
            assert_eq!(defer, HookDirectDefer::ContainedRouteFailed);
            true
        }
        Ok(Some(_)) => panic!("Windows routes no call here"),
    }
}

#[test]
fn a_call_the_windows_box_runs_goes_to_the_daemon() {
    let boxed = answer(
        "workspace-contained-v1",
        "native_workspace_containment_required",
    );
    assert!(hands_over("claude-code", &boxed, None));
    // Guard's own question about the call keeps the plain answer.
    assert!(!hands_over(
        "claude-code",
        &boxed,
        Some("guard_containment_receipt_only")
    ));
    // No other harness runs the rewritten call on Windows.
    assert!(!hands_over("zcode", &boxed, None));
}

#[test]
fn a_call_the_windows_box_does_not_run_keeps_its_stop() {
    let git = answer(
        "git-readonly-v1",
        "native_git_readonly_containment_required",
    );
    assert!(!hands_over("claude-code", &git, None));
    let review = json!({
        "decision": "deny",
        "policy_action": "require-reapproval",
        "reason_code": "native_command_review_required",
    });
    assert!(!hands_over("claude-code", &review, None));
}
