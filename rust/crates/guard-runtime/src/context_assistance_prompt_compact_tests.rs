use super::compact_bash_output;
use serde_json::{json, Value};

const PYTEST: &str = "\
============================= test session starts ==============================
platform linux -- Python 3.12.3, pytest-8.3.4, pluggy-1.5.0
cachedir: .pytest_cache
rootdir: /work/project
plugins: anyio-4.6.0
collected 40 items

tests/test_a.py .................... [ 50%]
tests/test_b.py .........F.......... [100%]

=================================== FAILURES ===================================
___________________________________ test_ten ___________________________________
    assert 1 == 2
========================= 1 failed, 39 passed in 0.31s =========================";

fn payload(tool: &str, stdout: &str) -> Value {
    json!({
        "hook_event_name": "PostToolUse",
        "tool_name": tool,
        "tool_input": {"command": "python -m pytest"},
        "tool_response": {
            "stdout": stdout,
            "stderr": "",
            "interrupted": false,
            "isImage": false,
            "noOutputExpected": false
        }
    })
}

fn allowed() -> Value {
    json!({"policy_action": "allow", "hookSpecificOutput": {"hookEventName": "PostToolUse"}})
}

fn updated_stdout(response: &Value) -> Option<&str> {
    response
        .pointer("/hookSpecificOutput/updatedToolOutput/stdout")
        .and_then(Value::as_str)
}

#[test]
fn an_allowed_claude_bash_result_is_compacted_without_losing_the_failure() {
    let mut response = allowed();
    compact_bash_output(&mut response, &payload("Bash", PYTEST), "claude-code");
    let stdout = updated_stdout(&response).unwrap_or_default();
    assert!(stdout.len() < PYTEST.len());
    assert!(stdout.contains("tests/test_a.py [20 passed] [ 50%]"));
    assert!(stdout.contains("tests/test_b.py .........F.......... [100%]"));
    assert!(stdout.contains("    assert 1 == 2"));
    assert!(!stdout.contains("platform linux"));
    for key in ["stderr", "interrupted", "isImage", "noOutputExpected"] {
        assert!(
            response
                .pointer(&format!("/hookSpecificOutput/updatedToolOutput/{key}"))
                .is_some(),
            "{key}"
        );
    }
}

#[test]
fn a_warning_keeps_its_reason_and_still_gets_the_compacted_output() {
    let mut response = json!({
        "policy_action": "warn",
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "permissionDecisionReason": "reason"
        }
    });
    compact_bash_output(&mut response, &payload("Bash", PYTEST), "claude-code");
    assert!(updated_stdout(&response).is_some());
    assert_eq!(
        response["hookSpecificOutput"]["permissionDecisionReason"],
        "reason"
    );
}

#[test]
fn a_blocked_result_is_never_replaced() {
    let mut response = json!({
        "decision": "block",
        "reason": "held",
        "continue": true,
        "policy_action": "block",
        "hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": "held"}
    });
    let before = response.clone();
    compact_bash_output(&mut response, &payload("Bash", PYTEST), "claude-code");
    assert_eq!(response, before);
}

#[test]
fn other_apps_tools_and_small_outputs_are_left_alone() {
    for (harness, tool, stdout) in [
        ("codex", "Bash", PYTEST),
        ("claude-code", "Read", PYTEST),
        ("claude-code", "Bash", "ok\n"),
    ] {
        let mut response = allowed();
        compact_bash_output(&mut response, &payload(tool, stdout), harness);
        assert_eq!(response, allowed(), "{harness} {tool}");
    }
}

#[test]
fn banner_shaped_text_printed_by_a_test_keeps_the_output_untouched() {
    let captured = format!(
        "{PYTEST}\n------------------------------ Captured stdout call ------------------------------\nplugins: expected auth, got none"
    );
    let mut response = allowed();
    compact_bash_output(&mut response, &payload("Bash", &captured), "claude-code");
    assert!(updated_stdout(&response).is_none());

    let named = format!(
        "{PYTEST}\n------------------------------ Captured stdout call ------------------------------\nplugins: expected test session starts, got none"
    );
    let mut response = allowed();
    compact_bash_output(&mut response, &payload("Bash", &named), "claude-code");
    assert!(updated_stdout(&response).is_none());

    let nested = format!(
        "{PYTEST}\n------------------------------ Captured stdout call ------------------------------\n============================= test session starts ==============================\nplugins: expected auth, got none"
    );
    let mut response = allowed();
    compact_bash_output(&mut response, &payload("Bash", &nested), "claude-code");
    assert!(updated_stdout(&response).is_none());

    let mut header_only = allowed();
    compact_bash_output(&mut header_only, &payload("Bash", PYTEST), "claude-code");
    assert!(updated_stdout(&header_only).is_some());
}

#[test]
fn a_binary_patch_keeps_its_index_line() {
    let index = "index 0123456789abcdef0123456789abcdef01234567..89abcdef0123456789abcdef0123456789abcdef 100644";
    let text_diff = format!(
        "diff --git a/a.txt b/a.txt\n{index}\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-old\n+new"
    );
    let binary = format!(
        "diff --git a/logo.png b/logo.png\n{index}\nGIT binary patch\nliteral 4\nLcmZ?wbYK7g0Am0Q\n\nliteral 0\nHcmV?d00001\n"
    );

    let mut response = allowed();
    compact_bash_output(
        &mut response,
        &payload("Bash", &format!("{text_diff}\n{binary}")),
        "claude-code",
    );
    assert!(updated_stdout(&response).is_none());

    let mut text_only = allowed();
    let repeated = [text_diff.as_str(); 3].join("\n");
    compact_bash_output(&mut text_only, &payload("Bash", &repeated), "claude-code");
    assert!(!updated_stdout(&text_only)
        .unwrap_or(&repeated)
        .contains("index 0123"));
}

#[test]
fn progress_shaped_text_printed_by_a_test_keeps_the_output_untouched() {
    let captured = format!(
        "{PYTEST}\n----------------------------- Captured stdout call -----------------------------\n.....\n"
    );
    let mut response = allowed();
    compact_bash_output(&mut response, &payload("Bash", &captured), "claude-code");
    assert!(updated_stdout(&response).is_none());

    let mut progress_only = allowed();
    compact_bash_output(&mut progress_only, &payload("Bash", PYTEST), "claude-code");
    assert!(updated_stdout(&progress_only).is_some_and(|out| out.contains(" passed]")));
}

#[test]
fn a_long_failure_traceback_keeps_its_failing_lines_and_location() {
    let mut text = [
        "============================= test session starts ==============================",
        "collected 1 item",
        "",
        "tests/test_long.py F [100%]",
        "",
        "=================================== FAILURES ===================================",
        "_________________________________ test_long __________________________________",
        "",
        "    def test_long():",
    ]
    .join("\n");
    for step in 0..12 {
        text.push_str(&format!("\n        prepare_{step}()"));
    }
    for line in [
        ">       assert compute() == 4",
        "E       assert 3 == 4",
        "",
        "tests/test_long.py:15: AssertionError",
        "========================= 1 failed in 0.02s =========================",
    ] {
        text.push('\n');
        text.push_str(line);
    }
    let mut response = allowed();
    compact_bash_output(&mut response, &payload("Bash", &text), "claude-code");
    let stdout = updated_stdout(&response).unwrap_or_default();
    assert!(stdout.contains("    def test_long():\n    [... 9 source lines;"));
    assert!(stdout.contains(
        "below]\n        prepare_9()\n        prepare_10()\n        prepare_11()\n>       assert compute() == 4\nE       assert 3 == 4"
    ));
    assert!(stdout.contains("tests/test_long.py:15: AssertionError"));
    assert!(!stdout.contains("prepare_8()"));
}

#[test]
fn captured_output_after_a_failure_keeps_every_printed_line() {
    let mut text = [
        "============================= test session starts ==============================",
        "=================================== FAILURES ===================================",
        "_________________________________ test_prints _________________________________",
        "",
        "    def test_prints():",
        ">       assert False",
        "E       assert False",
        "",
        "tests/test_prints.py:2: AssertionError",
        "----------------------------- Captured stdout call -----------------------------",
        "    def demo():",
    ]
    .join("\n");
    for step in 0..12 {
        text.push_str(&format!("\n        prepare_{step}()"));
    }
    text.push_str("\n>       literal diagnostic");
    text.push_str("\n========================= 1 failed in 0.02s =========================");
    let mut response = allowed();
    compact_bash_output(&mut response, &payload("Bash", &text), "claude-code");
    let stdout = updated_stdout(&response).unwrap_or(&text);
    for step in 0..12 {
        assert!(stdout.contains(&format!("        prepare_{step}()\n")));
    }
    assert!(!stdout.contains("source lines;"));
}
