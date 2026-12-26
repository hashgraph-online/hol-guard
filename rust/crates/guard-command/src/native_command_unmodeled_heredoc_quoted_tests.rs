//! A `>` inside double quotes beside a heredoc is text, not a redirect.
use super::tests::controls;

fn rule_ids(
    controls: &super::CompiledNativeCommandControls,
    command: &str,
) -> (String, Vec<String>) {
    let result = crate::pretool::evaluate_pre_tool_envelope_with_extensions(
        "zcode",
        "PreToolUse",
        &serde_json::json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        Some(controls),
        None,
    );
    let rules = result
        .command_extensions
        .as_ref()
        .map(|extensions| {
            extensions
                .observations
                .iter()
                .map(|observation| observation.rule_id.clone())
                .collect()
        })
        .unwrap_or_default();
    (result.minimum_action, rules)
}

#[test]
fn a_remote_file_written_from_a_heredoc_is_held_for_review() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        "ssh web-1 \"cat > /tmp/app.py\" <<'EOF'\nprint(1)\nEOF",
        "ssh web-1 \"cat >> /tmp/app.py\" <<'EOF'\nprint(1)\nEOF",
        "ssh -i key.pem -o BatchMode=yes web-1 \"cat > /tmp/app.py && python3 /tmp/app.py\" <<'EOF'\nprint(1)\nEOF",
    ] {
        let (action, rules) = rule_ids(&controls, command);
        assert_eq!(action, "review", "{command}: {rules:?}");
        assert!(
            rules
                .iter()
                .any(|id| id == "command.remote.ssh.stdin-execution"),
            "{command}: {rules:?}"
        );
    }
}

#[test]
fn a_disabled_permission_blocks_a_remote_file_written_from_a_heredoc() {
    let controls = controls(
        serde_json::json!([{
            "target_kind": "permission",
            "target_id": "command.remote.ssh.permission.execution",
            "state": "disabled"
        }]),
        false,
    );
    let (action, _) = rule_ids(
        &controls,
        "ssh web-1 \"cat > /tmp/app.py\" <<'EOF'\nprint(1)\nEOF",
    );
    assert_eq!(action, "block");
}

#[test]
fn a_redirect_inside_a_quoted_substitution_keeps_its_refusal() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        "ssh web-1 \"$(cat > /tmp/app.py)\" <<'EOF'\nprint(1)\nEOF",
        "ssh web-1 \"`cat > /tmp/app.py`\" <<'EOF'\nprint(1)\nEOF",
    ] {
        let (action, _) = rule_ids(&controls, command);
        assert_eq!(action, "block", "{command}");
    }
}

#[test]
fn an_unquoted_redirect_beside_the_heredoc_still_writes_locally() {
    let controls = controls(serde_json::json!([]), false);
    let (action, _) = rule_ids(&controls, "ssh web-1 cat > \"$OUT\" <<'EOF'\nprint(1)\nEOF");
    // A computed local target keeps the outright refusal.
    assert_eq!(action, "block");
}
