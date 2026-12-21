//! Blank and comment lines before the first command do not hide it from the
//! rules that own it.
use super::super::tests::controls;
use super::tests::rule_ids;

#[test]
fn leading_comment_lines_are_skipped_before_the_command() {
    use super::without_leading_comments;
    for (text, expected) in [
        (
            "# note\nssh web-1 <<'EOF'\nuptime\nEOF",
            "ssh web-1 <<'EOF'\nuptime\nEOF",
        ),
        ("# note\n\n  # more\nnohup ssh web-1", "nohup ssh web-1"),
        ("# note\nssh web-1 <<< 'uptime'", "ssh web-1 <<< 'uptime'"),
        ("ssh web-1 # trailing", "ssh web-1 # trailing"),
    ] {
        assert_eq!(without_leading_comments(text), expected, "{text:?}");
    }
}

#[test]
fn a_remote_login_fed_after_a_leading_comment_is_stdin_execution() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        "# note\nssh web-1 <<'EOF'\nuptime\nEOF",
        "# note\n\n  # more\nnohup ssh web-1 <<'E'\nuptime\nE",
        "# note\nssh web-1 <<< 'uptime'",
    ] {
        let (action, rules) = rule_ids(&controls, command);
        assert_ne!(action, "allow", "{command}");
        assert!(
            rules
                .iter()
                .any(|id| id == "command.remote.ssh.stdin-execution"),
            "{command}: {rules:?}"
        );
    }
}

#[test]
fn a_disabled_permission_blocks_a_fed_login_after_a_leading_comment() {
    let controls = controls(
        serde_json::json!([{
            "target_kind": "permission",
            "target_id": "command.remote.ssh.permission.execution",
            "state": "disabled"
        }]),
        false,
    );
    for command in [
        "# note\nssh web-1 <<'EOF'\nuptime\nEOF",
        "# note\n\n  # more\nnohup ssh web-1 <<'E'\nuptime\nE",
        "# note\nssh web-1 <<< 'uptime'",
        "# check uptime\nssh web-1 uptime",
    ] {
        assert_eq!(rule_ids(&controls, command).0, "block", "{command}");
    }
}

#[test]
fn a_remote_command_after_a_leading_comment_keeps_its_rule() {
    let controls = controls(serde_json::json!([]), false);
    let (action, rules) = rule_ids(&controls, "# check uptime\nssh web-1 uptime");
    assert_ne!(action, "allow");
    assert!(
        rules.iter().any(|id| id == "command.remote.ssh.execution"),
        "{rules:?}"
    );
}
