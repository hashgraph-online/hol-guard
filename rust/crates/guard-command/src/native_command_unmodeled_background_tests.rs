//! A trailing `&` or a pipe after a heredoc does not hide the rule that owns
//! the command.
use super::super::tests::controls;

const EXECUTION: &str = "command.remote.ssh.execution";
const STDIN: &str = "command.remote.ssh.stdin-execution";

fn decide(settings: serde_json::Value, command: &str) -> (String, Vec<String>) {
    let result = crate::pretool::evaluate_pre_tool_envelope_with_extensions(
        "zcode",
        "PreToolUse",
        &serde_json::json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        Some(&controls(settings, false)),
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

fn execution_disabled() -> serde_json::Value {
    serde_json::json!([{
        "target_kind": "permission",
        "target_id": "command.remote.ssh.permission.execution",
        "state": "disabled"
    }])
}

const BACKGROUNDED: [&str; 9] = [
    "ssh web-1 uptime 2>&1 & # note",
    "ssh web-1 uptime > out.log 2>&1 &\n# note",
    "ssh web-1 uptime 2>&1 &",
    "ssh web-1 uptime 2>&1&",
    "ssh web-1 uptime >&2 &",
    "ssh web-1 uptime > out.log 2>&1 &",
    "ssh web-1 uptime </dev/null > out.log 2>&1 &",
    "nohup ssh web-1 uptime > out.log 2>&1 &",
    "nohup ssh web-1 uptime &",
];

#[test]
fn a_backgrounded_remote_command_names_its_rule() {
    for command in BACKGROUNDED {
        let (action, rules) = decide(serde_json::json!([]), command);
        assert_eq!(action, "review", "{command}: {rules:?}");
        assert!(
            rules.iter().any(|id| id == EXECUTION),
            "{command}: {rules:?}"
        );
    }
}

#[test]
fn a_disabled_permission_blocks_a_backgrounded_remote_command() {
    for command in BACKGROUNDED {
        let (action, rules) = decide(execution_disabled(), command);
        assert_eq!(action, "block", "{command}: {rules:?}");
    }
}

#[test]
fn a_heredoc_script_piped_or_backgrounded_is_fed_on_standard_input() {
    for command in [
        "ssh web-1 'bash -s' <<'EOF' | tail -5\nuptime\nEOF",
        "ssh web-1 'bash -s' <<'EOF' 2>&1 | tail -5\nuptime\nEOF",
        "ssh web-1 'bash -s' <<'EOF' &\nuptime\nEOF",
        "ssh web-1 'bash -s' <<'E&'\nuptime\nE&",
    ] {
        let (action, rules) = decide(serde_json::json!([]), command);
        assert_eq!(action, "review", "{command}: {rules:?}");
        assert!(rules.iter().any(|id| id == STDIN), "{command}: {rules:?}");
    }
}

#[test]
fn a_heredoc_on_a_later_command_does_not_feed_the_remote_one() {
    let mut fed = Vec::new();
    for command in [
        "ssh web-1 uptime | sort - <<'EOF'\nuptime\nEOF",
        "ssh web-1 | <<'EOF' sort\nuptime\nEOF",
        "ssh web-1 |& <<'EOF' sort\nuptime\nEOF",
        "ssh web-1 && <<'EOF' sort\nuptime\nEOF",
        "ssh web-1; <<'EOF' sort\nuptime\nEOF",
    ] {
        let (_, rules) = decide(serde_json::json!([]), command);
        if rules.iter().any(|id| id == STDIN) {
            fed.push(command);
        }
    }
    assert!(fed.is_empty(), "{fed:?}");
    let first = super::feeds_the_first_command;
    assert!(first("ssh web-1 'bash -s' <<'EOF'"));
    assert!(first("ssh web-1 find . -exec ls {} \\; <<'EOF'"));
    for later in [
        "a | <<E b",
        "a & <<E b",
        "a; <<E b",
        "a\n<<E b",
        "a | b <<E",
    ] {
        assert!(!first(later), "{later}");
    }
}

#[test]
fn only_a_background_operator_is_dropped() {
    let strip = super::without_trailing_background;
    assert_eq!(strip("ssh web-1 uptime 2>&1 &"), "ssh web-1 uptime 2>&1");
    assert_eq!(strip("a & # note"), "a");
    for kept in [
        "echo 'a # b &'",
        "a # b &",
        "a &&",
        "a |&",
        "a >&",
        "a \\&",
        "a & b",
        "a",
    ] {
        assert_eq!(strip(kept), kept);
    }
}
