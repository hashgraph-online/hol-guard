//! A remote command keeps its rule when a substitution fills in an argument.
use super::super::tests::controls;
use super::tests::rule_ids;
use super::with_substitutions_inert;

#[test]
fn substitutions_become_one_word_outside_single_quotes() {
    assert_eq!(
        with_substitutions_inert("tail \"$(echo a.log)\" `pwd` '$(kept)' $((1+2))").as_deref(),
        Some("tail \"guard_substituted_output\" guard_substituted_output '$(kept)' $((1+2))")
    );
    assert_eq!(with_substitutions_inert("echo $(echo (x))"), None);
    assert_eq!(with_substitutions_inert("echo `pwd"), None);
}

#[test]
fn a_remote_command_with_a_substituted_argument_keeps_its_rule() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        "ssh web-1 \"tail -n 5 $(echo app.log)\"",
        "ssh web-1 \"ls `echo /srv`\" > out.txt",
    ] {
        let (action, rules) = rule_ids(&controls, command);
        assert_ne!(action, "allow", "{command}");
        assert!(
            rules.iter().any(|id| id == "command.remote.ssh.execution"),
            "{command}: {rules:?}"
        );
    }
}

#[test]
fn a_disabled_permission_blocks_a_remote_command_with_a_substituted_argument() {
    let controls = controls(
        serde_json::json!([{
            "target_kind": "permission",
            "target_id": "command.remote.ssh.permission.execution",
            "state": "disabled"
        }]),
        false,
    );
    let command = "ssh web-1 \"tail -n 5 $(echo app.log)\"";
    assert_eq!(rule_ids(&controls, command).0, "block", "{command}");
}

#[test]
fn a_wrapped_remote_command_with_a_substituted_argument_keeps_its_rule() {
    let controls = controls(serde_json::json!([]), false);
    for (command, rule) in [
        (
            "nohup ssh web-1 \"tail -n 5 $(echo app.log)\"",
            "command.remote.ssh.execution",
        ),
        (
            "ssh web-1 \"bash -s $(echo prod)\" < run.sh > out.txt",
            "command.remote.ssh.stdin-execution",
        ),
        (
            "nohup ssh web-1 \"bash -s $(echo prod)\" < run.sh",
            "command.remote.ssh.stdin-execution",
        ),
    ] {
        let (action, rules) = rule_ids(&controls, command);
        assert_ne!(action, "allow", "{command}");
        assert!(rules.iter().any(|id| id == rule), "{command}: {rules:?}");
    }
}

#[test]
fn a_substitution_beside_a_heredoc_keeps_its_outright_block() {
    // The floor refuses this shape before any rule is read; reading the
    // substitution as a word must not turn that refusal into a review.
    let controls = controls(serde_json::json!([]), false);
    for command in [
        "ssh web-1 \"bash -s $(echo prod)\" <<'R'\nuptime\nR",
        "ssh web-1 \"bash -s $(echo prod)\" <<< 'uptime'",
    ] {
        assert_eq!(rule_ids(&controls, command).0, "block", "{command}");
    }
}

#[test]
fn closing_standard_input_feeds_no_script() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        "ssh web-1 \"tail $(echo app.log)\" < /dev/null",
        "ssh web-1 \"tail $(echo app.log)\" <&-",
        "nohup ssh web-1 \"tail $(echo app.log)\" 0</dev/null",
    ] {
        let (action, rules) = rule_ids(&controls, command);
        assert_ne!(action, "allow", "{command}");
        assert!(
            !rules
                .iter()
                .any(|id| id == "command.remote.ssh.stdin-execution"),
            "{command}: {rules:?}"
        );
    }
}

#[test]
fn a_file_named_dash_is_a_file_feed_not_a_descriptor_closure() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        "ssh web-1 < - > out.txt",
        "nohup ssh web-1 \"bash -s $(echo prod)\" < -",
        "ssh web-1 \"bash -s $(echo prod)\" 0<>- > out.txt",
    ] {
        // The parser refuses a `-` target outright, which is stricter than
        // the review the rule would ask for. What must never happen is a
        // quiet allow, or a review that drops the rule.
        let (action, rules) = rule_ids(&controls, command);
        assert!(
            action == "block"
                || (action == "review"
                    && rules
                        .iter()
                        .any(|id| id == "command.remote.ssh.stdin-execution")),
            "{command}: {action} {rules:?}"
        );
    }
}

#[test]
fn literal_dash_and_descriptor_closure_are_distinct() {
    use super::fed_from_a_file;
    for command in ["ssh web-1 < -", "ssh web-1 0<>-", "ssh web-1 <&- < -"] {
        assert!(fed_from_a_file(command), "{command}");
    }
    for command in [
        "ssh web-1 <&-",
        "ssh web-1 < - 0<&-",
        "ssh web-1 < - 0>&-",
        "ssh web-1 < - </dev/null",
    ] {
        assert!(!fed_from_a_file(command), "{command}");
    }
}
