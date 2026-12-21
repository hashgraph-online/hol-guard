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
