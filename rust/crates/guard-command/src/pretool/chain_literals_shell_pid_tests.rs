use super::project;
use crate::pretool::workspace_contained_tests::{controls, reason, workspace};
use crate::read_only_fanout::process::PROCESS_ID;

const ALLOWED: &str = "native_exact_safe_command";

#[test]
fn a_shell_process_id_fills_the_process_option_of_ps() {
    for (command, expected) in [
        ("ps -o command= -p $PPID", "ps -o command= -p ID"),
        (
            "ps -o command= -p $PPID | cut -c1-80",
            "ps -o command= -p ID | cut -c1-80",
        ),
        ("ps -p $$ -o comm=", "ps -p ID -o comm="),
        ("ps -p $$ -o comm= && :", "ps -p ID -o comm= && :"),
        ("ps -fp ${PPID}", "ps -fp ID"),
        (
            "ps -o pid,ppid,command -p \"$PPID\"",
            "ps -o pid,ppid,command -p \"ID\"",
        ),
        (
            "ps -p $$ -o comm=; ps -o command= -p $PPID",
            "ps -p ID -o comm=; ps -o command= -p ID",
        ),
        ("echo $$ && ps -p $PPID", "echo $$ && ps -p ID"),
        (
            "# agent's café note: $\nps -p $PPID",
            "# agent's café note: $\nps -p ID",
        ),
        (
            "echo \"self\" && ps -p \"$PPID\"",
            "echo \"self\" && ps -p \"ID\"",
        ),
    ] {
        assert_eq!(
            project(command),
            Some(expected.replace("ID", PROCESS_ID)),
            "{command}"
        );
    }
}

#[test]
fn a_shell_process_id_anywhere_else_stays_as_written() {
    for command in [
        "kill $PPID",
        "kill -9 $$",
        "ps $PPID",
        "ps -o $PPID",
        "ps -p $PPIDX",
        "ps -p x$PPID",
        "ps -p $PPID[1]",
        "ps -p $PPID:h",
        "ps -p $$x",
        "ps -p '$PPID'",
        "ps -p \\$PPID",
        "ps -p \"$PPID -e\"",
        "ps -p \"x -p $PPID \"",
        "ps -p 'x -p \"$PPID\"'",
        "/tmp/ps -p $PPID",
        "sh -c 'ps -p $PPID'",
        "cat <<EOF\nps -p $PPID\nEOF",
        "echo $(( $(ps -o ppid= -p $PPID) ))",
        "n=$(( $(ps -o ppid= -p $$) + 1 ))",
        "echo $[ $(ps -o ppid= -p $PPID) ]",
        "echo $\\\n[ $(ps -o ppid= -p $PPID) ]",
        "# ps -p $PPID",
        // Where the quote scan can lose track, a `ps` written inside a later
        // single-quoted string must stay as written.
        "echo $'\\'' ; echo ' ; ps -p $PPID '",
        "echo \"$(echo '\"')\" ; echo ' ; ps -p $PPID '",
        "echo \"`echo '\"'`\" ; echo ' ; ps -p $PPID '",
        "echo $(date) # it's\necho ' ; ps -p $PPID '",
        "((1)) # it's\necho ' ; ps -p $PPID '",
        "(true)# it's\necho ' ; ps -p $PPID '",
    ] {
        assert_eq!(project(command), None, "{command}");
    }
}

#[test]
fn a_report_on_the_shell_or_its_parent_is_a_read() {
    let ws = workspace("ps-shell-pid", true);
    for command in [
        "ps -o command= -p $PPID",
        "ps -o command= -p $PPID | cut -c1-80",
        "ps -p $$ -o comm=",
        "ps -p $$ -o comm= && :",
        "ps -fp ${PPID}",
        "# agent's note\nps -p $PPID",
        "ps -o pid,ppid,command -p \"$PPID\"",
    ] {
        assert_eq!(
            reason("claude-code", command, &ws, true),
            ALLOWED,
            "{command}"
        );
    }
    let controls = controls();
    for command in [
        "kill $PPID",
        "kill -9 $$",
        "ps -E -p $PPID",
        "ps -p $PPID && rm -rf ~/projects",
    ] {
        let result = crate::pretool::evaluate_pre_tool_envelope_with_context(
            "claude-code",
            "PreToolUse",
            &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
            Some(&controls),
            None,
            Some("/Users/nobody"),
            ws.to_str(),
        );
        assert_ne!(result.reason_code, ALLOWED, "{command}");
        assert_ne!(result.decision, "allow", "{command}");
    }
}
