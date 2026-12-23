use super::super::project;
use super::ID_VALUE;
use crate::pretool::workspace_contained_tests::{reason, workspace};

const ALLOWED: &str = "native_exact_safe_command";

fn projected(command: &str) -> Option<String> {
    project(command, |_| true)
}

#[test]
fn a_looked_up_id_fills_the_process_option_of_ps() {
    for (command, expected) in [
        (
            "ps -p $(pgrep -f build | head -1) -o pid,etime,command",
            "ps -p ID -o pid,etime,command",
        ),
        (
            "ps -o etime= -p \"$(pgrep -n node)\" | tail -1",
            "ps -o etime= -p \"ID\" | tail -1",
        ),
        (
            "ps -fp $(pgrep node 2>/dev/null | paste -sd, -); date",
            "ps -fp ID; date",
        ),
        (
            "ps -o pid -p $(pgrep node | tr '\\n' ',')",
            "ps -o pid -p ID",
        ),
        (
            "p=$(pgrep -f build | head -1); ps -o etime= -p \"$p\"",
            "pgrep -f build | head -1; ps -o etime= -p \"ID\"",
        ),
    ] {
        assert_eq!(
            projected(command),
            Some(expected.replace("ID", ID_VALUE)),
            "{command}"
        );
    }
}

#[test]
fn a_looked_up_id_anywhere_else_stays_opaque() {
    for command in [
        "kill $(pgrep node)",
        "kill -9 $(pgrep -f build | head -1)",
        "ps $(pgrep node)",
        "ps -o $(pgrep node)",
        "ps -p $(pgrep node)e",
        "ps -p x$(pgrep node)",
        "ps -p \"$(pgrep node) -e\"",
        "/tmp/ps -p $(pgrep node)",
        // These print more than ids.
        "ps -p $(pgrep -fl node)",
        "ps -p $(pgrep node | sed 's/1/-e/')",
        "ps -p $(cat server.pid)",
    ] {
        assert_eq!(projected(command), None, "{command}");
    }
}

#[test]
fn a_report_on_looked_up_processes_is_a_read() {
    let ws = workspace("ps-looked-up", true);
    for command in [
        "ps -p $(pgrep -f build | head -1) -o pid,etime,command",
        "ps -o pid,stat,etime,command -p $(pgrep -f build | paste -sd, -)",
        "ps -o pid,etime -p $(pgrep -d, -f build)",
        "ps -o pid= -p \"$(pgrep -n node)\"",
        "p=$(pgrep -f build | head -1); ps -o pid,etime -p $p",
        "p=$(pgrep -f build | head -1) && ps -o pid,etime -p \"$p\"",
        "pgrep -f build | xargs ps -o pid,etime -p",
        "pgrep node | head -3 | xargs -n1 ps -o etime= -p",
        "pgrep node | xargs -I{} ps -p {} -o command=",
    ] {
        assert_eq!(
            reason("claude-code", command, &ws, true),
            ALLOWED,
            "{command}"
        );
    }
    for command in [
        "kill $(pgrep -f build)",
        "pgrep -f build | xargs kill",
        "pgrep -fl build | xargs ps -p",
        "cat README.md | xargs ps -p",
        "pgrep node | xargs ps -E -p",
        "ps -E -p $(pgrep node)",
        "pgrep node | xargs sh -c",
        "ps -p $(pgrep node) && rm -rf ~/projects",
    ] {
        assert_ne!(
            reason("claude-code", command, &ws, true),
            ALLOWED,
            "{command}"
        );
    }
}
