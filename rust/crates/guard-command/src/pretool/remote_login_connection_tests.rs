//! Logins that bring their own settings, and status commands that join streams.

use super::closed_input::tests::{controls, decide};
use super::remote_login_tests::permission;
use serde_json::json;

const CUSTOM: &str = "command.remote.ssh.custom-connection";

#[test]
fn a_login_with_its_own_settings_names_its_rule() {
    let unset = controls(json!([]));
    // A login or command permission does not cover what the settings start.
    let others = controls(json!([
        permission("execution", "enabled"),
        permission("persistent-session", "enabled"),
        permission("client-status", "enabled")
    ]));
    for command in [
        "ssh -F ssh.conf web-1",
        "ssh -Fssh.conf web-1",
        "ssh -F ssh.conf -T web-1",
        "ssh -E ssh.log web-1",
        "ssh -N web-1",
        "ssh -F ssh.conf -fN web-1",
        "ssh -G -F ssh.conf web-1",
        "ssh -G -o BatchMode=yes web-1",
        "ssh -F ssh.conf -O check web-1",
        "ssh -F ssh.conf web-1 2>/dev/null",
        "ssh -F ssh.conf web-1 2>&1",
        "ssh -F 'config(a).conf' web-1 2>&1",
        "ssh -E '2>&1' -F ssh.conf web-1 2>&1",
        "ssh -F ssh.conf \\\n  web-1",
        "ssh -F \\\n  ssh.conf \\\n  web-1 \\\n  2>&1",
        "ssh -F 'ssh.conf' web-1 2>&1 | head -5",
        "mosh --ssh=\"ssh -p 2222\" web-1",
    ] {
        for state in [&unset, &others] {
            let (action, rules) = decide(state, command);
            assert_eq!(action, "review", "{command}: {rules:?}");
            assert!(
                rules.iter().any(|rule| rule == CUSTOM),
                "{command}: {rules:?}"
            );
        }
    }
}

#[test]
fn a_connection_another_rule_owns_is_left_to_that_rule() {
    let execution = controls(json!([permission("execution", "enabled")]));
    assert_eq!(
        decide(&execution, "ssh -F ssh.conf web-1 uptime").0,
        "allow"
    );
    let unset = controls(json!([]));
    for (command, owner) in [
        ("ssh -F ssh.conf web-1 uptime", "execution"),
        ("ssh -F ssh.conf -A web-1", "credential-forwarding"),
        (
            "ssh -F ssh.conf -N -L 8080:db.example:80 web-1",
            "port-forwarding",
        ),
        ("ssh -G web-1", "client-status"),
        ("ssh -G web-1 2>&1", "client-status"),
        ("ssh web-1 2>&1", "interactive-login"),
        ("ssh \\\n  web-1", "interactive-login"),
        ("ssh -F ssh.conf \\\n  web-1 \\\n  uptime", "execution"),
        ("ssh -F ssh.conf web-1 uptime 2>&1", "execution"),
        ("ssh -O check web-1", "client-status"),
    ] {
        let (action, rules) = decide(&unset, command);
        assert_eq!(action, "review", "{command}");
        assert!(
            rules.iter().all(|rule| rule != CUSTOM),
            "{command}: {rules:?}"
        );
        let owner = format!("command.remote.ssh.{owner}");
        assert!(rules.contains(&owner), "{command}: {rules:?}");
    }
}

#[test]
fn joined_streams_do_not_hide_a_status_command() {
    let enabled = controls(json!([permission("client-status", "enabled")]));
    let disabled = controls(json!([permission("client-status", "disabled")]));
    for command in [
        "ssh-add -l 2>&1",
        "ssh-add '-l' 2>&1",
        "ssh-add -l 2>&1 | head -5",
    ] {
        assert_eq!(decide(&enabled, command).0, "allow", "{command}");
        assert_eq!(decide(&disabled, command).0, "block", "{command}");
    }
    assert_ne!(decide(&enabled, "ssh-add -l 2>&1; rm -rf /").0, "allow");
    assert_ne!(decide(&enabled, "ssh-add -l '2>&1'").0, "allow");
}
