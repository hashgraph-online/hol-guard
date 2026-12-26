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
        "ssh -N web-1 -v",
        "ssh -F ssh.conf web-1 -p 2222",
        "ssh -F ssh.conf -fN web-1",
        "ssh -G -F ssh.conf web-1",
        "ssh -F ssh.conf -O check web-1",
        "ssh -F ssh.conf web-1 2>/dev/null",
        "ssh -F ssh.conf web-1 2>&1",
        "ssh -F 'config(a).conf' web-1 2>&1",
        "ssh -E '2>&1' -F ssh.conf web-1 2>&1",
        "ssh -F ssh.conf \\\n  web-1",
        "ssh -\\\nF ssh.conf web-1",
        "ssh -F \\\n  ssh.conf \\\n  web-1 \\\n  2>&1",
        "ssh -F 'ssh.conf' web-1 2>&1 | head -5",
        "mosh --ssh=\"ssh -p 2222\" web-1",
        "cat notes.txt | ssh -o SessionType=none web-1",
    ] {
        // Windows keeps a backslash as text, so the continued line stays a
        // separate word there and a different rule asks.
        if cfg!(windows) && command.contains("\\\n") {
            continue;
        }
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
        ("ssh web-1 -p 2222", "interactive-login"),
        ("ssh web-1 -p 2222 uptime", "execution"),
        ("ssh \\\n  web-1", "interactive-login"),
        ("ssh -F ssh.conf \\\n  web-1 \\\n  uptime", "execution"),
        ("ssh -F ssh.conf web-1 uptime 2>&1", "execution"),
        ("ssh -O check web-1", "client-status"),
    ] {
        // Windows keeps a backslash as text, so the continued line stays a
        // separate word there and a different rule asks.
        if cfg!(windows) && command.contains("\\\n") {
            continue;
        }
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
fn a_neighbor_permission_does_not_cover_another_settings_file() {
    let neighbors = json!([
        permission("execution", "enabled"),
        permission("credential-forwarding", "enabled"),
        permission("port-forwarding", "enabled")
    ]);
    let mut both = neighbors.clone();
    both.as_array_mut()
        .unwrap()
        .push(permission("configured-execution", "enabled"));
    let (neighbors, both) = (controls(neighbors), controls(both));
    for command in [
        "ssh -F ssh.conf web-1 uptime",
        "ssh web-1 -F ssh.conf uptime",
        "ssh -vFssh.conf web-1 uptime 2>&1",
        "ssh -F ssh.conf -A web-1",
        "ssh -F ssh.conf -N -L 8080:db.example:80 web-1",
        "mosh --ssh=\"ssh -p 2222\" web-1 uptime",
    ] {
        assert_eq!(decide(&neighbors, command).0, "review", "{command}");
        assert_eq!(decide(&both, command).0, "allow", "{command}");
    }
    // The same option of the remote command is not a connection setting.
    for command in [
        "ssh web-1 grep -F total notes.txt",
        "ssh -p 2222 web-1 tail -F app.log",
    ] {
        assert_eq!(decide(&neighbors, command).0, "allow", "{command}");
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
