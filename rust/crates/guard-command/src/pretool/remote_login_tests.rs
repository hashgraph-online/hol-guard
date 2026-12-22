//! A login that names only a destination follows the remote login permission,
//! and leaves the logins another permission already covers to that permission.
use super::closed_input::tests::{controls, decide};
use serde_json::{json, Value};

const LOGIN: &str = "command.remote.ssh.interactive-login";

fn permission(name: &str, state: &str) -> Value {
    json!({
        "target_kind": "permission",
        "target_id": format!("command.remote.ssh.permission.{name}"),
        "state": state
    })
}

const LOGINS: &[&str] = &[
    "ssh web-1",
    "ssh -p 2222 deploy@host.example",
    "ssh -T git@host.example",
    "ssh -J jump.example host.example",
    "mosh web-1",
];

#[test]
fn a_plain_login_follows_the_remote_login_permission() {
    let unset = controls(json!([]));
    let enabled = controls(json!([permission("execution", "enabled")]));
    let disabled = controls(json!([permission("execution", "disabled")]));
    for command in LOGINS {
        let (action, rules) = decide(&unset, command);
        assert_eq!(action, "review", "{command}");
        assert_eq!(rules, [LOGIN], "{command}");
        assert_eq!(decide(&enabled, command).0, "allow", "{command}");
        assert_eq!(decide(&disabled, command).0, "block", "{command}");
    }
}

#[test]
fn a_login_another_permission_owns_is_left_to_that_permission() {
    for (name, command) in [
        ("port-forwarding", "ssh -L 8080:db.example:80 host.example"),
        ("credential-forwarding", "ssh -A host.example"),
        (
            "host-key-bypass",
            "ssh -o StrictHostKeyChecking=no host.example",
        ),
    ] {
        let (action, rules) = decide(&controls(json!([])), command);
        assert_eq!(action, "review", "{command}");
        assert!(
            !rules.iter().any(|rule| rule == LOGIN),
            "{command}: {rules:?}"
        );
        let enabled = controls(json!([permission(name, "enabled")]));
        assert_eq!(decide(&enabled, command).0, "allow", "{command}");
    }
}

#[test]
fn an_enabled_login_hides_nothing_beside_it() {
    let enabled = controls(json!([permission("execution", "enabled")]));
    for command in [
        "ssh web-1; rm -rf /",
        "ssh -o ProxyCommand='sh -c id' host.example",
        "ssh -A host.example",
        // A configuration file can name a program to run on this machine.
        "ssh -F ./custom.conf host.example",
        "ssh -o Include=./custom.conf host.example",
        "ssh -o KnownHostsCommand='sh -c id' host.example",
        "ssh -I ./provider.so host.example",
        // The user's own configuration may already permit local commands.
        "ssh -o LocalCommand='sh -c id' host.example",
        "ssh -o PermitLocalCommand=yes host.example",
        // The log is appended to whatever file it names.
        "ssh -E ~/.zshrc host.example",
        "mosh --ssh='sh -c id' host.example",
        "ssh host.example > ~/.zshrc",
    ] {
        assert_ne!(decide(&enabled, command).0, "allow", "{command}");
    }
}
