//! A command whose standard input is closed is read like one fed the null
//! device: neither reads anything, and neither names a file.
use super::as_null_device;
use crate::native_command_controls::CompiledNativeCommandControls;
use crate::native_command_program::packaged_command_program;
use guard_contracts::NativeCommandControlBindingV1;
use serde_json::{json, Value};

const LOGIN: &str = "command.remote.ssh.execution";

pub(in crate::pretool) fn controls(controls: Value) -> CompiledNativeCommandControls {
    let program = packaged_command_program().unwrap();
    let mut binding: NativeCommandControlBindingV1 = serde_json::from_value(json!({
        "schema": "guard.native-command-control-binding.v1",
        "program_digest": program.program_digest, "catalog_digest": program.catalog_digest,
        "trust_digest": program.trust_digest, "health": "protected",
        "revision": 1, "managed_revision": 0, "effective_digest": "",
        "layers": [{
            "schema_version": "1.0.0", "kind": "local-admin",
            "catalog_digest": program.catalog_digest,
            "global_lockdown": false, "controls": controls
        }]
    }))
    .unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    CompiledNativeCommandControls::new(&binding).unwrap()
}

/// The minimum action and the rules that apply to a segment.
pub(in crate::pretool) fn decide(
    controls: &CompiledNativeCommandControls,
    command: &str,
) -> (String, Vec<String>) {
    let result = crate::pretool::evaluate_pre_tool_envelope_with_extensions(
        "zcode",
        "PreToolUse",
        &json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        Some(controls),
        None,
    );
    let rules = result
        .command_extensions
        .map(|batch| batch.observations)
        .unwrap_or_default()
        .into_iter()
        // A rule set aside by its safe variant is reported without a segment.
        .filter(|observation| !observation.effective_segment_indexes.is_empty())
        .map(|observation| observation.rule_id)
        .collect();
    (result.minimum_action, rules)
}

fn login(state: &str) -> CompiledNativeCommandControls {
    controls(json!([{
        "target_kind": "permission",
        "target_id": "command.remote.ssh.permission.execution",
        "state": state
    }]))
}

const CLOSED: &[&str] = &[
    "ssh web-1 uptime <&-",
    "ssh web-1 uptime 0<&-",
    "ssh web-1 uptime 0>&-",
    "ssh web-1 uptime <&- 2>&1",
    "cd app && ssh web-1 uptime <&-",
    "ssh web-1 uptime <&- | tail -5",
    "for h in web-1 web-2; do ssh $h uptime <&-; done",
];

#[test]
fn a_remote_login_with_closed_input_follows_its_permission() {
    let (unset, disabled) = (controls(json!([])), login("disabled"));
    for command in CLOSED {
        let (action, rules) = decide(&unset, command);
        assert_eq!(action, "review", "{command}");
        assert!(
            rules.iter().any(|rule| rule == LOGIN),
            "{command}: {rules:?}"
        );
        assert_eq!(decide(&disabled, command).0, "block", "{command}");
    }
}

#[test]
fn closed_input_decides_as_the_null_device_does() {
    for controls in [controls(json!([])), login("enabled"), login("disabled")] {
        for command in CLOSED.iter().chain(&[
            "ls <&-",
            "bash <&-",
            "<&- python3 job.py",
            "ssh web-1 uptime <&- > ~/.zshrc",
            "ssh web-1 uptime <&-; rm -rf ~/work",
            "eval \"$X\" <&-",
            // The program is a setting fixed above the loop.
            "T=/usr/bin/ssh; for h in web-1 web-2; do $T $h uptime <&-; done",
        ]) {
            let fed = command
                .replace("0<&-", "</dev/null")
                .replace("0>&-", "</dev/null")
                .replace("<&-", "</dev/null");
            let (closed, null) = (decide(&controls, command), decide(&controls, &fed));
            assert_eq!(closed.0, null.0, "{command}");
            // A command blocked for what stands beside it names no rule.
            if closed.0 != "block" {
                assert_eq!(closed.1, null.1, "{command}");
            }
        }
    }
}

#[test]
fn an_allowed_login_runs_with_closed_input() {
    for command in CLOSED
        .iter()
        .filter(|command| !command.contains("$h") && !command.contains("cd "))
    {
        assert_eq!(decide(&login("enabled"), command).0, "allow", "{command}");
    }
}

/// What the closed input is written beside is still read.
#[test]
fn closed_input_hides_nothing_beside_it() {
    let allowed = login("enabled");
    for command in [
        "ssh web-1 uptime <&-; rm -rf ~/work",
        "ssh web-1 uptime <&- > ~/.zshrc",
        "bash ./job.sh <&-",
        "cat ~/.aws/credentials <&-",
    ] {
        assert_ne!(decide(&allowed, command).0, "allow", "{command}");
    }
}

#[test]
fn only_a_closed_standard_input_is_read_as_null() {
    for (text, read) in [
        ("ls <&-", "ls </dev/null"),
        ("ls 0<&-;pwd", "ls </dev/null;pwd"),
        ("ls <&- && pwd 00>&-", "ls </dev/null && pwd </dev/null"),
        (r"ls a\ <&-", r"ls a\ </dev/null"),
        (r"ls a\\ 0<&-", r"ls a\\ </dev/null"),
        // The shell removes a line continuation before it splits words.
        ("ls a \\\n0<&-", "ls a </dev/null"),
        ("ls a \\\n\\\n0<&-", "ls a </dev/null"),
        ("ls 0\\\n<&-", "ls </dev/null"),
        ("ls 0\\\n0<&-", "ls </dev/null"),
        ("ls a\\\n<&-", "ls a </dev/null"),
        ("ls <&-\\\n\\\n", "ls </dev/null"),
        ("ls <\\\n&\\\n-", "ls </dev/null"),
        ("ls 'a\\\nb' <&-", "ls 'a\\\nb' </dev/null"),
        ("ls $(echo a) 0<&-", "ls $(echo a) </dev/null"),
    ] {
        assert_eq!(as_null_device(text).as_deref(), Some(read));
    }
    for text in [
        "ls >&-",
        "ls 2>&-",
        "ls 3<&-",
        "ls 10<&-",
        "ls web0<&-",
        // The escaped space joins the zero to the word before it.
        r"ls a\ 0<&-",
        "ls a\\\n0<&-",
        "ls a\\ \\\n0<&-",
        "ls 3\\\n<&-",
        "ls 10\\\n<&-",
        "ls a\\\n0\\\n<&-",
        "ls 1\\\n0\\\n<&-",
        "ls $(echo a)0<&-",
        "bash <\\\n<E <&-\nls\nE",
        "ls web0\\\n<&-",
        r"ls a\ 0>&-",
        "ls <&-3",
        "ls <&-x",
        "ls < -",
        "ls {fd}<&-",
        "ls # note <&-",
        "ls \"$(cat 'a\"b')\" <&-",
        "ls 'open <&-",
        "echo '<&-'",
        "echo \"<&-\"",
        "echo \\<&-",
        "bash <<'E' <&-\nls\nE",
    ] {
        assert_eq!(as_null_device(text), None, "{text}");
    }
}
