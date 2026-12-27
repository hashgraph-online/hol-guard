//! The shell guard around the `PreToolUse` hook, through install, upgrade and
//! uninstall.

use std::fs;

use serde_json::{json, Map, Value};

use super::super::Home;
use super::{ask, installed, settings, unguarded, RUNTIME};

const MARKER: &str = "HOL_GUARD_CLAUDE_DAEMON_HOOK";

fn write(home: &Home, payload: &Value) {
    fs::create_dir_all(settings(home).parent().unwrap()).unwrap();
    fs::write(settings(home), payload.to_string()).unwrap();
}

fn guard_handlers(payload: &Value, event: &str) -> Vec<Value> {
    let groups = payload["hooks"][event].as_array().unwrap();
    groups
        .iter()
        .flat_map(|group| group["hooks"].as_array().unwrap())
        .filter(|handler| handler.to_string().contains(MARKER))
        .cloned()
        .collect()
}

/// The user's hooks, one of them in the group Guard's own hook is in.
fn with_user_hooks(mut payload: Value) -> Value {
    let lint = json!({"type": "command", "command": "/bin/sh", "args": ["-c", "lint \"$1\"", "hook"], "timeout": 7});
    let groups = payload["hooks"]["PreToolUse"].as_array_mut().unwrap();
    groups[0]["hooks"].as_array_mut().unwrap().insert(0, lint);
    groups.insert(
        0,
        json!({"matcher": "Bash", "hooks": [{"type": "command", "command": "sh -c 'exit 0'"}]}),
    );
    payload
}

/// `payload` with Guard's tool hook as earlier releases wrote it.
fn in_the_old_form(mut payload: Value) -> Value {
    for group in payload["hooks"]["PreToolUse"].as_array_mut().unwrap() {
        for handler in group["hooks"].as_array_mut().unwrap() {
            if handler.to_string().contains(MARKER) {
                *handler = unguarded(handler);
            }
        }
    }
    payload
}

#[test]
fn install_guards_the_tool_hook_and_no_other() {
    let payload = installed(&Home::new(), Some(RUNTIME));
    let handlers = guard_handlers(&payload, "PreToolUse");
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0]["command"], "/bin/sh");
    assert_eq!(handlers[0]["args"][0], "-c");
    assert_eq!(handlers[0]["timeout"], 30);
    let state = handlers[0]["args"][3].as_str().unwrap();
    assert!(state.ends_with("/daemon-state.json"), "{state}");
    assert_eq!(unguarded(&handlers[0])["command"], RUNTIME);
    for (event, groups) in payload["hooks"].as_object().unwrap() {
        for group in groups.as_array().unwrap() {
            let command = &group["hooks"][0]["command"];
            assert_eq!(command == "/bin/sh", event == "PreToolUse", "{event}");
        }
    }
}

#[test]
fn an_old_form_install_is_upgraded_in_place() {
    let home = Home::new();
    let current = installed(&home, Some(RUNTIME));
    let old = in_the_old_form(with_user_hooks(current.clone()));
    assert_eq!(guard_handlers(&old, "PreToolUse")[0]["command"], RUNTIME);
    write(&home, &old);
    let upgraded = installed(&home, Some(RUNTIME));
    assert_eq!(
        guard_handlers(&upgraded, "PreToolUse"),
        guard_handlers(&current, "PreToolUse")
    );
    let others = |payload: &Value| {
        let groups = payload["hooks"]["PreToolUse"].as_array().unwrap();
        groups
            .iter()
            .flat_map(|group| group["hooks"].as_array().unwrap())
            .filter(|handler| !handler.to_string().contains(MARKER))
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(others(&upgraded), others(&old));
    // Doing it again changes nothing.
    write(&home, &upgraded);
    assert_eq!(installed(&home, Some(RUNTIME)), upgraded);
}

#[test]
fn uninstall_removes_either_form_and_nothing_else() {
    let home = Home::new();
    let current = with_user_hooks(installed(&home, Some(RUNTIME)));
    let mut cleaned = Vec::new();
    for payload in [in_the_old_form(current.clone()), current] {
        write(&home, &payload);
        let answer = ask(&home, "prepare_uninstall", &Map::new());
        let text = answer["writes"][0]["text"].as_str().unwrap();
        assert!(!text.contains(MARKER) && !text.contains("hol-guard-hook"));
        cleaned.push(serde_json::from_str::<Value>(text).unwrap());
    }
    assert_eq!(cleaned[0], cleaned[1]);
    let groups = cleaned[0]["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0]["hooks"][0]["command"], "sh -c 'exit 0'");
    assert_eq!(groups[1]["hooks"].as_array().unwrap().len(), 1);
    assert_eq!(groups[1]["hooks"][0]["timeout"], 7);
}
