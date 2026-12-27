//! `config_hooks`: Guard's groups go into the config payload, each hook's
//! state follows its handler, and the Guard handlers written are trusted.

use serde_json::{json, Value};

use super::{group, Home};
use crate::harness_adapter::Ctx;

const BRIDGE: [&str; 3] = [
    if cfg!(windows) {
        r"C:\g\hol-guard-runtime"
    } else {
        "/g/hol-guard-runtime"
    },
    "codex-hook-bridge",
    "{}",
];

fn managed(home: &Home) -> String {
    let answer = home.ask(
        "codex",
        "groups",
        json!({"argv": BRIDGE, "long_timeout": 85}),
    );
    answer["groups"].as_str().unwrap().to_owned()
}

fn fields(home: &Home, payload: &Value) -> Value {
    json!({
        "payload": payload.to_string(),
        "tokens": {},
        "owned": "[]",
        "managed": managed(home),
        "config": home.home().join(".codex/config.toml"),
        "cwd": null,
        "guard_home": home.guard(),
        "package_root": crate::test_paths::absolute("/opt/guard/site"),
        "expected": "[]",
        "argv": BRIDGE,
        "legacy_argv": [crate::test_paths::absolute("/py"), "-m", "codex_plugin_scanner.cli"],
        "statuses": [],
        "windows": cfg!(windows),
        "long_paths": {},
    })
}

fn installed(home: &Home, payload: &Value) -> Value {
    let answer = home.ask("codex", "config_hooks", fields(home, payload));
    serde_json::from_str(answer["payload"].as_str().unwrap()).unwrap()
}

#[test]
fn guard_groups_are_written_and_trusted() {
    let home = Home::new();
    let payload = installed(
        &home,
        &json!({"model": "o3", "features": {"codex_hooks": true, "x": 1}}),
    );
    assert_eq!(payload["model"], "o3");
    assert_eq!(payload["features"], json!({"x": 1, "hooks": true}));
    let hooks = payload["hooks"].as_object().unwrap();
    for event in [
        "PreToolUse",
        "PermissionRequest",
        "UserPromptSubmit",
        "PostToolUse",
        "SessionStart",
    ] {
        assert!(hooks[event].is_array(), "{event} missing");
    }
    let state = hooks["state"].as_object().unwrap();
    assert_eq!(state.len(), 5);
    assert!(state.values().all(|entry| entry["trusted_hash"]
        .as_str()
        .is_some_and(|hash| !hash.is_empty())));
}

#[test]
fn a_foreign_hook_keeps_its_state_and_is_not_trusted() {
    let home = Home::new();
    let foreign = format!(
        "{}:stop:0:0",
        home.home().join(".codex/config.toml").display()
    );
    let payload = installed(
        &home,
        &json!({"hooks": {
            "Stop": [group("echo done", 5)],
            "state": {&foreign: {"enabled": false}},
        }}),
    );
    let hooks = payload["hooks"].as_object().unwrap();
    assert_eq!(hooks["Stop"][0]["hooks"][0]["command"], "echo done");
    let state = hooks["state"].as_object().unwrap();
    assert_eq!(state.len(), 6);
    assert_eq!(state[&foreign], json!({"enabled": false}));
    assert_eq!(hooks["PreToolUse"].as_array().unwrap().len(), 1);
}

#[test]
fn a_malformed_request_is_refused() {
    let home = Home::new();
    let mut request = fields(&home, &json!({}));
    request["payload"] = json!("[1]");
    request["harness"] = json!("codex");
    request["op"] = json!("config_hooks");
    request["context"] = home.context(json!({"PATH": ""}));
    let answer = super::super::super::dispatch(&request);
    assert!(answer.map_or(true, |answer| answer.get("payload").is_none()));
}

#[cfg(unix)]
#[test]
fn an_unguarded_install_is_upgraded_in_one_write() {
    let home = Home::new();
    let config = json!({"state_path": home.guard().join("daemon-state.json")}).to_string();
    let argv = ["/g/hol-guard-runtime", "codex-hook-bridge", config.as_str()];
    let answer = home.ask("codex", "groups", json!({"argv": argv, "long_timeout": 85}));
    let managed = answer["groups"].as_str().unwrap().to_owned();
    let new: Value = serde_json::from_str(&managed).unwrap();
    // The earlier form: every event registered Guard's argv alone.
    let plain = &new["PostToolUse"]["hooks"][0]["command"];
    let mut old = new.clone();
    for event in ["PreToolUse", "PermissionRequest"] {
        assert_ne!(&new[event]["hooks"][0]["command"], plain, "{event}");
        old[event]["hooks"][0]["command"] = plain.clone();
    }
    let owned: Vec<Value> = old
        .as_object()
        .unwrap()
        .iter()
        .map(|(event, group)| {
            let matcher = group.get("matcher").cloned();
            let mut owned = json!({"event": event, "group": group, "handler": group["hooks"][0]});
            if let Some(matcher) = matcher {
                owned["group_matcher"] = matcher;
            }
            owned
        })
        .collect();
    let apply = |payload: &Value, managed: &Value, owned: &[Value]| -> Value {
        let mut request = fields(&home, payload);
        request["managed"] = json!(managed.to_string());
        request["owned"] = json!(json!(owned).to_string());
        request["argv"] = json!(argv);
        let answer = home.ask("codex", "config_hooks", request);
        serde_json::from_str(answer["payload"].as_str().unwrap()).unwrap()
    };
    let before = apply(&json!({}), &old, &[]);
    let after = apply(&before, &new, &owned);
    for event in ["PreToolUse", "PermissionRequest"] {
        assert_eq!(after["hooks"][event], json!([new[event]]), "{event}");
    }
    let trusted = |payload: &Value| -> Vec<Value> {
        let state = payload["hooks"]["state"].as_object().unwrap();
        state
            .values()
            .map(|entry| entry["trusted_hash"].clone())
            .collect()
    };
    assert_eq!(trusted(&after).len(), 5);
    assert_ne!(trusted(&after), trusted(&before));
}

/// Windows has no shell guard, so its commands stay what earlier releases
/// registered: Guard's argv alone, for every event.
#[test]
fn windows_registers_the_same_plain_command_for_every_event() {
    let home = Home::new();
    let context = home.context(json!({"PATH": ""}));
    let Ok(mut ctx) = Ctx::parse(Some(&context)) else {
        panic!("context refused");
    };
    ctx.windows = true;
    let argv = [
        r"C:\g\hol-guard-runtime.exe",
        "codex-hook-bridge",
        "eyJhIjoxfQ",
    ];
    let request = json!({"argv": argv, "long_timeout": 85});
    let Ok(answer) = crate::harness_adapter::codex::groups(&ctx, request.as_object().unwrap())
    else {
        panic!("groups refused");
    };
    let groups: Value = serde_json::from_str(answer["groups"].as_str().unwrap()).unwrap();
    let groups = groups.as_object().unwrap();
    assert_eq!(groups.len(), 5);
    for (event, group) in groups {
        assert_eq!(group["hooks"][0]["command"], argv.join(" "), "{event}");
    }
}
