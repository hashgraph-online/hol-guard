//! `hol-guard context lean --app claude-code`, against real files.

use std::fs;

use serde_json::{json, Map, Value};

use super::{ask, installed, settings, Home, RUNTIME};
use crate::harness_adapter::claude_lean;

const RECORD: &str = "claude-lean-sessions.json";

/// A home with Guard's hooks and `extra` in its settings.
fn guarded(extra: Value) -> Home {
    let home = Home::new();
    let mut payload = installed(&home, Some(RUNTIME));
    for (key, value) in extra.as_object().unwrap() {
        payload[key] = value.clone();
    }
    fs::create_dir_all(settings(&home).parent().unwrap()).unwrap();
    let text = serde_json::to_string_pretty(&payload).unwrap() + "\n";
    fs::write(settings(&home), text).unwrap();
    home
}

fn switch(home: &Home, action: &str, extra: Value) -> Value {
    let mut args = json!({"action": action, "home_dir": home.home(), "text": true});
    for (key, value) in extra.as_object().unwrap() {
        args[key] = value.clone();
    }
    let guard = home.guard();
    claude_lean::dispatch(args.as_object().unwrap(), guard.to_str().unwrap()).unwrap()
}

fn saved(home: &Home) -> Value {
    serde_json::from_slice(&fs::read(settings(home)).unwrap()).unwrap()
}

#[test]
fn on_writes_the_limit_and_off_restores_the_file() {
    let home = guarded(json!({"env": {"EDITOR_THEME": "dark"}, "model": "haiku"}));
    let before = fs::read_to_string(settings(&home)).unwrap();
    assert_eq!(switch(&home, "status", json!({}))["state"]["state"], "off");

    let answer = switch(&home, "enable", json!({}));
    assert_eq!(answer["ok"], true, "{answer}");
    assert_eq!(answer["state"]["state"], "on");
    assert_eq!(answer["state"]["limit"], 48_000);
    assert_eq!(answer["state"]["subagents"], true);
    let on = saved(&home);
    assert_eq!(on["autoCompactWindow"], 100_000);
    assert_eq!(on["env"]["CLAUDE_AUTOCOMPACT_PCT_OVERRIDE"], "60");
    assert_eq!(on["env"]["EDITOR_THEME"], "dark");
    assert_eq!(on.get("permissions"), None);
    assert!(claude_lean::is_on(&home.guard(), &settings(&home)));

    let answer = switch(&home, "disable", json!({}));
    assert_eq!(answer["state"]["state"], "off", "{answer}");
    assert_eq!(fs::read_to_string(settings(&home)).unwrap(), before);
    assert!(!claude_lean::is_on(&home.guard(), &settings(&home)));
}

#[test]
fn only_the_sub_agent_rules_guard_added_are_taken_back() {
    let home = guarded(json!({"permissions": {"deny": ["Agent", "WebFetch"]}}));
    let answer = switch(&home, "enable", json!({"subagents": false}));
    assert_eq!(answer["state"]["subagents"], false, "{answer}");
    assert!(answer["text"]
        .as_str()
        .unwrap()
        .contains("Sub-agents are off"));
    assert_eq!(
        saved(&home)["permissions"]["deny"],
        json!(["Agent", "WebFetch", "Workflow"])
    );
    // `on` states the whole wish: without the option the tools come back.
    switch(&home, "enable", json!({"limit": 90_000}));
    let on = saved(&home);
    assert_eq!(on["permissions"]["deny"], json!(["Agent", "WebFetch"]));
    assert_eq!(on["autoCompactWindow"], 170_000);
    switch(&home, "disable", json!({}));
    assert_eq!(
        saved(&home)["permissions"]["deny"],
        json!(["Agent", "WebFetch"])
    );
}

#[test]
fn a_limit_the_user_set_stays() {
    for extra in [
        json!({"autoCompactWindow": 120_000}),
        json!({"env": {"CLAUDE_AUTOCOMPACT_PCT_OVERRIDE": "80"}}),
    ] {
        let home = guarded(extra);
        let before = fs::read(settings(&home)).unwrap();
        for action in ["enable", "disable"] {
            let answer = switch(&home, action, json!({"subagents": false}));
            assert_eq!(answer["state"]["state"], "yours", "{answer}");
        }
        assert_eq!(fs::read(settings(&home)).unwrap(), before);
        assert!(!home.guard().join(RECORD).exists());
    }
}

#[test]
fn a_value_changed_after_guard_wrote_it_is_the_users() {
    let home = guarded(json!({}));
    switch(&home, "enable", json!({}));
    let mut changed = saved(&home);
    changed["autoCompactWindow"] = json!(150_000);
    fs::write(settings(&home), changed.to_string()).unwrap();
    assert_eq!(
        switch(&home, "status", json!({}))["state"]["state"],
        "yours"
    );
    switch(&home, "disable", json!({}));
    assert_eq!(saved(&home)["autoCompactWindow"], 150_000);
}

#[test]
fn nothing_is_written_where_the_switch_cannot_work() {
    let bare = Home::new();
    let code = |home: &Home, extra| switch(home, "enable", extra)["code"].clone();
    assert_eq!(code(&bare, json!({})), "claude_guard_not_installed");
    fs::create_dir_all(settings(&bare).parent().unwrap()).unwrap();
    fs::write(settings(&bare), "{}\n").unwrap();
    assert_eq!(code(&bare, json!({})), "claude_guard_not_installed");
    assert_eq!(fs::read(settings(&bare)).unwrap(), b"{}\n");

    let home = guarded(json!({}));
    let before = fs::read(settings(&home)).unwrap();
    assert_eq!(
        code(&home, json!({"claude_home": home.root.join("other")})),
        "claude_config_elsewhere"
    );
    assert_eq!(
        code(&home, json!({"limit": 20_000})),
        "claude_lean_limit_invalid"
    );
    assert_eq!(fs::read(settings(&home)).unwrap(), before);
    fs::write(settings(&home), "[]").unwrap();
    assert_eq!(code(&home, json!({})), "claude_settings_unreadable");
}

#[test]
fn uninstalling_guard_takes_the_switch_with_it() {
    let home = guarded(json!({}));
    switch(&home, "enable", json!({"subagents": false}));
    let answer = ask(&home, "prepare_uninstall", &Map::new());
    let text = answer["writes"][0]["text"].as_str().unwrap();
    let cleaned: Value = serde_json::from_str(text).unwrap();
    for key in ["autoCompactWindow", "env", "permissions"] {
        assert_eq!(cleaned.get(key), None, "{cleaned}");
    }
    assert_eq!(answer["deletes"], json!([home.guard().join(RECORD)]));
}
