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
fn workflows_can_go_while_sub_agents_stay() {
    let home = guarded(json!({"permissions": {"deny": ["WebFetch"]}}));
    let answer = switch(&home, "enable", json!({"workflows": false}));
    assert_eq!(answer["state"]["subagents"], true, "{answer}");
    assert_eq!(answer["state"]["workflows"], false, "{answer}");
    assert!(answer["text"]
        .as_str()
        .unwrap()
        .contains("Sub-agents stay on. Workflows are off"));
    assert_eq!(
        saved(&home)["permissions"]["deny"],
        json!(["WebFetch", "Workflow"])
    );
    // Without sub-agents there are no workflows either, whatever the other option says.
    let both = json!({"subagents": false, "workflows": true});
    let answer = switch(&home, "enable", both);
    assert_eq!(answer["state"]["workflows"], false, "{answer}");
    switch(&home, "disable", json!({}));
    assert_eq!(saved(&home)["permissions"]["deny"], json!(["WebFetch"]));
}

#[test]
fn a_sub_agent_rule_of_the_user_shows() {
    let home = guarded(json!({"permissions": {"deny": ["Agent"]}}));
    switch(&home, "enable", json!({"workflows": false}));
    let answer = switch(&home, "enable", json!({}));
    assert_eq!(answer["state"]["subagents"], false, "{answer}");
    assert_eq!(answer["state"]["workflows"], true, "{answer}");
    assert!(answer["text"]
        .as_str()
        .unwrap()
        .contains("cannot use its Agent tool. Workflows stay on."));
    assert_eq!(saved(&home)["permissions"]["deny"], json!(["Agent"]));
}

#[test]
fn a_rule_with_a_wildcard_counts_in_the_lean_status() {
    for (rule, subagents, workflows) in [
        ("Work*", true, false),
        ("*flow", true, false),
        ("W*k*w", true, false),
        ("*", false, false),
        ("Agent*", false, true),
        ("Agent(Explore)", true, true),
        ("Agent(*)x", true, true),
        ("Work*s", true, true),
        ("mcp__*", true, true),
    ] {
        let home = guarded(json!({"permissions": {"deny": [rule]}}));
        let state = switch(&home, "enable", json!({}))["state"].clone();
        assert_eq!(state["subagents"], subagents, "{rule}");
        assert_eq!(state["workflows"], workflows, "{rule}");
        // Guard adds and takes back only its own exact names.
        switch(&home, "enable", json!({"workflows": false}));
        switch(&home, "disable", json!({}));
        assert_eq!(saved(&home)["permissions"]["deny"], json!([rule]));
    }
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
    let answer = switch(&home, "disable", json!({}));
    assert!(answer["text"].as_str().unwrap().contains("took back"));
    let left = saved(&home);
    assert_eq!(left["autoCompactWindow"], 150_000);
    assert_eq!(left.get("env"), None);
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

#[test]
fn a_record_of_another_home_is_kept_and_blocks_a_second_switch() {
    let (home, other) = (guarded(json!({})), guarded(json!({})));
    switch(&other, "enable", json!({}));
    fs::create_dir_all(home.guard()).unwrap();
    fs::copy(other.guard().join(RECORD), home.guard().join(RECORD)).unwrap();
    let before = fs::read(settings(&home)).unwrap();
    let answer = switch(&home, "enable", json!({}));
    assert_eq!(answer["code"], "claude_lean_on_in_other_home", "{answer}");
    assert_eq!(fs::read(settings(&home)).unwrap(), before);
    let answer = ask(&home, "prepare_uninstall", &Map::new());
    assert_eq!(answer["deletes"], json!([]));
    // A limit changed there leaves Guard's other settings, and their record.
    let mut left = saved(&other);
    left["autoCompactWindow"] = json!(150_000);
    fs::write(settings(&other), left.to_string()).unwrap();
    let answer = switch(&home, "enable", json!({}));
    assert_eq!(answer["code"], "claude_lean_on_in_other_home", "{answer}");
    // Once it is off there, its record no longer counts.
    fs::write(settings(&other), "{}\n").unwrap();
    assert_eq!(switch(&home, "enable", json!({}))["state"]["state"], "on");
}

#[test]
fn empty_sections_of_the_users_stay() {
    for extra in [
        json!({"env": {}, "permissions": {"deny": []}}),
        json!({"permissions": {}}),
    ] {
        let home = guarded(extra);
        let before = fs::read_to_string(settings(&home)).unwrap();
        switch(&home, "enable", json!({"subagents": false}));
        switch(&home, "enable", json!({"subagents": false}));
        switch(&home, "disable", json!({}));
        let after = fs::read_to_string(settings(&home)).unwrap();
        assert_eq!(after, before);
    }
}

#[test]
fn sub_agents_the_user_denied_are_reported_as_off() {
    let home = guarded(json!({"permissions": {"deny": ["Agent", "Workflow"]}}));
    let answer = switch(&home, "enable", json!({}));
    assert_eq!(answer["state"]["subagents"], false, "{answer}");
    switch(&home, "disable", json!({}));
    assert_eq!(
        saved(&home)["permissions"]["deny"],
        json!(["Agent", "Workflow"])
    );
}

#[test]
fn a_malformed_request_changes_nothing() {
    let home = guarded(json!({}));
    let before = fs::read(settings(&home)).unwrap();
    let guard = home.guard();
    for name in ["text", "workflows"] {
        let mut args = json!({"action": "enable", "home_dir": home.home()});
        args[name] = "yes".into();
        assert!(claude_lean::dispatch(args.as_object().unwrap(), guard.to_str().unwrap()).is_err());
    }
    assert_eq!(fs::read(settings(&home)).unwrap(), before);
}

#[test]
fn the_hook_that_runs_after_a_summary_must_be_there() {
    let home = guarded(json!({"disableAllHooks": true}));
    let code = |home: &Home| switch(home, "enable", json!({}))["code"].clone();
    assert_eq!(code(&home), "claude_guard_not_installed");
    let home = guarded(json!({}));
    let mut changed = saved(&home);
    changed["hooks"]
        .as_object_mut()
        .unwrap()
        .remove("SessionStart");
    fs::write(settings(&home), changed.to_string()).unwrap();
    assert_eq!(code(&home), "claude_guard_not_installed");
}

#[test]
fn a_limit_of_the_users_counts_before_the_size_of_their_sessions() {
    let home = guarded(json!({"autoCompactWindow": 120_000}));
    let project = home.home().join(".claude/projects/p");
    fs::create_dir_all(&project).unwrap();
    let row = json!({"type": "assistant", "message": {"usage": {"input_tokens": 95_000}}});
    fs::write(project.join("s.jsonl"), format!("{row}\n")).unwrap();
    let answer = switch(&home, "enable", json!({}));
    assert_eq!(answer["state"]["state"], "yours", "{answer}");
    let home = guarded(json!({}));
    let project = home.home().join(".claude/projects/p");
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("s.jsonl"), format!("{row}\n")).unwrap();
    let answer = switch(&home, "enable", json!({}));
    assert_eq!(answer["code"], "claude_sessions_too_large", "{answer}");
}

#[test]
fn a_change_that_stops_halfway_can_still_be_taken_back() {
    let home = guarded(json!({}));
    let before = fs::read(settings(&home)).unwrap();
    switch(&home, "enable", json!({}));
    let record = fs::read(home.guard().join(RECORD)).unwrap();
    // `off` cleans the settings while the record still stands.
    let guard = home.guard();
    let order = claude_lean::off_order(&home.home(), guard.to_str().unwrap());
    let names: Vec<_> = order.iter().map(|path| path.as_str().unwrap()).collect();
    assert!(names[0].ends_with("settings.json"), "{names:?}");
    assert!(names[1].ends_with(RECORD), "{names:?}");
    switch(&home, "disable", json!({}));
    fs::write(guard.join(RECORD), record).unwrap();
    assert_eq!(switch(&home, "status", json!({}))["state"]["state"], "off");
    assert_eq!(switch(&home, "disable", json!({}))["ok"], true);
    assert_eq!(fs::read(settings(&home)).unwrap(), before);
}

#[test]
fn settings_do_not_come_back_without_their_record() {
    use crate::transition_files::faults::{left, plan, When};

    let home = guarded(json!({}));
    let before = fs::read(settings(&home)).unwrap();
    switch(&home, "enable", json!({}));
    let on = fs::read(settings(&home)).unwrap();
    // The record is emptied, that write reports a failure, and it cannot be
    // put back either.
    plan(RECORD, &[When::After, When::Before]);
    let answer = switch(&home, "disable", json!({}));
    assert_eq!(
        (left(), answer["ok"].as_bool()),
        (0, Some(false)),
        "{answer}"
    );
    assert_eq!(fs::read(settings(&home)).unwrap(), before);
    assert_eq!(switch(&home, "status", json!({}))["state"]["state"], "off");
    // Nor while it is unknown what the record holds.
    switch(&home, "enable", json!({}));
    let record = fs::read(home.guard().join(RECORD)).unwrap();
    plan(RECORD, &[When::Changed]);
    let answer = switch(&home, "disable", json!({}));
    assert_eq!((left(), answer["ok"].as_bool()), (0, Some(false)));
    assert_eq!(fs::read(settings(&home)).unwrap(), before);
    // When the record can be put back, so are the settings.
    fs::write(home.guard().join(RECORD), record).unwrap();
    fs::write(settings(&home), &on).unwrap();
    plan(RECORD, &[When::After]);
    let answer = switch(&home, "disable", json!({}));
    assert_eq!(
        (left(), answer["ok"].as_bool()),
        (0, Some(false)),
        "{answer}"
    );
    assert_eq!(fs::read(settings(&home)).unwrap(), on);
    assert_eq!(switch(&home, "status", json!({}))["state"]["state"], "on");
    assert_eq!(switch(&home, "disable", json!({}))["ok"], true);
    assert_eq!(fs::read(settings(&home)).unwrap(), before);
}

#[test]
fn a_change_by_another_writer_leaves_no_settings_or_record_behind() {
    use crate::transition_files::faults::{left, plan, When};

    let home = guarded(json!({}));
    let before = fs::read(settings(&home)).unwrap();
    let record = home.guard().join(RECORD);
    switch(&home, "enable", json!({}));
    // The record changes after off took the settings back.
    plan(RECORD, &[When::BeforeCompareChanged]);
    let answer = switch(&home, "disable", json!({}));
    assert_eq!(
        (left(), answer["ok"].as_bool()),
        (0, Some(false)),
        "{answer}"
    );
    assert_eq!(fs::read(settings(&home)).unwrap(), before);
    assert_eq!(fs::read(&record).unwrap(), b"changed");
    // The settings change after on wrote the record.
    fs::remove_file(&record).unwrap();
    plan("settings.json", &[When::BeforeCompareChanged]);
    let answer = switch(&home, "enable", json!({}));
    assert_eq!(
        (left(), answer["ok"].as_bool()),
        (0, Some(false)),
        "{answer}"
    );
    assert_eq!(fs::read(settings(&home)).unwrap(), b"changed");
    assert!(!record.exists());
}

#[cfg(unix)]
#[test]
fn a_record_with_only_a_new_mode_still_covers_the_settings() {
    use crate::transition_files::faults::{left, plan, When};

    let home = guarded(json!({}));
    let record = home.guard().join(RECORD);
    switch(&home, "enable", json!({}));
    let (on, claim) = (
        fs::read(settings(&home)).unwrap(),
        fs::read(&record).unwrap(),
    );
    plan(RECORD, &[When::BeforeCompareMode]);
    let answer = switch(&home, "disable", json!({}));
    assert_eq!(
        (left(), answer["ok"].as_bool()),
        (0, Some(false)),
        "{answer}"
    );
    assert_eq!(fs::read(settings(&home)).unwrap(), on);
    assert_eq!(fs::read(&record).unwrap(), claim);
}

#[test]
fn a_new_limit_replaces_the_old_one() {
    let home = guarded(json!({"env": {}}));
    let before = fs::read(settings(&home)).unwrap();
    switch(&home, "enable", json!({"subagents": false}));
    let answer = switch(&home, "enable", json!({"limit": 60_000}));
    assert_eq!(answer["state"]["limit"], 60_000, "{answer}");
    assert_eq!(answer["state"]["subagents"], true);
    assert_eq!(saved(&home)["autoCompactWindow"], 120_000);
    switch(&home, "disable", json!({}));
    assert_eq!(fs::read(settings(&home)).unwrap(), before);
}

#[test]
fn uninstall_keeps_the_record_of_settings_it_cannot_read() {
    let home = guarded(json!({}));
    switch(&home, "enable", json!({}));
    let on = fs::read(settings(&home)).unwrap();
    fs::write(settings(&home), "{ \"env\": ").unwrap();
    let answer = ask(&home, "prepare_uninstall", &Map::new());
    assert_eq!(answer["deletes"], json!([]));
    fs::write(settings(&home), on).unwrap();
    assert_eq!(switch(&home, "disable", json!({}))["state"]["state"], "off");
    assert_eq!(saved(&home).get("autoCompactWindow"), None);
}
