use std::fs;

use serde_json::{json, Value};
use tempfile::TempDir;

use super::*;

fn homes(root: &TempDir) -> Homes {
    let home_dir = root.path().join("home");
    fs::create_dir_all(home_dir.join(".codex")).unwrap();
    fs::write(home_dir.join(".codex/config.toml"), "model = \"x\"\n").unwrap();
    Homes {
        guard_home: root.path().join("guard"),
        home_dir,
        codex_home: None,
    }
}

fn config_text(homes: &Homes) -> String {
    fs::read_to_string(homes.home_dir.join(".codex/config.toml")).unwrap()
}

#[test]
fn lean_mode_writes_the_size_under_the_install_lock_and_takes_it_back() {
    let root = TempDir::new().unwrap();
    let homes = homes(&root);
    assert_eq!(status(Switch::Lean, &homes).unwrap()["state"], "off");
    let on = change(Switch::Lean, &homes, "enable", Some(&json!(120_000))).unwrap();
    assert_eq!(on["state"], "on", "{on}");
    assert!(config_text(&homes).contains("model_auto_compact_token_limit = 120000"));
    assert!(config_text(&homes).contains("model = \"x\""));
    let off = change(Switch::Lean, &homes, "disable", None).unwrap();
    assert_eq!(off["state"], "off", "{off}");
    // The page offers this size again without asking for the state.
    assert_eq!(off["suggested_limit"], 60_000, "{off}");
    assert!(!config_text(&homes).contains("model_auto_compact_token_limit"));
    // The lock was given back: a second change does not wait for it.
    change(Switch::Lean, &homes, "enable", Some(&json!(50_000))).unwrap();
}

#[test]
fn a_size_guard_refuses_changes_nothing() {
    let root = TempDir::new().unwrap();
    let homes = homes(&root);
    for (limit, code) in [
        (None, "codex_lean_limit_required"),
        (Some(json!(10)), "codex_lean_limit_invalid"),
        (Some(json!("big")), "codex_lean_limit_invalid"),
    ] {
        assert_eq!(
            change(Switch::Lean, &homes, "enable", limit.as_ref()),
            Err(code.to_owned())
        );
    }
    assert_eq!(config_text(&homes), "model = \"x\"\n");
}

#[test]
fn short_replies_turn_on_and_off() {
    let root = TempDir::new().unwrap();
    let homes = homes(&root);
    let on = change(Switch::ShortReplies, &homes, "enable", None).unwrap();
    assert_eq!(on["state"], "on", "{on}");
    assert!(config_text(&homes).contains("developer_instructions"));
    let off = change(Switch::ShortReplies, &homes, "disable", None).unwrap();
    assert_eq!(off["state"], "off", "{off}");
    assert!(!config_text(&homes).contains("developer_instructions"));
    assert_eq!(
        status(Switch::ShortReplies, &homes).unwrap()["state"],
        "off"
    );
    // A user's "off" holds when the settings save asks for the default again.
    let ensured = change(Switch::ShortReplies, &homes, "ensure", None).unwrap();
    assert_eq!(ensured["state"], "off", "{ensured}");
    let fresh = TempDir::new().unwrap();
    let fresh = self::homes(&fresh);
    let ensured = change(Switch::ShortReplies, &fresh, "ensure", None).unwrap();
    assert_eq!(ensured["state"], "on", "{ensured}");
}

#[test]
fn the_cli_op_answers_the_state_and_the_text() {
    let root = TempDir::new().unwrap();
    let homes = homes(&root);
    let guard_home = homes.guard_home.to_string_lossy().into_owned();
    let ask = |args: Value| dispatch(&args, &guard_home).unwrap();
    let home_dir = homes.home_dir.to_string_lossy().into_owned();
    let on = ask(json!({
        "switch": "lean", "action": "enable", "home_dir": home_dir,
        "limit": 100_000, "text": true,
    }));
    assert_eq!(on["ok"], true, "{on}");
    assert_eq!(
        on["text"],
        "Guard set Codex to sum up older turns once a session passes 100,000 tokens.\n\
Every request sends the whole chat again, so long chats cost less this way. \
After a summary Codex knows older turns only from that summary.\n\
Remove it with: hol-guard context lean off\n"
    );
    let refused = ask(json!({
        "switch": "lean", "action": "enable", "home_dir": home_dir,
        "limit": 5, "text": true,
    }));
    assert_eq!(refused["ok"], false);
    assert_eq!(refused["code"], "codex_lean_limit_invalid");
    assert!(config_text(&homes).contains("model_auto_compact_token_limit = 100000"));
    for bad in [
        json!({"switch": "lean", "action": "ensure", "home_dir": home_dir}),
        json!({"switch": "other", "action": "status", "home_dir": home_dir}),
        json!({"switch": "lean", "action": "status", "home_dir": "relative"}),
    ] {
        assert!(dispatch(&bad, &guard_home).is_err(), "{bad}");
    }
}

#[test]
fn lean_on_without_a_size_takes_the_tested_one() {
    for limit in [json!({}), json!({"limit": null})] {
        let root = TempDir::new().unwrap();
        let homes = homes(&root);
        let guard_home = homes.guard_home.to_string_lossy().into_owned();
        let mut args = json!({
            "switch": "lean", "action": "enable", "text": true,
            "home_dir": homes.home_dir.to_string_lossy(),
        });
        args.as_object_mut()
            .unwrap()
            .extend(limit.as_object().unwrap().clone());
        let on = dispatch(&args, &guard_home).unwrap();
        assert_eq!(on["state"]["limit"], 60_000, "{on}");
        assert!(on["text"]
            .as_str()
            .unwrap()
            .contains("passes 60,000 tokens"));
        assert!(config_text(&homes).contains("model_auto_compact_token_limit = 60000"));
    }
}

/// Chats that go on with much text after a summary need a bigger size, or
/// Codex would sum up again after a few requests.
#[test]
fn lean_on_without_a_size_leaves_room_above_the_users_own_chats() {
    let root = TempDir::new().unwrap();
    let homes = homes(&root);
    let sessions = homes.home_dir.join(".codex/sessions/2026/12/01");
    fs::create_dir_all(&sessions).unwrap();
    let request = |tokens: u64| {
        let usage = json!({"input_tokens": tokens, "output_tokens": 5});
        json!({"type": "token_usage_record", "payload": {"usage": usage}})
    };
    let chat = [
        request(20_000),
        request(150_000),
        json!({"type": "compacted", "payload": {}}),
        request(84_120),
        request(90_000),
    ];
    let lines: Vec<String> = chat.iter().map(|line| format!("{line}\n")).collect();
    fs::write(sessions.join("rollout-one.jsonl"), lines.concat()).unwrap();
    let ask = |action: &str| {
        let args = json!({
            "switch": "lean", "action": action, "text": true,
            "home_dir": homes.home_dir.to_string_lossy(),
        });
        dispatch(&args, &homes.guard_home.to_string_lossy()).unwrap()
    };
    let off = ask("status");
    assert_eq!(off["state"]["suggested_limit"], 130_000, "{off}");
    let text = off["text"].as_str().unwrap();
    assert!(text.contains("To sum up at 130,000 tokens"), "{text}");
    let on = ask("enable");
    assert_eq!(on["state"]["limit"], 130_000, "{on}");
    let text = on["text"].as_str().unwrap();
    assert!(text.contains("passes 130,000 tokens"), "{text}");
    assert!(text.contains("up to 84,120 tokens"), "{text}");
    assert!(config_text(&homes).contains("model_auto_compact_token_limit = 130000"));
    let off = ask("disable");
    assert_eq!(off["state"]["suggested_limit"], 130_000, "{off}");
    let text = off["text"].as_str().unwrap();
    assert!(text.contains("To sum up at 130,000 tokens"), "{text}");
    assert!(!config_text(&homes).contains("model_auto_compact_token_limit"));
}

#[test]
fn lean_on_without_a_size_leaves_a_users_own_limit() {
    let root = TempDir::new().unwrap();
    let homes = homes(&root);
    let own = "model_auto_compact_token_limit = 200000\n";
    fs::write(homes.home_dir.join(".codex/config.toml"), own).unwrap();
    let args = json!({
        "switch": "lean", "action": "enable",
        "home_dir": homes.home_dir.to_string_lossy(),
    });
    let kept = dispatch(&args, &homes.guard_home.to_string_lossy()).unwrap();
    assert_eq!(kept["state"]["state"], "yours", "{kept}");
    assert_eq!(config_text(&homes), own);
}

#[test]
fn a_small_size_says_the_bill_may_not_drop() {
    let text = |limit: u64| render_lean(&json!({"state": "on", "limit": limit}), None);
    assert!(text(30_000).contains("the bill may not drop"));
    assert!(!text(45_000).contains("the bill may not drop"));
    for limit in [30_000, 45_000, 60_000] {
        let shown = text(limit);
        assert!(shown.contains("long chats cost less"), "{shown}");
        assert!(shown.contains("only from that summary"), "{shown}");
    }
}

#[test]
fn a_users_own_limit_is_named_and_left_alone() {
    let state = json!({"state": "yours", "limit": 64000});
    assert_eq!(
        render_lean(&state, None),
        "Your Codex config already sets model_auto_compact_token_limit = 64000. Guard left it as it is.\n"
    );
    assert!(render_lean(&json!({"state": "off"}), None).starts_with("Off. Codex sums up"));
    assert_eq!(
        render_lean_failure(BUSY),
        "Guard could not change the Codex config (codex_config_busy). Nothing was changed."
    );
}
