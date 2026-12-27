//! The relay route of Claude Code, against a stand-in for its `mcp` commands.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use serde_json::{json, Value};
use tempfile::TempDir;

use super::super::proxy_launch::RELAY_FEATURE;
use super::*;

struct Rig {
    dir: TempDir,
    features: Vec<&'static str>,
}

impl Rig {
    fn new(servers: Value) -> Self {
        let dir = TempDir::new().expect("folder");
        let rig = Self {
            dir,
            features: vec![RELAY_FEATURE],
        };
        commands::stand_in(rig.dir.path());
        let state = json!({"numStartups": 7, "mcpServers": servers, "theme": "dark"});
        fs::write(rig.path(".claude.json"), state.to_string()).expect("state");
        rig
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn ctx(&self) -> Ctx {
        let path = commands::stand_in_path(self.dir.path());
        Ctx::parse(Some(&json!({
            "home": self.dir.path(),
            "workspace": null,
            "guard_home": self.path("guard"),
            "home_override_explicit": false,
            "cwd": self.dir.path(),
            "user_home": self.dir.path(),
            "env": {"PATH": path},
            "caller": {
                "executable": "/venv/bin/python",
                "executable_resolved": "/venv/bin/python3.12",
                "frozen": false,
                "launcher": "/venv/bin/python",
                "package_root": "/site",
                "version": "1.0.0",
                "native_runtime": {
                    "path": "/opt/guard/hol-guard-runtime",
                    "size": 0,
                    "sha256": "0".repeat(64),
                    "features": self.features,
                },
            },
        })))
        .expect("context")
    }

    fn state(&self) -> Value {
        serde_json::from_str(&fs::read_to_string(self.path(".claude.json")).expect("state"))
            .expect("json")
    }

    fn calls(&self) -> usize {
        fs::read_to_string(self.path("calls")).map_or(0, |calls| calls.lines().count())
    }
}

fn browser() -> Value {
    json!({
        "type": "stdio",
        "command": "npx",
        "args": ["-y", "@playwright/mcp@1.2.3"],
        "env": {"KETTLE_MODE": "quiet"},
        "timeout": 9000,
    })
}

fn servers_in_use() -> Value {
    json!({
        "notes": {"type": "stdio", "command": "notes-server", "args": ["--all"], "env": {}},
        "playwright": browser(),
        "tickets": {"type": "http", "url": "https://tickets.example/mcp"},
    })
}

#[test]
fn install_update_and_uninstall_touch_only_the_browser_server() {
    let rig = Rig::new(servers_in_use());
    let before = rig.state();
    let notes = route(&rig.ctx());
    assert!(notes[0].contains("playwright"), "{notes:?}");
    let connected = rig.state();
    let entry = &connected["mcpServers"]["playwright"];
    assert_eq!(entry["args"][0], "mcp-relay");
    assert_eq!(entry["timeout"], 9000);
    assert_eq!(entry["env"]["KETTLE_MODE"], "quiet");
    for name in ["notes", "tickets"] {
        assert_eq!(connected["mcpServers"][name], before["mcpServers"][name]);
    }

    let calls = rig.calls();
    assert!(route(&rig.ctx()).is_empty());
    assert_eq!(rig.calls(), calls, "a second install changes nothing");

    assert!(restore(&rig.ctx()).is_empty());
    assert_eq!(rig.state(), before);
}

#[test]
fn a_refused_entry_puts_the_original_back() {
    let rig = Rig::new(servers_in_use());
    let before = rig.state();
    fs::write(rig.path("refuse-relay"), "").expect("switch");
    let notes = route(&rig.ctx());
    assert!(notes[0].contains("settings are as they were"), "{notes:?}");
    assert_eq!(rig.state(), before);
}

fn servers_without_variables() -> Value {
    let mut servers = servers_in_use();
    for server in servers.as_object_mut().expect("servers").values_mut() {
        server["env"] = json!({});
    }
    servers
}

#[test]
fn an_older_claude_code_takes_the_entry_as_an_argument() {
    let rig = Rig::new(servers_without_variables());
    let before = rig.state();
    fs::write(rig.path("old-claude"), "").expect("switch");
    route(&rig.ctx());
    assert_ne!(rig.state(), before);
    assert!(restore(&rig.ctx()).is_empty());
    assert_eq!(rig.state(), before);
}

#[test]
fn an_older_claude_code_that_refuses_the_entry_keeps_the_original() {
    let rig = Rig::new(servers_without_variables());
    let before = rig.state();
    for switch in ["old-claude", "refuse-relay"] {
        fs::write(rig.path(switch), "").expect("switch");
    }
    let notes = route(&rig.ctx());
    assert!(notes[0].contains("settings are as they were"), "{notes:?}");
    assert_eq!(rig.state(), before);
}

#[test]
fn an_older_claude_code_never_gets_variables_on_its_command_line() {
    let mut servers = servers_in_use();
    for server in servers.as_object_mut().expect("servers").values_mut() {
        server["env"] = json!({ "SHOP_REGION": "north" });
    }
    let rig = Rig::new(servers);
    let before = rig.state();
    fs::write(rig.path("old-claude"), "").expect("switch");
    let notes = route(&rig.ctx());
    assert!(notes[0].contains("Update Claude Code"), "{notes:?}");
    assert_eq!(rig.state(), before);
    let calls = fs::read_to_string(rig.path("calls")).expect("calls");
    assert!(
        calls.lines().all(|call| call.ends_with("--help")),
        "{calls}"
    );
}

#[test]
fn a_guard_without_the_native_relay_changes_nothing() {
    let mut rig = Rig::new(servers_in_use());
    rig.features.clear();
    let before = rig.state();
    let notes = route(&rig.ctx());
    assert!(notes[0].contains("hol-guard update"), "{notes:?}");
    assert_eq!((rig.state(), rig.calls()), (before, 0));
}

#[test]
fn a_lost_backup_is_rebuilt_from_the_relay_launch() {
    let rig = Rig::new(servers_in_use());
    let before = rig.state();
    route(&rig.ctx());
    fs::remove_file(backup_path(&rig.ctx(), "playwright")).expect("backup");
    assert!(restore(&rig.ctx()).is_empty());
    assert_eq!(rig.state(), before);
}

#[test]
fn the_original_is_kept_private_and_a_name_cannot_be_an_option() {
    let rig = Rig::new(servers_in_use());
    route(&rig.ctx());
    let kept = fs::metadata(backup_path(&rig.ctx(), "playwright")).expect("backup");
    assert_eq!(kept.permissions().mode() & 0o777, 0o600);
    for name in ["--scope", "../notes", "two words", ""] {
        assert!(!plain_name(name), "{name}");
    }
}

#[test]
fn notes_join_the_manifests_own() {
    let joined = with_notes(r#"{"notes": ["one"]}"#.into(), vec!["two".into()]).expect("notes");
    let joined: Value = serde_json::from_str(&joined).expect("json");
    assert_eq!(joined["notes"], json!(["one", "two"]));
}

#[test]
fn what_the_person_changed_since_survives_an_update_and_an_uninstall() {
    let rig = Rig::new(servers_in_use());
    route(&rig.ctx());
    let mut state = rig.state();
    let entry = &mut state["mcpServers"]["playwright"];
    entry["timeout"] = json!(20_000);
    let env = entry["env"].as_object_mut().expect("env");
    env.remove("KETTLE_MODE");
    env.insert("LAMP_MODE".into(), json!("dim"));
    fs::write(rig.path(".claude.json"), state.to_string()).expect("state");

    route(&rig.ctx());
    let env = rig.state()["mcpServers"]["playwright"]["env"].clone();
    assert_eq!(env.get("KETTLE_MODE"), None);
    assert_eq!(env["LAMP_MODE"], "dim");

    assert!(restore(&rig.ctx()).is_empty());
    let mut original = browser();
    original["timeout"] = json!(20_000);
    original["env"] = json!({"LAMP_MODE": "dim"});
    assert_eq!(rig.state()["mcpServers"]["playwright"], original);
}

#[test]
fn a_name_the_commands_refuse_leaves_no_backup() {
    let rig = Rig::new(json!({"../notes": browser()}));
    let notes = route(&rig.ctx());
    assert!(notes[0].contains("do not accept its name"), "{notes:?}");
    assert!(!rig.path("guard").join("managed").exists());
    assert_eq!(rig.calls(), 0);
}

#[test]
fn two_settings_files_keep_their_own_originals() {
    let one = Rig::new(servers_in_use());
    let two = Rig::new(servers_in_use());
    let mut shared = two.ctx();
    shared.guard_home = one.ctx().guard_home;
    assert_ne!(
        backup_path(&one.ctx(), "playwright"),
        backup_path(&shared, "playwright")
    );
    route(&one.ctx());
    assert!(saved(&one.ctx(), "playwright").is_some());
    // A backup that names another settings file is not this one's.
    fs::copy(
        backup_path(&one.ctx(), "playwright"),
        backup_path(&shared, "playwright"),
    )
    .unwrap();
    assert!(saved(&shared, "playwright").is_none());
}

#[test]
fn a_removal_that_worked_and_said_it_failed_is_undone() {
    let rig = Rig::new(servers_in_use());
    let before = rig.state();
    fs::write(rig.path("fail-remove"), "").expect("switch");
    let notes = route(&rig.ctx());
    assert!(notes[0].contains("remove` did not finish"), "{notes:?}");
    assert_eq!(rig.state(), before);
}

#[test]
fn an_entry_edited_in_the_meantime_is_left_alone() {
    let rig = Rig::new(servers_in_use());
    let ctx = rig.ctx();
    let (name, read) = servers(&ctx).remove(1);
    let mut state = rig.state();
    state["mcpServers"]["playwright"]["args"] = json!(["-y", "@playwright/mcp@1.2.4"]);
    fs::write(rig.path(".claude.json"), state.to_string()).expect("state");
    assert!(connect(&ctx, &name, &read).is_err());
    assert_eq!(rig.state(), state);
}
