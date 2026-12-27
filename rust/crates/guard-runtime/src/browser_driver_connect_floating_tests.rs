//! BPN-T018: pinning the floating entry the person wrote, in one confirmation.

use std::fs;

use serde_json::{json, Value};

use super::{confirmed, with_store, Rig};
use crate::browser_driver_connect_routes::{CONNECTIONS, CONNECT_PREVIEW};

const VERSION: &str = "0.0.86";

fn target(harness: &str) -> Value {
    json!({"driver": "playwright", "harness": harness, "version": VERSION})
}

fn preview(rig: &mut Rig, body: &Value) -> Value {
    let (status, answer) = rig.call(CONNECT_PREVIEW, body);
    assert_eq!(status, 200, "{answer}");
    answer
}

fn digest(text: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(text.as_bytes()))
}

fn write(rig: &Rig, servers: &Value) {
    let text = json!({ "mcpServers": servers }).to_string();
    fs::write(rig.home.path().join(".claude.json"), text).unwrap();
}

#[test]
fn one_confirmation_pins_the_entry_and_records_the_version() {
    let mut rig = Rig::new();
    with_store(&rig);
    let entry = json!({
        "command": "npx",
        "args": ["-y", "@playwright/mcp@latest", "--viewport-size=1280,720"],
        "env": {"NOTE": "mine-alone"},
    });
    write(&rig, &json!({ "web": entry }));
    let path = rig.home.path().join(".claude.json");
    let before = fs::read_to_string(&path).unwrap();

    // Without a version nothing changes, and the offer names the entry.
    let offered = preview(
        &mut rig,
        &json!({"driver": "playwright", "harness": "claude-code"}),
    );
    assert_eq!(offered["action"], "already_connected");
    assert_eq!(
        offered["pin_offer"],
        json!({
            "entry": "web",
            "from": "@playwright/mcp@latest",
            "version": VERSION,
            "entry_sha256": digest(&entry.to_string()),
            "launch_sha256": digest("npx -y @playwright/mcp@latest --viewport-size=1280,720"),
        })
    );
    assert_eq!(offered["challenge"], Value::Null);
    assert!(offered["pin_note"]
        .as_str()
        .unwrap()
        .contains("--pin 0.0.86"));

    let shown = preview(&mut rig, &target("claude-code"));
    assert_eq!(shown["action"], "repin");
    assert_eq!(shown["server_name"], "web");
    assert_eq!(
        shown["pinned_entry"]["entry_sha256"],
        offered["pin_offer"]["entry_sha256"]
    );
    assert_eq!(shown["floating_entries"], json!([]));
    assert_eq!(shown["pin_offer"], Value::Null);
    assert_eq!(shown["isolated_profile"], false);
    // The person's own settings are never repeated.
    assert!(!shown.to_string().contains("mine-alone"));
    assert!(!shown.to_string().contains("viewport"));

    confirmed(&mut rig, &target("claude-code"));
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        before.replace("@playwright/mcp@latest", "@playwright/mcp@0.0.86")
    );
    let again = preview(&mut rig, &target("claude-code"));
    assert_eq!(again["action"], "already_connected");
    assert_eq!(again["records_only"], false, "the version was recorded");
    assert_eq!(again["challenge"], Value::Null);
}

#[test]
fn codex_settings_keep_their_comments() {
    let mut rig = Rig::new();
    with_store(&rig);
    let path = rig.home.path().join(".codex/config.toml");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let text =
        "# my tools\n[mcp_servers.web]\ncommand = \"npx\"\nargs = [\"@playwright/mcp\"] # newest\n";
    fs::write(&path, text).unwrap();
    confirmed(&mut rig, &target("codex"));
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        text.replace("@playwright/mcp", "@playwright/mcp@0.0.86")
    );
}

#[test]
fn one_entry_changes_and_the_others_are_named() {
    let mut rig = Rig::new();
    with_store(&rig);
    write(
        &rig,
        &json!({
            "a": {"command": "npx", "args": ["@playwright/mcp@latest"]},
            "b": {"command": "npx", "args": ["@playwright/mcp@latest"]},
        }),
    );
    let shown = preview(&mut rig, &target("claude-code"));
    assert_eq!(shown["server_name"], "a");
    assert_eq!(shown["floating_entries"], json!(["b"]));
}

#[test]
fn entries_guard_cannot_change_alone_are_not_offered() {
    for entry in [
        // The package comes from an address.
        json!({"command": "npx", "args": ["@playwright/mcp@https://registry.example.test/a.tgz"]}),
        // An exact version is the person's choice.
        json!({"command": "npx", "args": ["@playwright/mcp@0.0.40"]}),
        // The entry is turned off.
        json!({"command": "npx", "args": ["@playwright/mcp@latest"], "disabled": true}),
    ] {
        let mut rig = Rig::new();
        with_store(&rig);
        write(&rig, &json!({ "web": entry }));
        let shown = preview(&mut rig, &target("claude-code"));
        assert_eq!(shown["pinned_entry"], Value::Null, "{entry}");
        assert_eq!(shown["pin_offer"], Value::Null, "{entry}");
    }
}

#[test]
fn the_connections_list_names_the_entry_to_pin() {
    let mut rig = Rig::new();
    write(
        &rig,
        &json!({"web": {"command": "npx", "args": ["@playwright/mcp@latest"]}}),
    );
    let (status, answer) = rig.call(CONNECTIONS, &json!({}));
    assert_eq!(status, 200, "{answer}");
    let offers: Vec<&Value> = answer["connections"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["pin_offer"].is_object())
        .collect();
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0]["harness"], "claude-code");
    assert_eq!(offers[0]["pin_offer"]["entry"], "web");
}

#[test]
fn the_command_line_names_one_command_and_then_the_one_change() {
    use crate::browser_connect_cli::render;
    use crate::browser_driver_connect::{plan, plan_pinned, Pinned};
    use crate::browser_driver_pin::Pin;

    let rig = Rig::new();
    write(
        &rig,
        &json!({"web": {"command": "npx", "args": ["@playwright/mcp@latest", "--port=9000"]}}),
    );
    let floating = plan("playwright", "claude-code", &rig.environment).unwrap();
    let text = render(&floating, None, None);
    let command = "hol-guard browser connect playwright --harness claude-code --pin 0.0.86";
    assert!(text.contains(command), "{text}");
    assert_eq!(floating.pin_command().as_deref(), Some(command));

    let pin = Some(Pin::shipped(floating.driver));
    let pinned = plan_pinned("playwright", "claude-code", &rig.environment, pin).unwrap();
    let words = pinned.pinned_entry.as_ref().map(Pinned::words).unwrap();
    assert_eq!(
        words,
        "@playwright/mcp@latest becomes @playwright/mcp@0.0.86"
    );
    let text = render(&pinned, None, None);
    assert!(text.contains("Server web"), "{text}");
    assert!(text.contains(&words), "{text}");
    assert!(!text.contains("--port"), "{text}");
}

#[test]
fn a_start_two_entries_share_names_neither() {
    let mut rig = Rig::new();
    let entry = |port: &str| json!({"command": "npx", "args": ["@playwright/mcp@latest", port]});
    let body = json!({"driver": "playwright", "harness": "claude-code"});
    for (other, named) in [("--port=9000", false), ("--port=9001", true)] {
        write(
            &rig,
            &json!({"web": entry("--port=9000"), "again": entry(other)}),
        );
        let offer = preview(&mut rig, &body)["pin_offer"].clone();
        assert!(offer["entry"].is_string(), "{offer}");
        assert_eq!(offer["launch_sha256"].is_string(), named, "{offer}");
    }
}

#[test]
fn an_older_pin_in_guards_own_entry_leaves_the_floating_one_alone() {
    let mut rig = Rig::new();
    let own = crate::browser_driver_connect::driver("playwright").unwrap();
    write(
        &rig,
        &json!({
            (own.server): {"type": "stdio", "command": "npx", "args": own.args_for("0.0.80")},
            "web": {"command": "npx", "args": ["@playwright/mcp@latest"]},
        }),
    );
    let shown = preview(
        &mut rig,
        &json!({"driver": "playwright", "harness": "claude-code"}),
    );
    assert_eq!(shown["pin_offer"], Value::Null, "{shown}");
}
