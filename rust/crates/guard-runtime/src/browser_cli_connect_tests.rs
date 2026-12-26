//! What `browser connect` prints for a settings file that already starts the
//! driver.

use std::fs;

use crate::browser_connect_cli::render;
use crate::browser_driver_connect::{driver, plan, plan_pinned, Environment};
use crate::browser_driver_pin::Pin;

const LINK: &str = "http://127.0.0.1:4455/browser/connect";

fn hand_pin() -> Pin {
    let mut pin = Pin::shipped(driver("playwright").unwrap());
    pin.version = "99.0.0".to_owned();
    pin
}

#[test]
fn a_re_pin_shows_the_change_and_its_link() {
    let home = tempfile::tempdir().unwrap();
    let environment = Environment {
        home: home.path().to_path_buf(),
        variables: std::collections::HashMap::new(),
        claude_commands: false,
    };
    let first = plan("playwright", "claude-code", &environment).unwrap();
    let path = home.path().join(".claude.json");
    let mut settings: serde_json::Value =
        serde_json::from_str(&first.server.after.unwrap()).unwrap();
    settings["mcpServers"]["other"] =
        serde_json::json!({"command": "npx", "args": ["@playwright/mcp"]});
    fs::write(&path, settings.to_string()).unwrap();
    let repin = plan_pinned("playwright", "claude-code", &environment, Some(hand_pin())).unwrap();
    assert_eq!(repin.server.action, "repin");
    let text = render(&repin, Some(LINK), None);
    assert!(text.contains("to version 99.0.0"), "{text}");
    assert!(text.contains("@playwright/mcp@99.0.0"), "{text}");
    assert!(text.contains(LINK), "{text}");
    assert!(text.contains("Guard does not change other"), "{text}");
    assert!(!text.contains("cannot add"), "{text}");
}

#[test]
fn recording_a_hand_pinned_version_names_that_version() {
    let home = tempfile::tempdir().unwrap();
    let environment = Environment {
        home: home.path().to_path_buf(),
        variables: std::collections::HashMap::new(),
        claude_commands: false,
    };
    fs::write(
        home.path().join(".claude.json"),
        r#"{"mcpServers": {"pw": {"command": "npx", "args": ["@playwright/mcp@99.0.0"]}}}"#,
    )
    .unwrap();
    let held = plan_pinned("playwright", "claude-code", &environment, Some(hand_pin())).unwrap();
    assert!(held.records_only(home.path()));
    let text = render(&held, Some(LINK), None);
    assert!(text.contains("has not recorded version 99.0.0"), "{text}");
}

#[test]
fn recording_beside_a_floating_entry_keeps_the_link_and_the_warning() {
    let home = tempfile::tempdir().unwrap();
    let environment = Environment {
        home: home.path().to_path_buf(),
        variables: std::collections::HashMap::new(),
        claude_commands: false,
    };
    fs::write(
        home.path().join(".claude.json"),
        r#"{"mcpServers": {
            "pw": {"command": "npx", "args": ["@playwright/mcp@99.0.0"]},
            "other": {"command": "npx", "args": ["@playwright/mcp@latest"]}
        }}"#,
    )
    .unwrap();
    let held = plan_pinned("playwright", "claude-code", &environment, Some(hand_pin())).unwrap();
    assert!(held.records_only(home.path()));
    let text = render(&held, Some(LINK), None);
    assert!(text.contains("has not recorded version 99.0.0"), "{text}");
    assert!(text.contains(LINK), "{text}");
    assert!(text.contains("Guard does not change other"), "{text}");
}
