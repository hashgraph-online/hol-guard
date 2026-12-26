//! Connecting a browser driver to Claude Code, against a stand-in for its `mcp` commands.

use std::collections::HashMap;
use std::fs;

use serde_json::{json, Value};
use tempfile::TempDir;

use super::super::{connect, plan, Environment};
use crate::claude_mcp_commands::{stand_in, stand_in_path};

fn environment(home: &TempDir, path: &str) -> Environment {
    Environment {
        home: home.path().to_path_buf(),
        variables: HashMap::from([("PATH".to_owned(), path.to_owned())]),
        claude_commands: true,
    }
}

fn confirm(home: &TempDir, environment: &Environment) -> Result<Value, super::Failure> {
    let before = plan("playwright", "claude-code", environment)?.before_sha256();
    let guard = home.path().join("guard");
    connect(
        "playwright",
        "claude-code",
        environment,
        &guard,
        before.as_deref(),
        None,
    )
}

#[test]
fn the_confirmed_entry_goes_in_through_claudes_own_command() {
    let home = TempDir::new().expect("home");
    stand_in(home.path());
    let settings = home.path().join(".claude.json");
    let notes = json!({"type": "stdio", "command": "notes-server", "args": []});
    let state = json!({"theme": "dark", "mcpServers": {"notes": notes}});
    fs::write(&settings, state.to_string()).expect("settings");
    let path = stand_in_path(home.path());
    confirm(&home, &environment(&home, &path)).expect("connected");
    let after: Value =
        serde_json::from_slice(&fs::read(&settings).expect("settings")).expect("json");
    assert_eq!(after["mcpServers"]["notes"], notes);
    assert_eq!(after["theme"], "dark");
    assert!(after["mcpServers"]["playwright"]["command"].is_string());
    let calls = fs::read_to_string(home.path().join("calls")).expect("calls");
    assert_eq!(
        calls,
        "mcp add-json --help\nmcp add-json -s user playwright -\n"
    );
}

#[test]
fn without_the_command_nothing_is_written() {
    let home = TempDir::new().expect("home");
    let settings = home.path().join(".claude.json");
    fs::write(&settings, "{}").expect("settings");
    let refused = confirm(&home, &environment(&home, "/nowhere")).expect_err("refused");
    assert_eq!(refused.code, "claude_command_missing");
    assert_eq!(fs::read_to_string(&settings).expect("settings"), "{}");
}
