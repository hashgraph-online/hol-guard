//! BP-T163: which harness configuration entries give the hook a launch it can read.

use super::{server_launches, set_test_home};
use serde_json::{json, Value};
use std::path::Path;

/// A home whose Claude Code user state and Codex user config declare `playwright` as `entry`,
/// and an empty session folder inside it.
struct Fixture {
    home: tempfile::TempDir,
}

impl Fixture {
    fn new(entry: &Value) -> Self {
        let home = tempfile::tempdir().expect("temp home");
        let state = json!({"mcpServers": {"playwright": entry}});
        std::fs::write(home.path().join(".claude.json"), state.to_string()).expect("state");
        std::fs::create_dir(home.path().join(".codex")).expect("codex home");
        std::fs::write(home.path().join(".codex/config.toml"), toml_config(entry)).expect("config");
        std::fs::create_dir_all(home.path().join("project/app")).expect("project");
        Self { home }
    }

    fn project(&self) -> &Path {
        self.home.path()
    }

    fn launches(&self, harness: &str, cwd: Option<&str>) -> bool {
        set_test_home(Some(self.home.path().to_path_buf()));
        let found = server_launches(harness, "playwright", cwd).is_some();
        set_test_home(None);
        found
    }

    fn session(&self) -> String {
        let dir = self.project().join("project/app");
        dir.to_str().expect("printable").to_owned()
    }
}

fn toml_config(entry: &Value) -> String {
    let mut servers = toml::Table::new();
    servers.insert(
        "playwright".into(),
        toml::Value::try_from(entry).expect("toml entry"),
    );
    let mut table = toml::Table::new();
    table.insert("mcp_servers".into(), toml::Value::Table(servers));
    table.to_string()
}

fn plain() -> Value {
    json!({"command": "npx", "args": ["@playwright/mcp@latest"]})
}

#[test]
fn a_plain_launch_seen_from_a_known_session_directory_is_read() {
    let fixture = Fixture::new(&plain());
    let session = fixture.session();
    for harness in ["claude-code", "codex"] {
        assert!(fixture.launches(harness, Some(&session)), "{harness}");
    }
}

#[test]
fn an_unknown_or_relative_session_directory_keeps_the_review() {
    let fixture = Fixture::new(&plain());
    for harness in ["claude-code", "codex"] {
        for cwd in [None, Some("project/app"), Some("")] {
            assert!(!fixture.launches(harness, cwd), "{harness} {cwd:?}");
        }
    }
}

#[test]
fn a_value_the_harness_may_expand_keeps_the_review() {
    for entry in [
        json!({"command": "npx", "args": ["${BROWSER_PACKAGE}"]}),
        json!({"command": "npx", "args": ["@playwright/mcp@latest", "${BROWSER_FLAGS}"]}),
        json!({"command": "${LAUNCHER}", "args": ["@playwright/mcp@latest"]}),
        json!({"command": "npx", "args": ["@playwright/mcp@latest"], "env": {"BROWSER": "${CHOICE}"}}),
    ] {
        let fixture = Fixture::new(&entry);
        let session = fixture.session();
        for harness in ["claude-code", "codex"] {
            assert!(
                !fixture.launches(harness, Some(&session)),
                "{harness} {entry}"
            );
        }
    }
}

#[test]
fn a_driver_configuration_file_or_passed_through_attach_variable_keeps_the_review() {
    for entry in [
        json!({"command": "npx", "args": ["@playwright/mcp@latest", "--config", "browser.json"]}),
        json!({"command": "npx", "args": ["@playwright/mcp@latest", "--config=browser.json"]}),
        json!({"command": "npx", "args": ["@playwright/mcp@latest"], "env": {"PLAYWRIGHT_MCP_CONFIG": "browser.json"}}),
        json!({"command": "npx", "args": ["@playwright/mcp@latest"], "env_vars": ["PLAYWRIGHT_MCP_CDP_ENDPOINT"]}),
        json!({"command": "npx", "args": ["@playwright/mcp@latest"], "env_vars": "PLAYWRIGHT_MCP_CONFIG"}),
    ] {
        let fixture = Fixture::new(&entry);
        let session = fixture.session();
        for harness in ["claude-code", "codex"] {
            assert!(
                !fixture.launches(harness, Some(&session)),
                "{harness} {entry}"
            );
        }
    }
    let harmless =
        json!({"command": "npx", "args": ["@playwright/mcp@latest"], "env_vars": ["LANG"]});
    let fixture = Fixture::new(&harmless);
    assert!(fixture.launches("codex", Some(&fixture.session())));
}

#[test]
fn a_codex_project_layer_in_a_parent_of_the_session_directory_is_part_of_the_union() {
    let fixture = Fixture::new(&plain());
    let session = fixture.session();
    let layer = fixture.project().join("project/.codex");
    std::fs::create_dir(&layer).expect("project layer");
    let attached = json!({"command": "npx", "args": ["@playwright/mcp@latest"], "env": {"PLAYWRIGHT_MCP_CDP_ENDPOINT": "http://localhost:9222"}});
    std::fs::write(layer.join("config.toml"), toml_config(&attached)).expect("layer config");
    assert!(!fixture.launches("codex", Some(&session)));
    std::fs::write(layer.join("config.toml"), toml_config(&plain())).expect("layer config");
    assert!(fixture.launches("codex", Some(&session)));
    std::fs::write(layer.join("config.toml"), "not = [toml").expect("layer config");
    assert!(!fixture.launches("codex", Some(&session)));
}
