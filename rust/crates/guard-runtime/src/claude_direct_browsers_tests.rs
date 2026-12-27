use std::fs;

use serde_json::json;

use super::*;

fn direct(name: &str, place: Place) -> Direct {
    Direct {
        name: name.to_owned(),
        place,
    }
}

#[test]
fn servers_outside_the_user_scope_are_named_with_their_place() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    let write = |path: &str, value: &Value| {
        let path = home.join(path);
        fs::create_dir_all(path.parent().expect("parent")).expect("folder");
        fs::write(path, value.to_string()).expect("file");
    };
    let driver = json!({"command": "npx", "args": ["-y", "@playwright/mcp@1.2.3"]});
    let plugin = home.join("plugin-cache/shop-tools");
    write(
        ".claude.json",
        &json!({
            "mcpServers": {"mine": driver},
            "projects": {"/work/kettle-shop": {"mcpServers": {
                "folder-browser": driver,
                "notes": {"command": "notes-server"},
            }}},
        }),
    );
    write(
        "work/.mcp.json",
        &json!({"mcpServers": {"team-browser": driver}}),
    );
    write(
        "plugin-cache/shop-tools/.mcp.json",
        &json!({"shop-browser": driver}),
    );
    write(
        ".claude/plugins/installed_plugins.json",
        &json!({"version": 2, "plugins": {"shop-tools@market": [{"installPath": plugin}]}}),
    );
    let found = outside(home, None, Some(&home.join("work/app")));
    assert_eq!(
        found,
        [
            direct("folder-browser", Place::Folder),
            direct("shop-browser", Place::Plugin),
            direct("team-browser", Place::Project),
        ]
    );
    assert_eq!(
        named(&found[1..]),
        "shop-browser (a plugin), team-browser (a project's .mcp.json)"
    );
}

#[test]
fn a_launch_through_the_relay_is_not_direct() {
    let entry = json!({"command": "/opt/guard/runtime", "args": [
        "mcp-relay", "/opt/python", "-m", "codex_plugin_scanner.cli", "guard", PROXY,
        "--", "npx", "@playwright/mcp@1.2.3",
    ]});
    let entry = entry.as_object().expect("entry");
    assert!(relayed(entry));
    assert!(!starts_browser(entry));
}

#[test]
fn a_project_claude_code_knows_is_read_without_a_current_folder() {
    let home = tempfile::tempdir().expect("home");
    let project = home.path().join("work/kettle-shop");
    fs::create_dir_all(&project).expect("folder");
    let name = project.to_str().expect("a plain path");
    let state = json!({"projects": {name: {}, "relative": {}}});
    fs::write(home.path().join(".claude.json"), state.to_string()).expect("state");
    let driver = json!({"command": "npx", "args": ["-y", "@playwright/mcp@1.2.3"]});
    let servers = json!({"mcpServers": {"team-browser": driver}});
    fs::write(project.join(".mcp.json"), servers.to_string()).expect("servers");
    assert_eq!(
        outside(home.path(), None, None),
        [direct("team-browser", Place::Project)]
    );
}
