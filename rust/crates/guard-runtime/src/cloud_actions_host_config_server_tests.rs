use serde_json::{json, Map, Value};

use super::plan_server_text;

fn args() -> Vec<String> {
    vec![
        "-y".to_owned(),
        "@playwright/mcp@latest".to_owned(),
        "--isolated".to_owned(),
    ]
}

fn never(_: &str, _: &Map<String, Value>) -> bool {
    false
}

#[test]
fn a_missing_file_is_created_with_only_the_driver_entry() {
    let plan = plan_server_text("claude-code", None, "playwright", "npx", &args(), &never)
        .expect("supported");
    assert_eq!(plan.action, "create_file");
    let after: Value = serde_json::from_str(plan.after.as_deref().unwrap()).unwrap();
    assert_eq!(
        after,
        json!({"mcpServers": {"playwright": {
            "type": "stdio", "command": "npx", "args": args()
        }}})
    );
}

#[test]
fn json_settings_keep_other_keys_and_layout() {
    let before = "{\n    \"theme\": \"dark\",\n    \"mcpServers\": {\n        \"other\": {\"command\": \"x\"}\n    }\n}\n";
    let plan = plan_server_text("cursor", Some(before), "playwright", "npx", &args(), &never)
        .expect("supported");
    assert_eq!(plan.action, "add");
    let after = plan.after.unwrap();
    assert!(after.starts_with("{\n    \"theme\": \"dark\","), "{after}");
    let value: Value = serde_json::from_str(&after).unwrap();
    assert_eq!(value["mcpServers"]["other"], json!({"command": "x"}));
    assert_eq!(
        value["mcpServers"]["playwright"],
        json!({"command": "npx", "args": args()})
    );
}

#[test]
fn toml_settings_keep_comments() {
    let before = "# my codex settings\nmodel = \"x\"\n\n[mcp_servers.docs]\ncommand = \"docs\"\n";
    let plan = plan_server_text("codex", Some(before), "playwright", "npx", &args(), &never)
        .expect("supported");
    assert_eq!(plan.action, "add");
    let after = plan.after.unwrap();
    assert!(
        after.starts_with("# my codex settings\nmodel = \"x\"\n"),
        "{after}"
    );
    let value: toml::Value = toml::from_str(&after).unwrap();
    assert_eq!(
        value["mcp_servers"]["playwright"]["command"].as_str(),
        Some("npx")
    );
    assert_eq!(
        value["mcp_servers"]["docs"]["command"].as_str(),
        Some("docs")
    );
}

#[test]
fn an_entry_that_already_runs_the_driver_is_left_alone() {
    let before = r#"{"mcpServers": {"browser": {"command": "npx", "args": ["@playwright/mcp"]}}}"#;
    let launches = |name: &str, _: &Map<String, Value>| name == "browser";
    let plan = plan_server_text(
        "claude-code",
        Some(before),
        "playwright",
        "npx",
        &args(),
        &launches,
    )
    .expect("supported");
    assert_eq!(plan.action, "already_connected");
    assert_eq!(plan.connected_as, vec!["browser".to_owned()]);
    assert!(plan.after.is_none());
}

#[test]
fn a_different_entry_under_the_same_name_is_a_conflict() {
    let before = r#"{"mcpServers": {"playwright": {"command": "something-else"}}}"#;
    let plan = plan_server_text(
        "claude-code",
        Some(before),
        "playwright",
        "npx",
        &args(),
        &never,
    )
    .expect("supported");
    assert_eq!(plan.action, "conflict");
    assert!(plan.after.is_none());
}

#[test]
fn unreadable_settings_offer_nothing() {
    for (tool, before) in [("claude-code", "{not json"), ("codex", "= broken")] {
        let plan = plan_server_text(tool, Some(before), "playwright", "npx", &args(), &never)
            .expect("supported");
        assert_eq!(plan.action, "unreadable", "{tool}");
        assert!(plan.after.is_none());
    }
    assert!(plan_server_text("other", None, "playwright", "npx", &args(), &never).is_none());
}
