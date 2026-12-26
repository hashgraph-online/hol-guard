use super::plan_server_word;

const FROM: &str = "@playwright/mcp@latest";
const TO: &str = "@playwright/mcp@1.2.3";

#[test]
fn only_the_package_word_of_the_named_entry_changes() {
    // The same word appears earlier in the file and in another entry.
    let json = r#"{
  "history": ["npx @playwright/mcp@latest", "@playwright/mcp@latest"],
  "mcpServers": {
    "other": {"command": "npx", "args": ["@playwright/mcp@latest"]},
    "web":   {"command": "npx", "args": ["-y", "@playwright/mcp@latest", "--headless"], "env": {"A": "1"}}
  }
}"#;
    let after = plan_server_word("claude-code", json, "web", FROM, TO).unwrap();
    let expected = json.replace(
        r#""@playwright/mcp@latest", "--headless""#,
        r#""@playwright/mcp@1.2.3", "--headless""#,
    );
    assert_eq!(after, expected);

    let toml = "# mine\n[mcp_servers.web]\ncommand = 'npx' # keep\nargs = ['-y', '@playwright/mcp@latest']\n\n[mcp_servers.web.env]\nA = \"1\"\n";
    let after = plan_server_word("codex", toml, "web", FROM, TO).unwrap();
    assert_eq!(after, toml.replace(FROM, TO));
}

#[test]
fn a_package_option_keeps_its_name() {
    let json = r#"{"mcpServers": {"web": {"command": "npx", "args": ["--package=@playwright/mcp", "playwright-mcp"]}}}"#;
    let after = plan_server_word("cursor", json, "web", "@playwright/mcp", TO).unwrap();
    assert!(after.contains(r#""--package=@playwright/mcp@1.2.3", "playwright-mcp""#));
}

#[test]
fn text_guard_cannot_change_alone_is_left() {
    for json in [
        // The word is written with an escape, so it is not in the text.
        r#"{"mcpServers": {"web": {"command": "npx", "args": ["@playwright\/mcp@latest"]}}}"#,
        // Two arguments hold it.
        r#"{"mcpServers": {"web": {"command": "npx", "args": ["-p", "@playwright/mcp@latest", "@playwright/mcp@latest"]}}}"#,
        // Another entry holds it.
        r#"{"mcpServers": {"web": {"command": "npx", "args": ["other"]}, "b": {"args": ["@playwright/mcp@latest"]}}}"#,
        r#"{"mcpServers": {"web": {"command": "npx", "args": ["@playwright/mcp@latest"]}"#,
        r#"{"mcpServers": {}}"#,
    ] {
        assert_eq!(plan_server_word("claude-code", json, "web", FROM, TO), None);
    }
}
