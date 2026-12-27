use std::collections::HashMap;
use std::fs;

use serde_json::{json, Value};

use crate::browser_driver_connect::{connect, plan, Environment};

/// A Guard home with a store, as a machine Guard has run on has.
fn with_store(home: &std::path::Path) -> std::path::PathBuf {
    let guard_home = home.join("guard");
    fs::create_dir_all(&guard_home).unwrap();
    let store = rusqlite::Connection::open(guard_home.join("guard.db")).unwrap();
    store
        .execute_batch(
            "CREATE TABLE sync_state (state_key TEXT PRIMARY KEY, payload_json TEXT NOT NULL, \
             updated_at TEXT NOT NULL);",
        )
        .unwrap();
    guard_home
}

fn lines(answer: &Value, home: &std::path::Path) -> Vec<String> {
    let home = home.display().to_string();
    answer["wrote"]["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| line.as_str().unwrap().replace(&home, "<home>"))
        .collect()
}

#[test]
fn connect_lists_what_it_wrote_and_where_without_other_entries() {
    let home = tempfile::tempdir().unwrap();
    let environment = Environment {
        home: home.path().to_path_buf(),
        variables: HashMap::new(),
        claude_commands: false,
    };
    let guard_home = with_store(home.path());
    // Another server whose settings must not be repeated.
    let settings = json!({"mcpServers": {"notes": {
        "command": "notes-server",
        "env": {"NOTES_SETTING": "synthetic-setting-value"}
    }}});
    let file = home.path().join(".claude.json");
    fs::write(&file, settings.to_string()).unwrap();
    let before = plan("playwright", "claude-code", &environment)
        .unwrap()
        .before_sha256();
    let answer = connect(
        "playwright",
        "claude-code",
        &environment,
        &guard_home,
        before.as_deref(),
        None,
    )
    .unwrap();
    let backups = std::path::Path::new("<home>")
        .join("guard")
        .join("browser")
        .join("connect-backups")
        .join("claude-code");
    let settings_file = std::path::Path::new("<home>").join(".claude.json");
    assert_eq!(
        lines(&answer, home.path()),
        vec![
            format!(
                "Added the playwright server in {}: npx -y @playwright/mcp@0.0.86 --isolated",
                settings_file.display()
            ),
            format!(
                "Kept the earlier Claude Code settings in {}",
                backups.display()
            ),
            "Recorded @playwright/mcp@0.0.86 in Guard's package records, so Claude Code starts \
             it without a review"
                .to_owned(),
        ]
    );
    let changes = answer["wrote"]["changes"].as_array().unwrap();
    assert_eq!(changes[0]["change"], "added");
    assert_eq!(changes[0]["server_name"], "playwright");
    assert_eq!(changes[1]["change"], "backup");
    assert_eq!(changes[2]["change"], "recorded");
    let text = answer["wrote"].to_string();
    assert!(!text.contains("synthetic-setting-value"), "{text}");
    assert!(!text.contains("NOTES_SETTING"), "{text}");
    // Connecting again changes nothing and says so.
    let before = plan("playwright", "claude-code", &environment)
        .unwrap()
        .before_sha256();
    let again = connect(
        "playwright",
        "claude-code",
        &environment,
        &guard_home,
        before.as_deref(),
        None,
    )
    .unwrap();
    assert_eq!(lines(&again, home.path()), vec!["Nothing was written."]);
}

#[test]
fn a_new_settings_file_is_reported_as_created() {
    let home = tempfile::tempdir().unwrap();
    let environment = Environment {
        home: home.path().to_path_buf(),
        variables: HashMap::new(),
        claude_commands: false,
    };
    let guard_home = home.path().join("guard");
    let answer = connect(
        "playwright",
        "cursor",
        &environment,
        &guard_home,
        None,
        None,
    )
    .unwrap();
    let file = std::path::Path::new("<home>")
        .join(".cursor")
        .join("mcp.json");
    assert_eq!(
        lines(&answer, home.path()),
        vec![format!(
            "Created {} with the playwright server: npx -y @playwright/mcp@0.0.86 --isolated",
            file.display()
        )]
    );
}
