use std::path::Path;

use serde_json::{json, Value};

use super::{with_advice, with_relay_advice, ADVICE};

const REPLY: &str = "Review this step.";

/// A home whose Claude Code setup starts Playwright with `args`.
fn home(args: &[&str]) -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    let mut all = vec!["@playwright/mcp@0.0.86"];
    all.extend(args);
    let setup = json!({"mcpServers": {"playwright": {"command": "npx", "args": all}}});
    std::fs::write(home.path().join(".claude.json"), setup.to_string()).unwrap();
    home
}

fn intent(profile: &str) -> Value {
    json!({"profile_mode": profile, "mcp_tool_name": "browser_navigate"})
}

fn told(home: &Path, intent: &Value) -> bool {
    let work = tempfile::tempdir().unwrap();
    let reply = with_advice(
        REPLY.to_owned(),
        Some(intent),
        "claude-code",
        home,
        work.path(),
    );
    assert!(reply.starts_with(REPLY));
    reply == format!("{REPLY} {ADVICE}")
}

#[test]
fn a_step_in_the_persons_browser_names_the_agents_own() {
    for args in [&["--isolated"][..], &[]] {
        let home = home(args);
        assert!(told(home.path(), &intent("shared")), "{args:?}");
        assert!(told(home.path(), &intent("remote-debugging")), "{args:?}");
    }
}

#[test]
fn nothing_is_said_without_a_browser_of_the_agents_own() {
    for args in [
        &["--extension"][..],
        &["--cdp-endpoint=http://127.0.0.1:9222"],
    ] {
        assert!(!told(home(args).path(), &intent("shared")), "{args:?}");
    }
    let empty = tempfile::tempdir().unwrap();
    assert!(!told(empty.path(), &intent("shared")));
}

#[test]
fn nothing_is_said_in_the_agents_browser_or_once_the_person_opened_theirs() {
    let home = home(&["--isolated"]);
    for profile in ["isolated", "dedicated", "unknown"] {
        assert!(!told(home.path(), &intent(profile)), "{profile}");
    }
    let mut open = intent("shared");
    open["own_browser_gate"] = json!("open");
    assert!(!told(home.path(), &open));
}

#[test]
fn the_relay_reads_the_home_guards_folder_is_in() {
    let home = home(&["--isolated"]);
    let row = json!({"browser_intent": intent("shared")});
    let reply = |folder: &str| {
        with_relay_advice(
            REPLY.to_owned(),
            row.as_object().unwrap(),
            "claude-code",
            &home.path().join(folder),
            home.path(),
        )
    };
    assert_eq!(reply(".hol-guard"), format!("{REPLY} {ADVICE}"));
    assert_eq!(reply("elsewhere"), REPLY);
}
