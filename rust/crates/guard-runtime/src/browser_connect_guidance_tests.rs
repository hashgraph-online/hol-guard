use std::collections::HashMap;
use std::fs;

use super::{answered_lately, asks_for_browser, note_for, LATELY_SECONDS};
use crate::browser_driver_connect::Environment;

fn environment(home: &std::path::Path) -> Environment {
    Environment {
        home: home.to_path_buf(),
        variables: HashMap::new(),
        claude_commands: false,
    }
}

fn link(driver: &crate::browser_driver_connect::Driver) -> Option<String> {
    Some(format!(
        "http://guard.example/extensions/browser/connect/{}",
        driver.id
    ))
}

#[test]
fn browser_work_is_recognised() {
    for prompt in [
        "Use Playwright to check the signup form",
        "open the docs site in the browser and take a screenshot",
        "can you drive chrome devtools for this?",
        "Test the checkout flow in a browser",
        "Can you set up browser tools?",
        "connect a browser for this agent",
        "Open example.com in a browser and check the header",
        "Please open the dashboard in the browser! Then log in as admin.",
        "Clicking through the settings page in the browser is slow",
        "open the _browser_ and take a screenshot",
        "--open the browser-- and log in",
        "Use Playwright with a headless browser to take a screenshot",
        "Run the command below. Then open the page in a browser and click Save.",
        "Connect a browser driver for headless testing",
        "Set up the browser extension so headless runs can click through the app",
        "There is no browser driver installed, so install one for headless testing",
    ] {
        assert!(asks_for_browser(prompt), "{prompt}");
    }
    for prompt in [
        "fix the failing unit test",
        "rename the browser module",
        "what does the browserslist field do",
        "fix(path): collapse leading slashes\n\nThe trimmed remainder `//evil.example` is \
         read by browsers as a protocol-relative URL. This enabled an open redirect. \
         Add a test for it.",
        "Match the browser's URL parsing; the unit test covers it",
        "Update the openssl pin and the browsers field in package.json",
        "check the browser-note unit test result, then open a PR for it",
        "run the browser_connect tests and open the log",
        "Take a screenshot of the local preview page with a headless browser on a \
         throwaway profile. Run the listed bash command exactly once.",
        "Take a screenshot with a headless browser without a driver",
        "Check network connectivity, then screenshot the page in a headless browser",
        "Install the headless browser and take a screenshot of the page",
    ] {
        assert!(!asks_for_browser(prompt), "{prompt}");
    }
}

#[test]
fn an_unconnected_tool_gets_the_connect_links_not_manual_steps() {
    let home = tempfile::tempdir().unwrap();
    let text = note_for("claude-code", &environment(home.path()), &link).unwrap();
    assert!(text.contains("no browser driver is connected to Claude Code"));
    assert!(text.contains("do not tell the user to edit MCP settings by hand"));
    assert!(text.contains(
        "- Playwright MCP: http://guard.example/extensions/browser/connect/browser.playwright-mcp"
    ));
    assert!(text.contains("- Chrome DevTools MCP: http://guard.example/"));
    assert!(text.contains("Recommend Playwright MCP"));
    assert!(text.contains("Restart Claude Code"));
    assert!(text.contains("If you already have browser tools, use them"));
}

#[test]
fn without_a_running_guard_the_agent_is_pointed_at_the_cli() {
    let home = tempfile::tempdir().unwrap();
    let text = note_for("codex", &environment(home.path()), &|_| None).unwrap();
    assert!(text.contains("run `hol-guard browser connect playwright --harness codex`"));
}

#[test]
fn a_connected_driver_needs_no_note() {
    let home = tempfile::tempdir().unwrap();
    fs::create_dir_all(home.path().join(".cursor")).unwrap();
    fs::write(
        home.path().join(".cursor/mcp.json"),
        r#"{"mcpServers":{"web":{"command":"npx","args":["@playwright/mcp"]}}}"#,
    )
    .unwrap();
    assert!(note_for("cursor", &environment(home.path()), &link).is_none());
}

#[test]
fn an_entry_of_the_persons_own_under_the_drivers_name_needs_no_note() {
    let home = tempfile::tempdir().unwrap();
    fs::write(
        home.path().join(".claude.json"),
        r#"{"mcpServers":{"playwright":{"command":"my-browser","args":[]}}}"#,
    )
    .unwrap();
    assert!(note_for("claude-code", &environment(home.path()), &link).is_none());
}

#[test]
fn a_driver_entry_that_is_switched_off_still_gets_the_other_drivers_link() {
    for entry in [
        r#"{"command":"npx","args":["@playwright/mcp"],"disabled":true}"#,
        r#"{"command":"my-browser","args":[],"disabled":true}"#,
    ] {
        let home = tempfile::tempdir().unwrap();
        fs::create_dir_all(home.path().join(".cursor")).unwrap();
        fs::write(
            home.path().join(".cursor/mcp.json"),
            format!(r#"{{"mcpServers":{{"playwright":{entry}}}}}"#),
        )
        .unwrap();
        let text = note_for("cursor", &environment(home.path()), &link).unwrap();
        assert!(text.contains("Chrome DevTools"), "{entry}");
    }
}

#[test]
fn a_browser_guard_answered_lately_counts_as_there() {
    let home = tempfile::tempdir().unwrap();
    assert!(!answered_lately(home.path(), "claude-code", 1_000_000));
    let store = home.path().join(crate::local_store_read::STORE_FILE_NAME);
    rusqlite::Connection::open(store)
        .unwrap()
        .execute_batch(
            "create table browser_route_answers (harness text, driver text, lane text, \
             session_key text, answered integer, held integer, made_safe integer, \
             last_unix integer, version text);
             insert into browser_route_answers values \
             ('claude-code', 'browser.claude-browser-pane', 'hook', 's', 1, 0, 0, 1000000, '1');",
        )
        .unwrap();
    let lately = |harness, now| answered_lately(home.path(), harness, now);
    assert!(lately("claude-code", 1_000_000 + LATELY_SECONDS - 1));
    assert!(!lately("claude-code", 1_000_000 + LATELY_SECONDS));
    assert!(!lately("codex", 1_000_001));
}

#[test]
fn other_tools_get_no_note() {
    let home = tempfile::tempdir().unwrap();
    assert!(note_for("gemini", &environment(home.path()), &link).is_none());
}
