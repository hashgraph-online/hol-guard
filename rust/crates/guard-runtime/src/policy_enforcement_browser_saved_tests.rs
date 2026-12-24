//! BPN-T089: a block the user saved in Guard is read before a browser call runs with no card.

use super::*;
use guard_command::browser_guard_origin::scope_call_guard_home;
use rusqlite::Connection;
use serde_json::json;
use std::path::Path;

const PANE: &str = "mcp__Claude_Browser__navigate";
const URL: &str = "https://shop.example.test/cart";

fn store(home: &Path) -> Connection {
    let connection = Connection::open(home.join(STORE_FILE_NAME)).expect("store");
    connection
        .execute_batch(
            "create table policy_decisions (harness text not null, scope text not null, \
             artifact_id text, artifact_hash text, action text not null, expires_at text)",
        )
        .expect("schema");
    connection
}

/// Whether the call to `tool` keeps its review with `row` saved: harness, scope, artifact id,
/// artifact hash, action and expiry.
type Row<'a> = (
    &'a str,
    &'a str,
    Option<&'a str>,
    Option<&'a str>,
    &'a str,
    Option<&'a str>,
);

fn held(tool: &str, exact: bool, row: Option<Row<'_>>) -> bool {
    let home = tempfile::tempdir().expect("guard home");
    let connection = store(home.path());
    if let Some((harness, scope, id, hash, action, expires)) = row {
        connection
            .execute(
                "insert into policy_decisions values (?1, ?2, ?3, ?4, ?5, ?6)",
                params![harness, scope, id, hash, action, expires],
            )
            .expect("row");
    }
    ask(home.path(), tool, exact)
}

fn ask(home: &Path, tool: &str, exact: bool) -> bool {
    let _home = scope_call_guard_home(home.to_str());
    let payload = json!({
        "hook_event_name": "PreToolUse",
        "session_id": "saved-block",
        "tool_name": tool,
        "tool_input": {"url": URL},
    });
    blocked_or_unknown(&payload, "claude-code", "PreToolUse", None, None, exact)
}

#[test]
fn a_saved_site_block_keeps_the_review_whatever_browser_opens_the_site() {
    let selectors = call_deny_selectors(None, Some(URL));
    assert_eq!(selectors.len(), 2);
    for tool in [
        PANE,
        "mcp__claude-in-chrome__navigate",
        "mcp__playwright__browser_navigate",
    ] {
        assert!(!held(tool, false, None), "{tool}");
        for selector in &selectors {
            for harness in ["claude-code", "*"] {
                let row = (
                    harness,
                    "artifact",
                    Some(selector.as_str()),
                    None,
                    "block",
                    None,
                );
                assert!(held(tool, false, Some(row)), "{tool} {harness}");
            }
        }
        let other = call_deny_selectors(None, Some("https://other.example.org/"));
        let row = (
            "claude-code",
            "artifact",
            Some(other[0].as_str()),
            None,
            "block",
            None,
        );
        assert!(!held(tool, false, Some(row)), "{tool}");
    }
}

#[test]
fn only_a_live_block_for_this_agent_counts() {
    let selectors = call_deny_selectors(None, Some(URL));
    let site = Some(selectors[0].as_str());
    let row = |harness, action, expires| Some((harness, "artifact", site, None, action, expires));
    assert!(!held(PANE, true, row("codex", "block", None)));
    assert!(!held(PANE, true, row("claude-code", "allow", None)));
    let past = Some("2020-01-01T00:00:00+00:00");
    assert!(!held(PANE, true, row("claude-code", "block", past)));
    let future = Some("2999-01-01T00:00:00+00:00");
    assert!(held(PANE, true, row("claude-code", "block", future)));
    // An expiry Guard cannot read does not end the block.
    assert!(held(PANE, true, row("claude-code", "block", Some("soon"))));
}

#[test]
fn a_block_on_the_tool_or_the_whole_agent_counts() {
    let id = format!("claude-code:user:mcp:{PANE}");
    let tool = |hash| {
        Some((
            "claude-code",
            "artifact",
            Some(id.as_str()),
            hash,
            "block",
            None,
        ))
    };
    assert!(held(PANE, false, tool(None)));
    // A block on one exact call counts only for a browser whose product asks instead of Guard.
    assert!(!held(PANE, false, tool(Some("digest"))));
    assert!(held(PANE, true, tool(Some("digest"))));
    for scope in ["harness", "global"] {
        assert!(held(
            PANE,
            false,
            Some(("*", scope, None, None, "block", None))
        ));
    }
}

#[test]
fn a_store_guard_cannot_read_keeps_the_review() {
    let home = tempfile::tempdir().expect("guard home");
    // No store yet: nothing was ever saved.
    assert!(!ask(home.path(), PANE, true));
    std::fs::write(
        home.path().join(STORE_FILE_NAME),
        b"not a database file at all",
    )
    .expect("file");
    assert!(ask(home.path(), PANE, true));

    let other = tempfile::tempdir().expect("guard home");
    Connection::open(other.path().join(STORE_FILE_NAME))
        .and_then(|connection| {
            connection.execute_batch("create table policy_decisions (harness text)")
        })
        .expect("store");
    assert!(ask(other.path(), PANE, true));
}
