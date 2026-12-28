use std::path::{Path, PathBuf};

use guard_contracts::GuardHookEnvelopeV2;
use rusqlite::Connection;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

use super::super::call::{flush_records_for_test, Call, HOOK_ROUTE, MCP_ROUTE};
use super::super::words::OTHER_DRIVER;
use super::super::{history, now_unix, open};
use super::*;
use crate::edge::evaluate_pre_tool_chain;
use crate::local_store_read::STORE_FILE_NAME;

const CLAUDE: &str = "claude-code";

fn home() -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    Connection::open(home.path().join(STORE_FILE_NAME)).unwrap();
    home
}

fn payload(session: Option<&str>, tool: &str, input: Value) -> Value {
    let mut payload = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": input,
    });
    if let Some(session) = session {
        payload["session_id"] = json!(session);
    }
    payload
}

/// Sends one call through the whole pre-tool chain, as the daemon does for the agent's hook.
fn answer(home: &Path, payload: Value, watch: bool) {
    answer_in(CLAUDE, home, payload, watch);
}

fn answer_in(harness: &str, home: &Path, payload: Value, watch: bool) {
    let mut envelope: GuardHookEnvelopeV2 = serde_json::from_value(json!({
        "schema": "guard-hook-envelope.v2",
        "harness": harness,
        "event": "PreToolUse",
        "raw_payload": payload,
        "policy_generation": 1,
        "policy_snapshot": {},
        "source": {
            "cwd": home,
            "home_dir": home,
            "guard_home": home,
            "source_ref_external_allowed": false,
        },
        "recording_only": watch,
    }))
    .unwrap();
    let verdict = evaluate_pre_tool_chain(&mut envelope, harness, "PreToolUse", None).unwrap();
    let result = serde_json::to_value(verdict).unwrap();
    note_hook_answer(&envelope, harness, "PreToolUse", &result);
    flush_records_for_test();
}

fn key(session: &str) -> String {
    let payload = payload(
        Some(session),
        "mcp__playwright__browser_navigate",
        json!({}),
    );
    session_ref_digest(CLAUDE, payload.as_object().unwrap()).unwrap()
}

fn counts(connection: &Connection, name: &str) -> rusqlite::Result<Counts> {
    Counts::of_session(connection, &BTreeSet::from([name.to_owned()]))
}

fn seen(home: &Path) -> Vec<(String, String, i64)> {
    let mut seen: Vec<_> = answered_at(home)
        .unwrap()
        .into_iter()
        .map(|row| (row.driver, row.lane, row.answered))
        .collect();
    seen.sort();
    seen
}

/// The routes in the store of `guard_home`, read as the status reads them.
fn answered_at(guard_home: &Path) -> Result<Vec<Answered>, ()> {
    use crate::local_store_read::{open_read_only, STORE_FILE_NAME};
    match open_read_only(&guard_home.join(STORE_FILE_NAME)) {
        Ok(None) => Ok(Vec::new()),
        Ok(Some(connection)) => answered(&connection).map_err(|_| ()),
        Err(_) => Err(()),
    }
}

/// SBP-T001: calls of the browsers built into Claude leave a record, with or without a session.
#[test]
fn a_built_in_browser_call_is_recorded_once() {
    for (tool, driver) in [
        (
            "mcp__Claude_Browser__navigate",
            "browser.claude-browser-pane",
        ),
        (
            "mcp__claude-in-chrome__navigate",
            "browser.claude-in-chrome",
        ),
    ] {
        for session in [Some("task"), None] {
            let home = home();
            let input = json!({"url": "https://docs.example/start", "tabId": 1});
            answer(home.path(), payload(session, tool, input), false);
            assert_eq!(
                seen(home.path()),
                [(driver.to_owned(), HOOK_ROUTE.to_owned(), 1)],
                "{tool} {session:?}"
            );
        }
    }
}

#[test]
fn a_call_that_is_no_browser_call_makes_no_route() {
    let home = home();
    for (tool, input) in [
        ("Bash", json!({"command": "ls"})),
        ("mcp__notes__list", json!({})),
    ] {
        answer(home.path(), payload(Some("task"), tool, input), false);
    }
    assert_eq!(seen(home.path()), []);
}

#[test]
fn a_route_keeps_counts_and_no_page_text_address_or_server_name() {
    let home = home();
    let input =
        json!({"url": "https://private-page.example/a?q=typed-words", "text": "typed-words"});
    for tool in [
        "mcp__playwright__browser_navigate",
        "mcp__my-own-browser__browser_navigate",
    ] {
        answer(
            home.path(),
            payload(Some("task"), tool, input.clone()),
            false,
        );
    }
    let connection = Connection::open(home.path().join(STORE_FILE_NAME)).unwrap();
    let mut statement = connection
        .prepare(
            "select harness || driver || lane || session_key || version from browser_route_answers",
        )
        .unwrap();
    let rows: Vec<String> = statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(rows.len(), 2);
    for row in &rows {
        for told in ["private-page", "typed", "my-own-browser", "navigate"] {
            assert!(!row.contains(told), "{row}");
        }
    }
    let other = |row: &&(String, String, i64)| row.0 == OTHER_DRIVER;
    assert_eq!(seen(home.path()).iter().filter(other).count(), 1);
}

fn relayed(home: &Path, session: &str) -> Call {
    relayed_by(home, session, "playwright")
}

fn relayed_by(home: &Path, session: &str, server: &str) -> Call {
    let intent = json!({
        "intent": "browser.navigation",
        "mcp_server_name": server,
        "mcp_tool_name": "browser_navigate",
        "target_url": "https://docs.example/start",
    });
    let arguments = Map::from_iter([("url".to_owned(), json!("https://docs.example/start"))]);
    Call::of(
        home,
        key(session),
        CLAUDE,
        MCP_ROUTE,
        &intent,
        &arguments,
        None,
    )
    .unwrap()
}

#[test]
fn a_session_counts_its_answers_cards_and_holds() {
    let home = home();
    let call = relayed(home.path(), "task");
    call.acted_soon();
    call.acted_soon();
    call.blocked_soon();
    call.refused_soon();
    flush_records_for_test();
    call.asked();
    call.answered_soon(false);
    call.answered_soon(true);
    call.watched_soon();
    call.acted_soon();
    call.filled_soon();
    call.acted_soon();
    call.filled_soon();
    flush_records_for_test();
    let store = open(home.path()).unwrap();
    let expected = Counts {
        answered: 8,
        cards: 1,
        held: 3,
        made_safe: 2,
    };
    assert_eq!(counts(&store.connection, &key("task")).unwrap(), expected);
    assert_eq!(
        counts(&store.connection, &key("other")).unwrap(),
        Counts::default()
    );
}

fn one(home: &Path, session: &str, at: i64, version: &str) {
    let store = open(home).unwrap();
    let answer = Answer {
        guard_home: PathBuf::from(home),
        harness: CLAUDE.to_owned(),
        driver: OTHER_DRIVER,
        renamed: None,
        lane: HOOK_ROUTE,
        session: Some(session.to_owned()),
        held: true,
    };
    answer.write(&store.connection, true, at).unwrap();
    store
        .connection
        .execute(
            "update browser_route_answers set version = ?1 where session_key = ?2",
            [version, session],
        )
        .unwrap();
}

#[test]
fn the_route_names_the_version_that_answered_last_and_outlives_its_sessions() {
    let home = home();
    let now = now_unix();
    one(home.path(), "a", now - KEPT_SECONDS - 10, "1.0.0");
    one(home.path(), "b", now - KEPT_SECONDS - 5, "2.0.0");
    one(home.path(), "c", now, "3.0.0");
    let read = |home: &Path| answered_at(home).unwrap().remove(0);
    let before = read(home.path());
    assert_eq!(
        (before.answered, before.held, before.version.as_str()),
        (3, 3, "3.0.0")
    );
    let store = open(home.path()).unwrap();
    drop_expired(&store.connection, now).unwrap();
    assert_eq!(counts(&store.connection, "a").unwrap().answered, 0);
    assert_eq!(counts(&store.connection, "c").unwrap().answered, 1);
    assert_eq!(read(home.path()), before);
    forget(&store.connection, false).unwrap();
    assert_eq!(counts(&store.connection, "c").unwrap().answered, 0);
    assert_eq!(read(home.path()), before);
    forget(&store.connection, true).unwrap();
    assert_eq!(answered_at(home.path()), Ok(Vec::new()));
}

#[test]
fn a_call_answered_before_the_history_was_forgotten_names_no_session() {
    let home = home();
    let store = open(home.path()).unwrap();
    let call = relayed(home.path(), "task");
    call.acted_soon();
    history::forget(&store.connection, super::super::now_ms() + 5_000).unwrap();
    drop(store);
    flush_records_for_test();
    let store = open(home.path()).unwrap();
    assert!(counts(&store.connection, &key("task")).unwrap().answered <= 1);
    assert_eq!(seen(home.path()).len(), 1);
}

/// Clearing the history keeps the totals of a route, so a fill that ends after it still counts.
#[test]
fn a_fill_that_ends_after_the_history_was_cleared_counts_for_its_route() {
    let home = home();
    let call = relayed(home.path(), "task");
    call.acted_soon();
    flush_records_for_test();
    let store = open(home.path()).unwrap();
    history::forget(&store.connection, super::super::now_ms() + 5_000).unwrap();
    forget(&store.connection, false).unwrap();
    call.filled_soon();
    flush_records_for_test();
    assert_eq!(counts(&store.connection, "").unwrap().made_safe, 1);
}

#[test]
fn a_store_that_cannot_be_read_is_not_a_route_never_seen() {
    let home = tempfile::tempdir().unwrap();
    assert_eq!(answered_at(home.path()), Ok(Vec::new()));
    std::fs::write(
        home.path().join(STORE_FILE_NAME),
        "not a store, but long enough to be read as one",
    )
    .unwrap();
    assert_eq!(answered_at(home.path()), Err(()));
}

/// Watch mode answers nothing, so the route is not proved protected.
#[test]
fn a_call_guard_only_watched_is_no_answer() {
    let home = home();
    let input = json!({"url": "https://docs.example/start", "tabId": 1});
    let call = payload(Some("task"), "mcp__claude-in-chrome__navigate", input);
    answer(home.path(), call, true);
    assert_eq!(seen(home.path()), []);
}

#[test]
fn a_cline_call_is_recorded_under_its_driver() {
    let home = home();
    let call = json!({
        "hookName": "PreToolUse",
        "taskId": "task",
        "preToolUse": {
            "toolName": "use_mcp_tool",
            "parameters": {
                "server_name": "playwright",
                "tool_name": "browser_navigate",
                "arguments": "{\"url\":\"https://docs.example/start\"}",
            },
        },
    });
    answer_in("cline", home.path(), call, false);
    assert_eq!(
        seen(home.path()),
        [(
            "browser.playwright-mcp".to_owned(),
            HOOK_ROUTE.to_owned(),
            1
        )]
    );
}

/// A name the user gave a known server says nothing by itself; the settings say what it starts.
#[test]
fn a_renamed_server_counts_for_the_driver_it_starts() {
    let home = home();
    let servers = json!({"mcpServers": {"web": {
        "command": "npx",
        "args": ["-y", "@playwright/mcp@latest"],
    }}});
    std::fs::write(home.path().join(".claude.json"), servers.to_string()).unwrap();
    for name in ["web", "other-browser"] {
        let tool = format!("mcp__{name}__browser_navigate");
        let input = json!({"url": "https://docs.example/start"});
        answer(home.path(), payload(Some("task"), &tool, input), false);
    }
    assert_eq!(
        seen(home.path()),
        [
            (OTHER_DRIVER.to_owned(), HOOK_ROUTE.to_owned(), 1),
            (
                "browser.playwright-mcp".to_owned(),
                HOOK_ROUTE.to_owned(),
                1
            ),
        ]
    );
}

#[test]
fn a_renamed_server_behind_the_relay_counts_for_the_driver_it_starts() {
    let home = home();
    let servers = json!({"mcpServers": {"web": {
        "command": "npx",
        "args": ["-y", "@playwright/mcp@latest"],
    }}});
    std::fs::write(home.path().join(".claude.json"), servers.to_string()).unwrap();
    assert!(relayed(home.path(), "task").renamed.is_none());
    let mut call = relayed_by(home.path(), "task", "web");
    let renamed = call.renamed.as_mut().expect("the server is kept");
    assert_eq!(renamed.server, "web");
    renamed.home = home.path().to_owned();
    call.acted_soon();
    flush_records_for_test();
    // The entry is gone before the page confirms the fill. It is still the same driver.
    std::fs::write(home.path().join(".claude.json"), "{}").unwrap();
    call.filled_soon();
    flush_records_for_test();
    let store = open(home.path()).unwrap();
    assert_eq!(
        counts(&store.connection, &key("task")).unwrap().made_safe,
        1
    );
    assert_eq!(
        seen(home.path()),
        [("browser.playwright-mcp".to_owned(), MCP_ROUTE.to_owned(), 1)]
    );
}

/// The settings are those of the AI tool that started the relay, not of the resident.
#[test]
fn a_relayed_call_is_looked_up_in_the_settings_its_relay_was_started_with() {
    let home = home();
    let servers = json!({"mcpServers": {"web": {
        "command": "npx",
        "args": ["-y", "@playwright/mcp@latest"],
    }}});
    let profile = home.path().join("work-profile");
    std::fs::create_dir(&profile).unwrap();
    std::fs::write(profile.join(".claude.json"), servers.to_string()).unwrap();
    let folder = home.path().to_str().unwrap();
    let started = |value: &str| {
        let environment = [
            ("CLAUDE_CONFIG_DIR".to_owned(), value.to_owned()),
            ("OTHER".to_owned(), "kept out".to_owned()),
        ];
        relayed_by(home.path(), "task", "web").launched_from(
            folder,
            Some(folder),
            &environment.into(),
        )
    };
    let variables = |call: &Call| call.renamed.as_ref().unwrap().variables.clone().unwrap();
    assert!(variables(&started("")).is_empty());
    let call = started("work-profile");
    assert_eq!(variables(&call).len(), 1);
    call.acted_soon();
    flush_records_for_test();
    assert_eq!(
        seen(home.path()),
        [("browser.playwright-mcp".to_owned(), MCP_ROUTE.to_owned(), 1)]
    );
}

/// A route that cannot be counted takes nothing from the session's own history.
#[test]
fn a_route_count_that_fails_keeps_what_the_session_did() {
    let home = home();
    let store = open(home.path()).unwrap();
    store
        .connection
        .execute_batch(
            "create trigger refuse before insert on browser_route_answers \
             begin select raise(abort, 'refused'); end",
        )
        .unwrap();
    relayed(home.path(), "task").acted_soon();
    flush_records_for_test();
    let listed: i64 = store
        .connection
        .query_row("select count(*) from browser_live_sessions", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(listed, 1);
}

#[test]
fn a_session_with_two_names_adds_its_calls_and_counts_a_shared_one_once() {
    let home = home();
    let store = open(home.path()).unwrap();
    let write = |name: &str, lane: &'static str, times: usize| {
        for _ in 0..times {
            let answer = Answer::of_hook_for_test(home.path(), lane, name);
            answer.write(&store.connection, true, now_unix()).unwrap();
        }
    };
    write("first", HOOK_ROUTE, 2);
    write("second", HOOK_ROUTE, 3);
    write("second", MCP_ROUTE, 4);
    let names = BTreeSet::from(["first".to_owned(), "second".to_owned()]);
    let counted = Counts::of_session(&store.connection, &names).unwrap();
    assert_eq!(counted.answered, 5);
}

/// A fold that stops half way leaves the counts as they were.
#[test]
fn a_fold_that_fails_changes_nothing() {
    let home = home();
    one(home.path(), "a", 10, "1.0.0");
    let store = open(home.path()).unwrap();
    store
        .connection
        .execute_batch(
            "create trigger keep before delete on browser_route_answers \
             begin select raise(abort, 'kept'); end",
        )
        .unwrap();
    assert!(drop_expired(&store.connection, now_unix()).is_err());
    assert_eq!(answered_at(home.path()).unwrap()[0].answered, 1);
}
