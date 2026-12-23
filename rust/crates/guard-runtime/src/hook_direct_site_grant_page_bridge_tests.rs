use super::*;
use crate::browser_session_store::ensure_browser_session_schema;
use guard_contracts::BrowserProfileModeV1;
use std::path::PathBuf;

const DRIVER: &str = "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12";

fn home(label: &str) -> PathBuf {
    let home = std::env::temp_dir().join(format!(
        "hook-page-bridge-{label}-{}-{}",
        std::process::id(),
        now_unix()
    ));
    std::fs::create_dir_all(&home).unwrap();
    let state = json!({"mcpServers": {"playwright": {"command": "npx", "args": ["@playwright/mcp@latest"]}}});
    std::fs::write(home.join(".claude.json"), state.to_string()).unwrap();
    home
}

fn call(tool: &str, input: Value) -> Map<String, Value> {
    json!({
        "hook_event_name": "PreToolUse",
        "session_id": "bridge-session",
        "tool_use_id": format!("{tool}-call"),
        "tool_name": format!("mcp__playwright__{tool}"),
        "tool_input": input,
    })
    .as_object()
    .unwrap()
    .clone()
}

/// Records `origin` for the harness session as a confirmed page.
fn remember(store: &Path, origin: &str) -> String {
    let payload = call("browser_snapshot", json!({}));
    let harness_session = harness_session_digest(HARNESS, &Value::Object(payload)).unwrap();
    let connection = Connection::open(store).unwrap();
    ensure_browser_session_schema(&connection).unwrap();
    record_browser_session(
        &connection,
        &BrowserSessionObservation {
            session_digest: &session_digest(DRIVER, &harness_session),
            harness: HARNESS,
            harness_session_digest: &harness_session,
            driver_identity_hash: DRIVER,
            profile_mode: BrowserProfileModeV1::Isolated,
            origin: Some(origin),
            debugging_port: None,
            now_unix: now_unix(),
        },
    )
    .unwrap();
    harness_session
}

fn launch<'a>(home: &'a str) -> HookLaunch<'a> {
    HookLaunch {
        workspace: Some(home),
        home_dir: Some(home),
    }
}

#[test]
fn a_pending_quarantine_blocks_page_mutation_even_without_an_active_store() {
    let home = home("quarantine");
    let text = home.to_str().unwrap();
    let pending = home.join(crate::hook_evidence_store_gate::QUARANTINE_PENDING_FILE);
    std::fs::write(&pending, b"pending").unwrap();
    let click = call("browser_click", json!({"element": "Next", "ref": "e3"}));

    assert!(!settle(HARNESS, &click, &home, launch(text)));
    assert!(!home.join(STORE_FILE_NAME).exists());
    std::fs::remove_file(pending).unwrap();
    assert!(settle(HARNESS, &click, &home, launch(text)));
    std::fs::remove_dir_all(&home).unwrap();
}

#[cfg(unix)]
#[test]
fn a_call_that_may_leave_the_page_clears_it_before_any_lane_decides() {
    let home = home("clear");
    let text = home.to_str().unwrap().to_owned();
    let store = home.join(STORE_FILE_NAME);
    let harness_session = remember(&store, "https://docs.example.test");
    // A read that names no page keeps the page.
    let snapshot = call("browser_snapshot", json!({}));
    assert!(settle(HARNESS, &snapshot, &home, launch(&text)));
    assert_eq!(remembered(&store, &harness_session), Some(true));
    // Another harness, or a call outside MCP, is not this hook's to clear.
    let click = call("browser_click", json!({"element": "Next", "ref": "e3"}));
    assert!(settle("codex", &click, &home, launch(&text)));
    let mut shell = click.clone();
    shell.insert("tool_name".to_owned(), json!("Bash"));
    assert!(settle(HARNESS, &shell, &home, launch(&text)));
    assert_eq!(remembered(&store, &harness_session), Some(true));
    // A click clears it, whichever lane later decides the click.
    assert!(settle(HARNESS, &click, &home, launch(&text)));
    assert_eq!(remembered(&store, &harness_session), Some(false));
    // Nothing remembered: nothing to clear.
    assert!(settle(HARNESS, &click, &home, launch(&text)));
}

#[cfg(unix)]
#[test]
fn a_clear_that_fails_stops_the_call() {
    let home = home("locked");
    let text = home.to_str().unwrap().to_owned();
    let store = home.join(STORE_FILE_NAME);
    let harness_session = remember(&store, "https://docs.example.test");
    let holder = Connection::open(&store).unwrap();
    holder.execute_batch("begin exclusive").unwrap();
    let click = call("browser_click", json!({"element": "Next", "ref": "e3"}));
    assert!(!settle(HARNESS, &click, &home, launch(&text)));
    holder.execute_batch("rollback").unwrap();
    assert_eq!(remembered(&store, &harness_session), Some(true));
    assert!(settle(HARNESS, &click, &home, launch(&text)));
}

#[test]
fn an_answer_reports_its_page_in_every_harness_shape() {
    let text = "### Page state\n- Page URL: https://docs.example.test/guide\n";
    let page = Some("https://docs.example.test/guide".to_owned());
    assert_eq!(
        reported_answer(&json!([{"type": "text", "text": text}])),
        page
    );
    assert_eq!(
        reported_answer(&json!({"content": [{"type": "text", "text": text}]})),
        page
    );
    assert_eq!(reported_answer(&json!(text)), page);
    assert_eq!(reported_answer(&json!(7)), None);
    assert_eq!(
        reported_answer(&json!("- Page URL: https://docs.example.test/")),
        None
    );
}
