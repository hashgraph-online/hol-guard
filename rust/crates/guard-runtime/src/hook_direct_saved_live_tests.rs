use super::super::tests::{binding, local_store, workspace};
use super::*;
use crate::browser_live::{control, open};
use serde_json::{json, Map};

fn navigation(session: &str, site: usize) -> Map<String, Value> {
    json!({
        "hook_event_name": "PreToolUse",
        "session_id": session,
        "tool_use_id": format!("call-{site}"),
        "tool_name": "mcp__playwright__browser_navigate",
        "tool_input": {"url": format!("https://site-{site}.example/")},
    })
    .as_object()
    .unwrap()
    .clone()
}

fn review() -> Object {
    json!({
        "decision": "ask",
        "minimum_action": "review",
        "policy_action": "review",
        "reason_code": "native_mcp_tool_review",
        "reason": "Review this browser action.",
        "action": {"action_type": "mcp_tool", "event": "PreToolUse"},
    })
    .as_object()
    .unwrap()
    .clone()
}

/// Asks for one site as the hook lane does, and returns the pause that replaced the card.
fn ask(home: &str, workspace: &str, session: &str, site: usize) -> Option<Value> {
    let (binding, payload) = (binding(), navigation(session, site));
    let context = Context {
        harness: "claude-code",
        payload: &payload,
        recorded_payload: &payload,
        workspace,
        home_dir: home,
        guard_home: home,
        binding: &binding,
        hint: None,
    };
    let call = call(&context).expect("a browser call");
    match over_cap(&context, &review(), Some(&call)) {
        Ok(Ok(place)) => {
            assert!(place.is_some(), "a counted ask");
            shown(&context, &review(), Some(&call), place);
            None
        }
        Ok(Err(paused)) => Some(paused),
        Err(_) => panic!("the pause renders"),
    }
}

#[test]
fn the_sixth_ask_is_the_pause_and_holds_that_session_only() {
    let (store, connection) = local_store("live-storm");
    drop(connection);
    let home = std::env::temp_dir().join(format!("hg-live-storm-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::rename(store, home.join(crate::local_store_read::STORE_FILE_NAME)).unwrap();
    let home = home.canonicalize().unwrap();
    let home = home.to_str().unwrap();
    let workspace = workspace("live-storm");
    for site in 0..5 {
        assert_eq!(ask(home, &workspace, "storm", site), None, "ask {site}");
    }
    // The same call again is the same ask.
    assert_eq!(ask(home, &workspace, "storm", 4), None);
    let paused = ask(home, &workspace, "storm", 5).expect("the sixth ask pauses");
    assert_eq!(paused["approval_reuse_status"], json!("blocked"));
    assert!(paused.to_string().contains(control::CAP_LINE), "{paused}");

    let held = |session: &str| {
        hook::held(Path::new(home), "claude-code", &navigation(session, 0)).map(|(code, _)| code)
    };
    assert_eq!(held("storm"), Some(control::PAUSED_REASON));
    assert_eq!(held("other"), None);
    let store = open(Path::new(home)).unwrap();
    let asks: i64 = store
        .connection
        .query_row("select count(*) from browser_ask_ledger", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(asks, 5);
}

#[test]
fn a_review_filed_silently_takes_no_place_and_never_pauses() {
    let home = tempfile::tempdir().unwrap();
    let store = home.path().join(crate::local_store_read::STORE_FILE_NAME);
    let connection = rusqlite::Connection::open(store).unwrap();
    crate::browser_live::prepare(&connection).unwrap();
    let path = home.path().to_str().unwrap();
    let mut binding = binding();
    binding.review.blocked_request_mode = Some("safe-alternative".to_owned());
    for site in 0..8 {
        let payload = navigation("quiet", site);
        let context = Context {
            harness: "claude-code",
            payload: &payload,
            recorded_payload: &payload,
            workspace: path,
            home_dir: path,
            guard_home: path,
            binding: &binding,
            hint: None,
        };
        let call = call(&context).expect("a browser call");
        let Ok(Ok(place)) = over_cap(&context, &review(), Some(&call)) else {
            panic!("a silent review is never past the cap");
        };
        assert!(place.is_none());
        shown(&context, &review(), Some(&call), place);
    }
    let asks: i64 = connection
        .query_row("select count(*) from browser_ask_ledger", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(asks, 0);
}
