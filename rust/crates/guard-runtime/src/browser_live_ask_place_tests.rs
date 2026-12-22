//! The place an ask takes in its session, and the stop count a relay starts from.

use serde_json::{json, Map};

use super::call::{Call, MCP_ROUTE};
use super::control::{self, Cause, Change};
use super::{prepare, relay, strip};
use crate::local_store_read::STORE_FILE_NAME;
use rusqlite::Connection;

const CAP: usize = 5;

fn home() -> (tempfile::TempDir, Connection) {
    let home = tempfile::tempdir().unwrap();
    let store = Connection::open(home.path().join(STORE_FILE_NAME)).unwrap();
    prepare(&store).unwrap();
    (home, store)
}

/// A click on one unnamed control of the page at `page`.
fn click(home: &tempfile::TempDir, page: &str, server: &str) -> Call {
    let intent = json!({
        "intent": "browser.interact",
        "mcp_tool_name": "browser_click",
        "mcp_server_name": server,
    });
    let arguments: Map<_, _> = json!({"ref": "e3"}).as_object().unwrap().clone();
    let key = "s".to_owned();
    Call::of(
        home.path(),
        key,
        "codex",
        MCP_ROUTE,
        &intent,
        &arguments,
        Some(page),
    )
    .expect("call")
}

fn site(number: usize) -> String {
    format!("https://site-{number}.example.com/page")
}

#[test]
fn the_same_step_on_another_site_or_driver_is_another_ask() {
    let (home, _store) = home();
    for number in 0..4 {
        let call = click(&home, &site(number), "playwright");
        call.over_cap(CAP).expect("within the cap").keep();
        call.over_cap(CAP).expect("the same ask again").keep();
    }
    let other = click(&home, &site(0), "chrome-devtools");
    other.over_cap(CAP).expect("the fifth ask").keep();
    let sixth = click(&home, &site(9), "playwright").over_cap(CAP);
    assert_eq!(
        sixth.expect_err("the sixth ask"),
        (control::PAUSED_REASON, control::CAP_LINE)
    );
}

#[test]
fn an_ask_whose_card_was_never_written_gives_its_place_back() {
    let (home, _store) = home();
    for number in 0..20 {
        drop(click(&home, &site(number), "playwright").over_cap(CAP));
    }
    let waiting = click(&home, &site(1), "playwright");
    waiting.over_cap(CAP).expect("an ask").keep();
    // A retry that fails leaves the ask that still waits.
    drop(waiting.over_cap(CAP));
    for number in 2..6 {
        let call = click(&home, &site(number), "playwright");
        call.over_cap(CAP).expect("within the cap").keep();
    }
    assert!(click(&home, &site(7), "playwright").over_cap(CAP).is_err());
}

#[test]
fn a_shown_card_keeps_its_count_when_the_same_call_fails_elsewhere() {
    let (home, _store) = home();
    let first = click(&home, &site(0), "playwright");
    let failing = first.over_cap(CAP).expect("the first of two");
    let shown = click(&home, &site(0), "playwright");
    let place = shown.over_cap(CAP).expect("the same ask");
    shown.asked();
    place.keep();
    drop(failing);
    for number in 1..5 {
        let call = click(&home, &site(number), "playwright");
        call.over_cap(CAP).expect("within the cap").keep();
    }
    assert!(click(&home, &site(5), "playwright").over_cap(CAP).is_err());
}

#[test]
fn a_pause_or_a_stop_that_landed_first_refuses_the_ask() {
    let (home, store) = home();
    let pause = Change::Pause {
        cause: Cause::User,
        site: None,
    };
    let call = click(&home, &site(1), "playwright");
    for (change, line) in [
        (pause, control::PAUSED_LINE),
        (Change::Stop, control::STOPPED_LINE),
    ] {
        control::apply(&store, "s", "codex", change, super::now_unix()).unwrap();
        assert_eq!(call.over_cap(CAP).expect_err("held").1, line);
    }
    let asks: i64 = store
        .query_row("select count(*) from browser_ask_ledger", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(asks, 0);
}

#[test]
fn a_stop_of_all_given_while_the_store_could_not_be_read_is_still_new() {
    let (home, store) = home();
    let stop = |at: i64| {
        control::apply(&store, control::EVERY_SESSION, "", Change::Stop, at).unwrap();
    };
    assert_eq!(relay::stops_before(home.path(), Some(100)), Some(0));
    stop(50);
    assert_eq!(relay::stops_before(home.path(), None), Some(1));
    let before = relay::stops_before(home.path(), Some(100));
    assert_eq!(before, Some(1), "given before the relay started");
    assert!(!relay::stopped(home.path(), None, before));
    stop(101);
    let late = relay::stops_before(home.path(), Some(100));
    assert_eq!(late, Some(1), "given since the relay started");
    assert!(relay::stopped(home.path(), None, late));
}

#[test]
fn a_site_blocked_after_its_grant_leaves_the_act_list() {
    let (home, store) = home();
    let at = super::now_unix();
    click(&home, &site(1), "playwright")
        .acted_in(&store, at)
        .unwrap();
    store
        .execute_batch(
            "create table policy_decisions (harness text, scope text, artifact_id text, \
             action text, expires_at text)",
        )
        .unwrap();
    let origin = "https://site-1.example.com";
    let digest = guard_policy_snapshot::digest_bytes(origin.as_bytes());
    let grant = [format!("browser-grant:v2:driver:session:s:site:{digest}")];
    let act = || strip::rows(&store, &grant, at).unwrap()[0]["act_sites"].clone();
    let block = |harness: &str, selector: &str, expires_at: Option<&str>| {
        store
            .execute(
                "insert into policy_decisions values (?1, 'artifact', ?2, 'block', ?3)",
                rusqlite::params![harness, selector, expires_at],
            )
            .unwrap();
    };
    let selectors = crate::browser_site_deny::deny_selectors(Some(origin));
    block("cursor", &selectors[0], None);
    block("*", &selectors[0], Some("2020-01-01T00:00:00+00:00"));
    assert_eq!(act(), json!([origin]), "blocks that do not hold here");
    for selector in &selectors {
        block("*", selector, None);
        assert_eq!(act(), json!([]), "{selector}");
        store
            .execute("delete from policy_decisions where expires_at is null", [])
            .unwrap();
    }
}

#[test]
fn a_pause_holds_from_the_next_command_on() {
    let (home, store) = home();
    let hold = relay::SessionHold::of(home.path().to_path_buf(), Some("s".to_owned()));
    assert_eq!(hold.line(), None);
    let pause = Change::Pause {
        cause: Cause::User,
        site: None,
    };
    control::apply(&store, "s", "codex", pause, super::now_unix()).unwrap();
    assert_eq!(hold.line(), Some(control::PAUSED_LINE));
}
