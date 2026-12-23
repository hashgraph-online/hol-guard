use std::collections::BTreeSet;
use std::path::Path;

use rusqlite::{params, Connection};
use serde_json::{json, Map, Value};

use super::call::{Call, HOOK_ROUTE, MCP_ROUTE};
use super::control::{self, Cause, Change, State};
use super::{aliases, prepare, strip};

#[path = "browser_live_rejoin_tests.rs"]
mod rejoin;

const NOW: i64 = 1_900_000_000;
const RELAY: &str = "0123456789abcdef0123456789abcdef";

fn store() -> Connection {
    let connection = Connection::open_in_memory().expect("store");
    prepare(&connection).expect("tables");
    connection
}

fn relay_key() -> String {
    crate::browser_grant_scope::session_ref_digest(Some(RELAY)).expect("key")
}

fn pair(connection: &Connection, hook: &str) {
    connection
        .execute_batch(
            "create table if not exists guard_relay_session_pairs (
                relay_session text not null, session_ref_digest text not null,
                server_identity_hash text not null, expires_unix integer not null,
                primary key (relay_session, server_identity_hash))",
        )
        .expect("pairs");
    connection
        .execute(
            "insert into guard_relay_session_pairs values (?1, ?2, 'server', ?3)",
            params![RELAY, hook, NOW + 60],
        )
        .expect("pair");
}

fn intent(kind: &str, url: &str) -> Value {
    json!({
        "intent": kind,
        "target_url": url,
        "target_origin": guard_browser_relay::targets::origin(url),
        "profile_mode": "remote-debugging",
        "mcp_server_name": "browser",
        "mcp_tool_name": "browser_step",
    })
}

fn call(key: &str, route: &'static str, kind: &str, url: &str) -> Call {
    let mut arguments = Map::new();
    arguments.insert("url".to_owned(), json!(url));
    Call::of(
        Path::new("unused"),
        key.to_owned(),
        "codex",
        route,
        &intent(kind, url),
        &arguments,
        None,
    )
    .expect("call")
}

fn open(key: &str, number: usize) -> Call {
    let url = format!("https://site-{number}.example.com/page");
    call(key, MCP_ROUTE, "browser.navigation", &url)
}

/// Asks for `call` the way a route does: the cap first, then the ledger row.
fn ask(connection: &Connection, call: &Call, now: i64) -> bool {
    if call.over_cap_in(connection, 5, now).expect("cap").is_err() {
        return false;
    }
    call.asked_in(connection, now).expect("ledger");
    true
}

fn rows(connection: &Connection) -> i64 {
    connection
        .query_row("select count(*) from browser_ask_ledger", [], |row| {
            row.get(0)
        })
        .expect("count")
}

fn refused(connection: &Connection, key: &str) -> Option<&'static str> {
    control::refusal(connection, key, NOW)
        .expect("state")
        .map(|(code, _)| code)
}

#[test]
fn each_ask_leaves_one_row_with_its_session_site_and_time() {
    let store = store();
    assert!(open("s", 1).asked_in(&store, NOW).expect("row"));
    // The same call asked again is the same ask.
    assert!(!open("s", 1).asked_in(&store, NOW + 5).expect("repeat"));
    // Another session's ask for that call is its own.
    assert!(open("t", 1).asked_in(&store, NOW).expect("row"));
    let row: (String, String, String, String, i64) = store
        .query_row(
            "select session_key, route, site, verb, asked_unix from browser_ask_ledger \
             where session_key = 's'",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .expect("ledger row");
    let site = "https://site-1.example.com".to_owned();
    assert_eq!(row, ("s".into(), "mcp".into(), site, "open".into(), NOW));
    assert_eq!(rows(&store), 2);
}

#[test]
fn the_sixth_ask_in_ten_minutes_is_the_pause_not_a_card() {
    let store = store();
    for number in 0..5 {
        assert!(ask(&store, &open("s", number), NOW + number as i64));
    }
    assert_eq!(refused(&store, "s"), None);
    assert!(!ask(&store, &open("s", 5), NOW + 6));
    assert_eq!(refused(&store, "s"), Some(control::PAUSED_REASON));
    assert_eq!(rows(&store), 5);
    // Another session keeps asking.
    assert!(ask(&store, &open("t", 5), NOW + 6));
}

#[test]
fn asks_spread_over_more_than_ten_minutes_never_pause() {
    let store = store();
    for number in 0..12 {
        assert!(ask(&store, &open("s", number), NOW + 130 * number as i64));
    }
}

#[test]
fn a_repeat_of_a_call_in_the_window_still_asks_at_the_cap() {
    let store = store();
    for number in 0..5 {
        assert!(ask(&store, &open("s", number), NOW));
    }
    assert!(ask(&store, &open("s", 2), NOW + 1));
    assert_eq!(refused(&store, "s"), None);
}

#[test]
fn the_pause_names_the_site_that_asked_most() {
    let store = store();
    for path in ["a", "b", "c"] {
        let url = format!("https://busy.example.com/{path}");
        ask(
            &store,
            &call("s", MCP_ROUTE, "browser.navigation", &url),
            NOW,
        );
    }
    ask(&store, &open("s", 1), NOW);
    ask(&store, &open("s", 2), NOW);
    assert!(!ask(&store, &open("s", 3), NOW));
    let held = control::read(&store, &BTreeSet::from(["s".to_owned()]))
        .expect("read")
        .expect("held");
    assert_eq!(held.state, State::Paused);
    assert_eq!(held.cause, Cause::AskCap);
    assert_eq!(held.site.as_deref(), Some("https://busy.example.com"));
}

#[test]
fn continuing_lifts_the_pause_and_starts_a_new_count() {
    let store = store();
    for number in 0..6 {
        ask(&store, &open("s", number), NOW);
    }
    control::apply(&store, "s", "codex", Change::Continue, NOW + 1).expect("continue");
    assert_eq!(refused(&store, "s"), None);
    for number in 6..11 {
        assert!(ask(&store, &open("s", number), NOW + 2));
    }
    assert!(!ask(&store, &open("s", 11), NOW + 3));
}

#[test]
fn a_stop_holds_and_neither_a_pause_nor_a_continue_lifts_it() {
    let store = store();
    control::apply(&store, "s", "codex", Change::Stop, NOW).expect("stop");
    let pause = Change::Pause {
        cause: Cause::User,
        site: None,
    };
    for change in [pause, Change::Continue] {
        control::apply(&store, "s", "codex", change, NOW + 1).expect("change");
        assert_eq!(refused(&store, "s"), Some(control::STOPPED_REASON));
    }
    assert_eq!(refused(&store, "t"), None);
}

#[test]
fn a_stop_on_either_name_stops_the_hook_and_the_relay() {
    for stop_relay in [true, false] {
        let store = store();
        let relay = relay_key();
        pair(&store, "hook");
        let (stopped, other) = if stop_relay {
            (relay.as_str(), "hook")
        } else {
            ("hook", relay.as_str())
        };
        control::apply(&store, stopped, "codex", Change::Stop, NOW).expect("stop");
        // Written under both names, so it outlives the pair.
        store
            .execute("delete from guard_relay_session_pairs", [])
            .expect("unpair");
        assert_eq!(refused(&store, other), Some(control::STOPPED_REASON));
        assert_eq!(refused(&store, stopped), Some(control::STOPPED_REASON));
    }
}

#[test]
fn both_routes_of_one_session_count_toward_one_cap() {
    let store = store();
    pair(&store, "hook");
    let relay = relay_key();
    assert_eq!(aliases(&store, "hook", NOW).expect("names").len(), 2);
    for number in 0..5 {
        let key = if number % 2 == 0 { "hook" } else { &relay };
        assert!(ask(&store, &open(key, number), NOW));
    }
    assert!(!ask(&store, &open("hook", 5), NOW));
    assert_eq!(refused(&store, &relay), Some(control::PAUSED_REASON));
}

#[test]
fn an_unknown_state_word_is_read_as_a_stop() {
    let store = store();
    control::apply(&store, "s", "codex", Change::Continue, NOW).expect("row");
    store
        .execute("update browser_session_control set state = 'later'", [])
        .expect("update");
    assert_eq!(refused(&store, "s"), Some(control::STOPPED_REASON));
}

#[test]
fn a_stop_and_a_pause_do_not_run_out() {
    let store = store();
    let pause = Change::Pause {
        cause: Cause::User,
        site: None,
    };
    let year = NOW + 365 * 86_400;
    control::apply(&store, "s", "codex", Change::Stop, NOW).expect("stop");
    control::apply(&store, "p", "codex", pause, NOW).expect("pause");
    control::apply(&store, "other", "codex", Change::Stop, year).expect("later change");
    let refused = |key: &str| {
        control::refusal(&store, key, year)
            .expect("read")
            .map(|(reason, _)| reason)
    };
    assert_eq!(refused("s"), Some(control::STOPPED_REASON));
    assert_eq!(refused("p"), Some(control::PAUSED_REASON));
}

#[test]
fn calls_at_the_same_moment_do_not_share_the_last_ask() {
    let home = tempfile::tempdir().unwrap();
    let file = home.path().join(crate::local_store_read::STORE_FILE_NAME);
    prepare(&Connection::open(&file).unwrap()).unwrap();
    let start = std::sync::Barrier::new(12);
    let cards = std::thread::scope(|scope| {
        let asking: Vec<_> = (0..12)
            .map(|number| {
                let (file, start) = (&file, &start);
                scope.spawn(move || {
                    let store = Connection::open(file).unwrap();
                    store
                        .busy_timeout(std::time::Duration::from_secs(20))
                        .unwrap();
                    start.wait();
                    open("s", number).over_cap_in(&store, 5, NOW).unwrap()
                })
            })
            .collect();
        asking
            .into_iter()
            .map(|call| call.join().unwrap())
            .filter(Result::is_ok)
            .count()
    });
    assert_eq!(cards, 5);
}

#[test]
fn a_held_session_refuses_the_commands_of_its_relay() {
    let home = tempfile::tempdir().unwrap();
    let hold = |key: &str| {
        super::relay::SessionHold::of(home.path().to_path_buf(), Some(key.to_owned())).line()
    };
    assert_eq!(hold("s"), None, "no store yet");
    let store =
        Connection::open(home.path().join(crate::local_store_read::STORE_FILE_NAME)).unwrap();
    prepare(&store).unwrap();
    let pause = Change::Pause {
        cause: Cause::User,
        site: None,
    };
    control::apply(&store, "s", "codex", pause, super::now_unix()).unwrap();
    assert_eq!(hold("s"), Some(control::PAUSED_LINE));
    assert_eq!(hold("other"), None);
    control::apply(&store, "s", "codex", Change::Continue, super::now_unix()).unwrap();
    assert_eq!(hold("s"), None);
}

#[test]
fn the_strip_lists_the_last_twenty_actions_newest_first_and_the_read_list() {
    let store = store();
    for number in 0..25 {
        open("s", number)
            .acted_in(&store, NOW + number as i64)
            .expect("action");
    }
    let click = call(
        "s",
        MCP_ROUTE,
        "browser.interact",
        "https://site-1.example.com/buy?q=private",
    );
    click.acted_in(&store, NOW + 30).expect("action");
    let rows = strip::rows(&store, &[], NOW + 31).expect("strip");
    assert_eq!(rows.len(), 1);
    let actions = rows[0]["actions"].as_array().expect("actions");
    assert_eq!(actions.len(), strip::MAX_ACTIONS);
    assert_eq!(
        actions[0],
        json!({"verb": "act", "site": "https://site-1.example.com", "at": NOW + 30})
    );
    assert_eq!(rows[0]["read_sites"].as_array().map(Vec::len), Some(25));
    assert_eq!(rows[0]["act_sites"], json!([]));
    assert_eq!(rows[0]["browser"], "remote-debugging");
    assert_eq!(rows[0]["state"], "running");
    // Neither a path nor a query reaches the strip.
    let text = rows[0].to_string();
    assert!(!text.contains("private") && !text.contains("/buy") && !text.contains("/page"));
}

#[test]
fn the_strip_joins_the_hook_and_the_relay_of_one_session() {
    let store = store();
    pair(&store, "hook");
    let url = "https://shop.example.com/";
    call("hook", HOOK_ROUTE, "browser.navigation", url)
        .acted_in(&store, NOW)
        .expect("hook");
    call(&relay_key(), MCP_ROUTE, "browser.navigation", url)
        .acted_in(&store, NOW)
        .expect("relay");
    let rows = strip::rows(&store, &[], NOW).expect("strip");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["actions"].as_array().map(Vec::len), Some(1));
}

#[test]
fn the_strip_names_the_sites_a_session_may_act_on_from_its_grants() {
    let store = store();
    open("s", 1).acted_in(&store, NOW).expect("action");
    let site = guard_policy_snapshot::digest_bytes(b"https://site-1.example.com");
    let ours = format!("browser-grant:v2:driver:session:s:site:{site}");
    let other = format!("browser-grant:v2:driver:session:t:site:{site}");
    let rows = strip::rows(&store, std::slice::from_ref(&other), NOW).expect("strip");
    assert_eq!(rows[0]["act_sites"], json!([]));
    let rows = strip::rows(&store, std::slice::from_ref(&ours), NOW).expect("strip");
    assert_eq!(rows[0]["act_sites"], json!(["https://site-1.example.com"]));
    let names = BTreeSet::from(["s".to_owned()]);
    assert!(strip::grants_session(&ours, &names));
    assert!(!strip::grants_session(&other, &names));
}

#[test]
fn the_strip_lists_only_this_sessions_unanswered_asks() {
    let store = store();
    open("s", 1).acted_in(&store, NOW).expect("action");
    store
        .execute_batch(
            "create table approval_requests (status text, browser_intent_json text, created_at text)",
        )
        .expect("approvals");
    let mut filed = intent("browser.interact", "https://pay.example.com/");
    for (status, session) in [("pending", "s"), ("allowed", "s"), ("pending", "t")] {
        filed["session_ref_digest"] = json!(session);
        store
            .execute(
                "insert into approval_requests values (?1, ?2, '2026-01-01T00:00:00Z')",
                params![status, filed.to_string()],
            )
            .expect("ask");
    }
    // Newer asks of other sessions do not push this one out.
    filed["session_ref_digest"] = json!("t");
    for _ in 0..250 {
        store
            .execute(
                "insert into approval_requests values ('pending', ?1, '2026-01-02T00:00:00Z')",
                params![filed.to_string()],
            )
            .expect("ask");
    }
    let rows = strip::rows(&store, &[], NOW).expect("strip");
    assert_eq!(
        rows[0]["asks"],
        json!([{"verb": "act", "site": "https://pay.example.com", "at": "2026-01-01T00:00:00Z"}])
    );
}

#[test]
fn the_protocol_relay_asks_about_its_own_session_and_a_later_stop_of_all() {
    let home = tempfile::tempdir().unwrap();
    let file = home.path().join(crate::local_store_read::STORE_FILE_NAME);
    let stopped =
        |key: &str, stops: i64| super::relay::stopped(home.path(), Some(key), Some(stops));
    assert!(!stopped("own", 0), "no store yet");
    let connection = Connection::open(file).unwrap();
    prepare(&connection).unwrap();
    let change = |key: &str, change: Change<'_>, now: i64| {
        control::apply(&connection, key, "codex", change, now).unwrap();
    };
    let pause = Change::Pause {
        cause: Cause::User,
        site: None,
    };
    change("own", pause, NOW);
    assert!(!stopped("own", 0), "a pause keeps the connection");
    change("own", Change::Stop, NOW);
    assert!(stopped("own", 0));
    assert!(!stopped("other", 0));
    change(control::EVERY_SESSION, Change::Stop, NOW + 5);
    assert!(stopped("other", 0));
    assert!(!stopped("later", 1), "a relay started after it runs");
}

#[test]
fn a_cloud_browser_is_listed_with_the_provider_that_runs_it() {
    let store = store();
    let mut stored = intent("browser.navigation", "https://site-1.example.com/page");
    stored["mcp_server_name"] = json!("browserbase");
    stored["mcp_tool_name"] = json!("navigate");
    Call::of(
        Path::new("unused"),
        "s".to_owned(),
        "codex",
        MCP_ROUTE,
        &stored,
        &Map::new(),
        None,
    )
    .expect("call")
    .acted_in(&store, NOW)
    .expect("action");
    let rows = strip::rows(&store, &[], NOW + 1).expect("strip");
    assert_eq!(rows[0]["browser"], "provider");
    assert_eq!(rows[0]["provider"], "Browserbase");
}
