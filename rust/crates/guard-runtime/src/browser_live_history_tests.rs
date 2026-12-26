use rusqlite::{params, Connection};
use serde_json::Value;

use super::{
    add, count, drop_expired, forget, forgets, forgotten_ms, sessions, Outcome, Session,
    KEPT_SECONDS, MAX_LISTED, MAX_SESSIONS, MAX_STEPS,
};

const NOW: i64 = 1_900_000_000;
const RELAY: &str = "0123456789abcdef0123456789abcdef";

fn store() -> Connection {
    let connection = Connection::open_in_memory().expect("store");
    super::super::prepare(&connection).expect("tables");
    connection
}

fn session<'a>(key: &'a str, route: &'a str) -> Session<'a> {
    Session {
        key,
        harness: "codex",
        route,
        browser: "separate",
    }
}

/// Pairs the hook session `hook` with the relay session and gives the relay session's key.
fn pair(store: &Connection) -> String {
    let relay = crate::browser_grant_scope::session_ref_digest(Some(RELAY)).expect("key");
    store
        .execute_batch(
            "create table guard_relay_session_pairs (
                relay_session text not null, session_ref_digest text not null,
                server_identity_hash text not null, expires_unix integer not null,
                primary key (relay_session, server_identity_hash))",
        )
        .expect("pairs");
    store
        .execute(
            "insert into guard_relay_session_pairs values (?1, 'hook', 'server', ?2)",
            params![RELAY, NOW + 60],
        )
        .expect("pair");
    relay
}

fn took(connection: &Connection, session: Session<'_>, step: &str, site: &str, now: i64) {
    let site = (!site.is_empty()).then_some(site);
    add(connection, session, Outcome::Took { step, site }, now).expect("step");
}

fn listed(connection: &Connection, now: i64) -> Vec<Value> {
    sessions(connection, now).expect("sessions").0
}

#[test]
fn a_session_reads_as_one_line() {
    let store = store();
    let own = session("s", "mcp");
    for site in ["a.example", "b.example", "c.example", "d.example"] {
        took(&store, own, "open", site, NOW);
    }
    took(&store, own, "type", "a.example", NOW);
    took(&store, own, "type", "a.example", NOW);
    took(&store, own, "type", "b.example", NOW);
    took(&store, own, "download", "b.example", NOW + 5);
    let rows = listed(&store, NOW + 5);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0]["summary"],
        "Visited 4 sites, typed on 2, 1 download, 0 blocked."
    );
    assert_eq!(rows[0]["first_unix"], NOW);
    assert_eq!(rows[0]["last_unix"], NOW + 5);
}

#[test]
fn a_blocked_call_is_counted_and_names_no_site() {
    let store = store();
    add(&store, session("s", "mcp"), Outcome::Blocked, NOW).expect("blocked");
    let rows = listed(&store, NOW);
    assert_eq!(rows[0]["summary"], "Visited 0 sites, 1 blocked.");
    assert_eq!(rows[0]["steps"], serde_json::json!([]));
}

#[test]
fn a_session_is_kept_for_thirty_days() {
    let store = store();
    took(&store, session("old", "mcp"), "open", "a.example", NOW);
    assert_eq!(listed(&store, NOW + KEPT_SECONDS - 1).len(), 1);
    assert!(listed(&store, NOW + KEPT_SECONDS).is_empty());
    let later = NOW + KEPT_SECONDS;
    took(&store, session("new", "mcp"), "open", "b.example", later);
    let left: i64 = store
        .query_row("select count(*) from browser_session_steps", [], |row| {
            row.get(0)
        })
        .expect("count");
    assert_eq!(left, 1);
}

#[test]
fn the_hook_and_the_relay_of_one_session_are_not_counted_twice() {
    let store = store();
    let relay = pair(&store);
    took(&store, session("hook", "hook"), "open", "a.example", NOW);
    took(&store, session(&relay, "mcp"), "open", "a.example", NOW);
    let rows = listed(&store, NOW);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["steps"][0]["times"], 1);
    assert_eq!(count(&store).expect("count"), 1);
}

#[test]
fn a_row_holds_only_steps_sites_counts_and_times() {
    let store = store();
    let columns = |table: &str| -> Vec<String> {
        let mut statement = store
            .prepare(&format!("select name from pragma_table_info('{table}')"))
            .expect("columns");
        let names = statement.query_map([], |row| row.get(0)).expect("names");
        names.collect::<Result<_, _>>().expect("names")
    };
    assert_eq!(
        columns("browser_session_history"),
        [
            "session_key",
            "joined",
            "harness",
            "route",
            "browser",
            "first_unix",
            "last_unix",
            "blocked"
        ]
    );
    assert_eq!(
        columns("browser_session_steps"),
        ["session_key", "step", "site", "times", "last_unix"]
    );
}

#[test]
fn forgetting_leaves_no_step_and_no_site() {
    let store = store();
    took(&store, session("s", "mcp"), "open", "a.example", NOW);
    took(&store, session("t", "mcp"), "open", "b.example", NOW);
    assert_eq!(forget(&store, NOW).expect("forget"), 2);
    assert!(listed(&store, NOW).is_empty());
    assert_eq!(count(&store).expect("count"), 0);
    assert_eq!(forget(&store, NOW).expect("again"), 0);
}

#[test]
fn a_call_the_hook_blocked_adds_to_those_the_relay_blocked() {
    let store = store();
    let relay = pair(&store);
    add(&store, session("hook", "hook"), Outcome::Blocked, NOW).expect("hook");
    add(&store, session(&relay, "mcp"), Outcome::Blocked, NOW).expect("relay");
    add(&store, session(&relay, "mcp"), Outcome::Blocked, NOW).expect("relay");
    let rows = listed(&store, NOW);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["summary"], "Visited 0 sites, 3 blocked.");
}

#[test]
fn sessions_past_the_longest_list_are_counted() {
    let store = store();
    for number in 0..MAX_LISTED + 3 {
        let key = format!("s{number}");
        took(&store, session(&key, "mcp"), "open", "a.example", NOW);
    }
    let (rows, older) = sessions(&store, NOW).expect("sessions");
    assert_eq!((rows.len(), older), (MAX_LISTED, 3));
}

#[test]
fn expired_sessions_go_without_another_browser_call() {
    let store = store();
    took(&store, session("s", "mcp"), "open", "a.example", NOW);
    drop_expired(&store, NOW + KEPT_SECONDS - 1).expect("sweep");
    assert_eq!(count(&store).expect("count"), 1);
    drop_expired(&store, NOW + KEPT_SECONDS).expect("sweep");
    assert_eq!(count(&store).expect("count"), 0);
    let untouched = Connection::open_in_memory().expect("store");
    drop_expired(&untouched, NOW).expect("a store with no history yet");
}

#[test]
fn forgetting_leaves_when_it_happened() {
    let store = store();
    assert_eq!(forgotten_ms(&store).expect("marker"), None);
    forget(&store, NOW).expect("forget");
    forget(&store, NOW + 5).expect("again");
    assert_eq!(forgotten_ms(&store).expect("marker"), Some(NOW + 5));
    assert_eq!(forgets(&store).expect("count"), Some(2));
    forget(&store, NOW + 5).expect("the same millisecond");
    assert_eq!(forgets(&store).expect("count"), Some(3));
}

#[test]
fn a_session_keeps_a_bounded_number_of_steps() {
    let store = store();
    let own = session("s", "mcp");
    for number in 0..MAX_STEPS + 5 {
        took(&store, own, "open", &format!("s{number}.example"), NOW);
    }
    // A step already listed is still counted.
    took(&store, own, "open", "s0.example", NOW + 1);
    let rows: i64 = store
        .query_row("select count(*) from browser_session_steps", [], |row| {
            row.get(0)
        })
        .expect("steps");
    assert_eq!(rows, MAX_STEPS);
    let times: i64 = store
        .query_row(
            "select times from browser_session_steps where site = 's0.example'",
            [],
            |row| row.get(0),
        )
        .expect("times");
    assert_eq!(times, 2);
}

#[test]
fn the_sessions_used_longest_ago_make_room() {
    let store = store();
    for number in 0..MAX_SESSIONS + 3 {
        let key = format!("s{number}");
        took(
            &store,
            session(&key, "mcp"),
            "open",
            "a.example",
            NOW + number,
        );
    }
    let kept = |table: &str| -> (i64, i64) {
        store
            .query_row(
                &format!("select count(*), sum(session_key in ('s0', 's1', 's2')) from {table}"),
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("rows")
    };
    assert_eq!(kept("browser_session_history"), (MAX_SESSIONS, 0));
    assert_eq!(kept("browser_session_steps"), (MAX_SESSIONS, 0));
}
