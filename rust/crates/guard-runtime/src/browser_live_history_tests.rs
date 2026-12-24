use rusqlite::{params, Connection};
use serde_json::Value;

use super::{add, count, forget, sessions, Outcome, Session, KEPT_SECONDS};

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

fn took(connection: &Connection, session: Session<'_>, step: &str, site: &str, now: i64) {
    let site = (!site.is_empty()).then_some(site);
    add(connection, session, Outcome::Took { step, site }, now).expect("step");
}

fn listed(connection: &Connection, now: i64) -> Vec<Value> {
    sessions(connection, now).expect("sessions")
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
        "Visited 4 sites, typed on 2, downloaded 1 file, 0 blocked."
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
    assert_eq!(forget(&store).expect("forget"), 2);
    assert!(listed(&store, NOW).is_empty());
    assert_eq!(count(&store).expect("count"), 0);
    assert_eq!(forget(&store).expect("again"), 0);
}
