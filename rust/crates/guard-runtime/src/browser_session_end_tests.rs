use rusqlite::Connection;
use serde_json::json;

use super::*;
use crate::browser_routes::GRANT_SOURCE;

const SESSION: &str = "0123456789abcdef0123456789abcdef";
const OTHER: &str = "fedcba9876543210fedcba9876543210";

fn name(session: &str) -> String {
    crate::browser_grant_scope::session_ref_digest(Some(session)).expect("a name")
}

fn store(selectors: &[String]) -> Connection {
    let store = Connection::open_in_memory().expect("store");
    store
        .execute_batch(
            "create table policy_decisions (decision_id integer primary key, harness text,
               scope text, artifact_id text, action text, source text, expires_at text,
               updated_at text)",
        )
        .expect("policy table");
    for selector in selectors {
        store
            .execute(
                "insert into policy_decisions (harness, scope, artifact_id, action, source) \
                 values ('codex', 'artifact', ?1, 'allow', ?2)",
                [selector.as_str(), GRANT_SOURCE],
            )
            .expect("row");
    }
    store
}

#[test]
fn only_the_ended_sessions_grants_go() {
    let store = store(&[
        format!("browser-grant:v2:driver:session:{}:site:d", name(SESSION)),
        format!("browser-grant:v2:driver:own:session:{}", name(SESSION)),
        format!("browser-grant:v2:driver:session:{}:site:d", name(OTHER)),
        "browser-grant:v2:driver:always:d".to_owned(),
    ]);
    let context = BrowserContext {
        connection: &store,
        now_ms: 1_900_000_000_000,
    };
    let body = json!({ "session": SESSION }).to_string();
    let mut ids: Vec<i64> = grants(&context, body.as_bytes())
        .expect("grants")
        .iter()
        .map(|grant| grant.decision_id)
        .collect();
    ids.sort_unstable();
    assert_eq!(ids, [1, 2]);
}

#[test]
fn a_store_without_the_session_needs_no_daemon() {
    let home = tempfile::tempdir().expect("home");
    assert!(!left_something(home.path(), SESSION));
}

/// The ended relay leaves the strip and its pairing. The pause on it stays, and so does every other
/// session.
#[test]
fn the_ended_session_leaves_the_strip_and_its_pairing() {
    let home = tempfile::tempdir().expect("home");
    let path = home.path().join(crate::local_store_read::STORE_FILE_NAME);
    let store = Connection::open(path).expect("store");
    crate::browser_live::prepare(&store).expect("tables");
    store
        .execute_batch(
            "create table policy_decisions (decision_id integer primary key, harness text,
               scope text, artifact_id text, action text, source text, expires_at text,
               updated_at text);
             create table guard_relay_session_pairs (relay_session text not null,
               session_ref_digest text not null, server_identity_hash text not null,
               expires_unix integer not null)",
        )
        .expect("tables");
    let now = crate::browser_live::now_unix();
    for session in [SESSION, OTHER] {
        strip::seen(&store, &name(session), "codex", "mcp", "guard", now).expect("live row");
        store
            .execute(
                "insert into guard_relay_session_pairs values (?1, 'hook', 'server', ?2)",
                rusqlite::params![session, now + 60],
            )
            .expect("pair");
    }
    store
        .execute(
            "insert into browser_session_control \
             (session_key, harness, state, reason, changed_unix, joined) \
             values (?1, 'codex', 'paused', 'user', ?2, ?1)",
            rusqlite::params![name(SESSION), now],
        )
        .expect("pause");
    assert!(left_something(home.path(), SESSION));

    let context = BrowserContext {
        connection: &store,
        now_ms: u64::try_from(now).expect("time") * 1_000,
    };
    let body = json!({ "session": SESSION }).to_string();
    assert!(grants(&context, body.as_bytes())
        .expect("grants")
        .is_empty());

    assert!(!left_something(home.path(), SESSION));
    assert!(left_something(home.path(), OTHER));
    let paused: i64 = store
        .query_row("select count(*) from browser_session_control", [], |row| {
            row.get(0)
        })
        .expect("count");
    assert_eq!(paused, 1);
}

#[test]
fn an_ended_session_says_which_grants_are_left() {
    let answer = crate::browser_session_end::ended(&[Some(1), None, Some(1)]);
    assert_eq!(answer.body, json!({"grants_removed": 2, "grants_left": 1}));
}

/// The hook lists the harness session and saves its session-only answers under a name of its own.
#[test]
fn what_the_hook_kept_for_the_ended_session_goes_too() {
    let store = store(&[
        "browser-grant:v2:driver:session:hook:site:d".to_owned(),
        "browser-grant:v2:driver:session:other-hook:site:d".to_owned(),
    ]);
    crate::browser_live::prepare(&store).expect("tables");
    store
        .execute_batch(
            "create table guard_relay_session_pairs (relay_session text not null,
               session_ref_digest text not null, server_identity_hash text not null,
               expires_unix integer not null)",
        )
        .expect("pairs");
    let now = crate::browser_live::now_unix();
    for (session, hook) in [(SESSION, "hook"), (OTHER, "other-hook")] {
        strip::seen(&store, hook, "codex", "hook", "guard", now).expect("live row");
        store
            .execute(
                "insert into guard_relay_session_pairs values (?1, ?2, 'server', ?3)",
                rusqlite::params![session, hook, now + 60],
            )
            .expect("pair");
    }
    let context = BrowserContext {
        connection: &store,
        now_ms: u64::try_from(now).expect("time") * 1_000,
    };
    let body = json!({ "session": SESSION }).to_string();
    let ids: Vec<i64> = grants(&context, body.as_bytes())
        .expect("grants")
        .iter()
        .map(|grant| grant.decision_id)
        .collect();
    assert_eq!(ids, [1]);
    let left: Vec<String> = store
        .prepare("select session_key from browser_live_sessions")
        .and_then(|mut rows| rows.query_map([], |row| row.get(0))?.collect())
        .expect("rows");
    assert_eq!(left, ["other-hook"]);
}
