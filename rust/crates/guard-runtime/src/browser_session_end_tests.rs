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
fn a_store_without_the_sessions_grants_needs_no_daemon() {
    let home = tempfile::tempdir().expect("home");
    assert!(!has_grants(home.path(), SESSION));
}
