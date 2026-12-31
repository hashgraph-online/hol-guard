use rusqlite::{params, Connection};
use serde_json::{json, Value};

use super::*;
use crate::browser_live::history::{add, Outcome, Session};
use crate::browser_routes::GRANT_SOURCE;

const NOW: i64 = 1_900_000_000;

fn store() -> Connection {
    let store = Connection::open_in_memory().expect("store");
    browser_live::prepare(&store).expect("tables");
    crate::browser_notice_state::create_for_test(&store);
    store
        .execute_batch(
            "create table policy_decisions (decision_id integer primary key, harness text,
               scope text, artifact_id text, action text, source text, expires_at text,
               updated_at text)",
        )
        .expect("policy table");
    let step = Outcome::Took {
        step: "open",
        site: Some("https://a.example.com"),
    };
    let session = Session {
        key: "s",
        harness: "codex",
        route: "mcp",
        browser: "separate",
    };
    add(&store, session, step, NOW).expect("history");
    store
}

fn save(store: &Connection, selector: &str, action: &str) {
    store
        .execute(
            "insert into policy_decisions (harness, scope, artifact_id, action, source) \
             values ('codex', 'artifact', ?1, ?2, ?3)",
            params![selector, action, GRANT_SOURCE],
        )
        .expect("row");
}

fn send(ledger: &mut ProofLedger, store: &Connection, path: &str, body: Value) -> Step {
    let method = if path == HISTORY { "GET" } else { "POST" };
    assert!(owns(method, path));
    let context = BrowserContext {
        connection: store,
        now_ms: NOW as u64 * 1_000,
    };
    answer(ledger, &context, path, body.to_string().as_bytes())
}

fn done(step: Step) -> RouteAnswer {
    match step {
        Step::Done(answer) => answer,
        other => panic!("not an answer: {other:?}"),
    }
}

fn sessions(store: &Connection) -> usize {
    let answer = done(send(&mut ProofLedger::default(), store, HISTORY, json!({})));
    assert_eq!(answer.body["kept_days"], 30);
    answer.body["sessions"].as_array().expect("list").len()
}

fn proof(ledger: &mut ProofLedger, store: &Connection) -> String {
    let answer = done(send(ledger, store, DEVICE_PREVIEW, json!({})));
    assert_eq!(answer.status, 200);
    answer.body["challenge"].as_str().expect("proof").to_owned()
}

#[test]
fn the_history_is_listed_and_removed_at_once() {
    let store = store();
    let ledger = &mut ProofLedger::default();
    assert_eq!(sessions(&store), 1);
    let refused = done(send(ledger, &store, HISTORY_FORGET, json!({"site": "a"})));
    assert_eq!(refused.status, 400);
    assert_eq!(sessions(&store), 1);
    let answer = done(send(ledger, &store, HISTORY_FORGET, json!({})));
    assert_eq!(answer.body, json!({"sessions_forgotten": 1}));
    assert_eq!(sessions(&store), 0);
}

#[test]
fn forgetting_the_device_takes_every_grant_and_leaves_the_blocks() {
    let store = store();
    let ledger = &mut ProofLedger::default();
    save(&store, "browser-grant:v2:driver:always:d", "allow");
    save(&store, "browser-grant:v2:driver:site:d", "allow");
    save(&store, "browser-grant:v2:driver:site:e", "block");
    let preview = done(send(ledger, &store, DEVICE_PREVIEW, json!({})));
    assert_eq!(preview.body["grants"], 2);
    assert_eq!(preview.body["sessions"], 1);
    let body = json!({"proof": preview.body["challenge"]});
    let Step::ForgetDevice(forget) = send(ledger, &store, DEVICE_FORGET, body.clone()) else {
        panic!("not a forget");
    };
    assert_eq!((forget.sessions, forget.grants.len()), (1, 2));
    assert_eq!(sessions(&store), 0);
    let again = done(send(ledger, &store, DEVICE_FORGET, body));
    assert_eq!(again.status, 403);
}

#[test]
fn a_grant_saved_after_the_preview_needs_a_new_one() {
    let store = store();
    let ledger = &mut ProofLedger::default();
    let proof = proof(ledger, &store);
    save(&store, "browser-grant:v2:driver:always:d", "allow");
    let refused = done(send(ledger, &store, DEVICE_FORGET, json!({"proof": proof})));
    assert_eq!(refused.status, 403);
    assert_eq!(sessions(&store), 1);
}

#[test]
fn a_forget_without_its_proof_changes_nothing() {
    let store = store();
    let ledger = &mut ProofLedger::default();
    let missing = done(send(ledger, &store, DEVICE_FORGET, json!({})));
    assert_eq!(missing.status, 400);
    let proof = proof(ledger, &store);
    let extra = json!({"proof": proof, "all": true});
    assert_eq!(done(send(ledger, &store, DEVICE_FORGET, extra)).status, 400);
    let spent = done(send(ledger, &store, DEVICE_FORGET, json!({"proof": proof})));
    assert_eq!(spent.status, 403);
    assert_eq!(sessions(&store), 1);
}

#[test]
fn a_partial_forget_says_so() {
    let forget = DeviceForget {
        sessions: 3,
        grants: Vec::new(),
    };
    let purge = ProviderPurge {
        keys_deleted: 1,
        providers_forgotten: 1,
    };
    let whole = device_forgotten(&forget, &[Some(1), Some(1)], Some(0), Some(&purge));
    assert_eq!(whole.body["forgotten"], true);
    assert_eq!(whole.body["grants_removed"], 2);
    let left = device_forgotten(&forget, &[Some(1), None], Some(1), Some(&purge));
    assert_eq!(left.body["forgotten"], false);
    assert_eq!(left.body["grants_left"], 1);
    let keys = device_forgotten(&forget, &[], Some(0), None);
    assert_eq!(keys.body["forgotten"], false);
    assert_eq!(keys.body["providers_forgotten"], Value::Null);
    let unread = device_forgotten(&forget, &[Some(1)], None, Some(&purge));
    assert_eq!(unread.body["forgotten"], false);
    assert_eq!(unread.body["grants_left"], Value::Null);
}
