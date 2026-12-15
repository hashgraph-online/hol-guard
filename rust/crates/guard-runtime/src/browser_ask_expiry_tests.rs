use rusqlite::{params, Connection};
use serde_json::{json, Value};

use super::{ask_again, expired_asks, forget_deleted_asks, AgainRefused, ASK_AGAIN, EXPIRED_ASKS};
use crate::browser_routes::{answer, BrowserContext, ProofLedger, Step};
use crate::guard_store_storage_maintenance::expire_stale_pending_approvals;

const ORIGIN: &str = "https://shop-a.example.test";
const DRIVER: &str = "a3f1c2d4e5b6a7980a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7";
const NOW: &str = "2026-12-15T12:00:00+00:00";
const NOW_MS: u64 = 1_797_336_000_000;

fn intent() -> String {
    json!({
        "intent": "browser.navigation",
        "target_origin": ORIGIN,
        "driver_identity_hash": DRIVER,
    })
    .to_string()
}

fn store() -> Connection {
    let connection = Connection::open_in_memory().expect("store");
    connection
        .execute_batch(
            "create table approval_requests (request_id text primary key, harness text, \
             status text, resolution_action text, resolution_scope text, reason text, \
             resolved_at text, last_seen_at text, created_at text, browser_intent_json text, \
             queue_group_id text)",
        )
        .expect("approval table");
    connection
}

fn file(
    connection: &Connection,
    id: &str,
    status: &str,
    reason: Option<&str>,
    intent: Option<&str>,
) {
    let resolved = (status != "pending").then_some("2026-12-14T09:00:00+00:00");
    connection
        .execute(
            "insert into approval_requests (request_id, harness, status, reason, resolved_at, \
             last_seen_at, created_at, browser_intent_json, queue_group_id) \
             values (?1, 'claude-code', ?2, ?3, ?4, '2026-12-14T08:00:00+00:00', \
             '2026-12-14T08:00:00+00:00', ?5, ?1)",
            params![id, status, reason, resolved, intent],
        )
        .expect("approval row");
}

fn status(connection: &Connection, id: &str) -> (String, Option<String>, Option<String>) {
    connection
        .query_row(
            "select status, resolved_at, last_seen_at from approval_requests where request_id = ?1",
            params![id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("row")
}

fn route(connection: &Connection, method: &str, path: &str, body: &[u8]) -> (u16, Value) {
    let context = BrowserContext {
        connection,
        now_ms: NOW_MS,
    };
    match answer(&mut ProofLedger::new(), &context, method, path, body) {
        Some(Step::Done(answer)) => (answer.status, answer.body),
        other => panic!("unexpected step {other:?}"),
    }
}

#[test]
fn only_unanswered_browser_asks_are_listed() {
    let connection = store();
    let browser = intent();
    file(
        &connection,
        "expired-browser",
        "expired",
        None,
        Some(&browser),
    );
    file(
        &connection,
        "superseded-browser",
        "expired",
        Some("superseded_by_fresh_review:fresh-browser"),
        Some(&browser),
    );
    file(&connection, "expired-shell", "expired", None, None);
    file(
        &connection,
        "pending-browser",
        "pending",
        None,
        Some(&browser),
    );
    file(
        &connection,
        "answered-browser",
        "resolved",
        None,
        Some(&browser),
    );
    connection
        .execute(
            "update approval_requests set resolution_action = 'allow' \
             where request_id = 'answered-browser'",
            [],
        )
        .expect("answer");

    let asks = expired_asks(&connection, 10).expect("list");
    let ids: Vec<&str> = asks.iter().map(|ask| ask.request_id.as_str()).collect();
    assert_eq!(ids, ["expired-browser"]);
    assert_eq!(asks[0].intent, "browser.navigation");
    assert_eq!(asks[0].site.as_deref(), Some(ORIGIN));
    assert!(!asks[0].asked_again);
}

#[test]
fn asking_again_returns_the_card_to_the_queue_once() {
    let connection = store();
    file(
        &connection,
        "expired-browser",
        "expired",
        None,
        Some(&intent()),
    );

    assert_eq!(
        ask_again(&connection, "expired-browser", NOW).expect("again"),
        Ok(())
    );
    assert_eq!(
        status(&connection, "expired-browser"),
        ("pending".to_owned(), None, Some(NOW.to_owned()))
    );
    assert!(expired_asks(&connection, 10).expect("list").is_empty());

    // Nobody answers the second card either: it is listed, without the choice.
    let expired = expire_stale_pending_approvals(&connection, NOW, "2026-12-16T00:00:00+00:00", 10)
        .expect("maintenance");
    assert_eq!(expired, 1);
    let asks = expired_asks(&connection, 10).expect("list");
    assert_eq!(asks.len(), 1);
    assert!(asks[0].asked_again);
    assert_eq!(
        ask_again(&connection, "expired-browser", NOW).expect("again"),
        Err(AgainRefused::AlreadyAskedAgain)
    );
}

#[test]
fn only_an_unanswered_browser_ask_can_be_asked_again() {
    let connection = store();
    let browser = intent();
    file(
        &connection,
        "superseded-browser",
        "expired",
        Some("superseded_by_fresh_review:fresh-browser"),
        Some(&browser),
    );
    file(&connection, "expired-shell", "expired", None, None);
    file(
        &connection,
        "pending-browser",
        "pending",
        None,
        Some(&browser),
    );
    for id in [
        "superseded-browser",
        "expired-shell",
        "pending-browser",
        "missing",
    ] {
        assert_eq!(
            ask_again(&connection, id, NOW).expect("again"),
            Err(AgainRefused::NotFound),
            "{id}"
        );
    }
    assert_eq!(status(&connection, "expired-shell").0, "expired");
}

#[test]
fn an_expiry_is_counted_in_local_stats() {
    let connection = store();
    file(
        &connection,
        "pending-browser",
        "pending",
        None,
        Some(&intent()),
    );
    file(&connection, "pending-shell", "pending", None, None);

    let expired = expire_stale_pending_approvals(&connection, NOW, "2026-12-16T00:00:00+00:00", 10)
        .expect("maintenance");
    assert_eq!(expired, 2);
    let (raised, expired): (i64, i64) = connection
        .query_row(
            "select sum(raised), sum(expired) from browser_prompt_stats",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("stats");
    assert_eq!((raised, expired), (0, 1));
    let counts = crate::browser_prompt_counts::site_counts(&connection).expect("counts");
    assert_eq!(counts.values().map(|count| count.expired).sum::<i64>(), 1);
}

#[test]
fn an_old_stats_table_gains_the_expired_count() {
    let connection = store();
    connection
        .execute_batch(
            "create table browser_prompt_stats (site_digest text not null, \
             driver_digest text not null, intent text not null, \
             raised integer not null default 0, allowed integer not null default 0, \
             denied integer not null default 0, \
             primary key (site_digest, driver_digest, intent))",
        )
        .expect("old table");
    assert!(crate::browser_prompt_counts::site_counts(&connection)
        .expect("counts")
        .is_empty());
    file(
        &connection,
        "pending-browser",
        "pending",
        None,
        Some(&intent()),
    );
    expire_stale_pending_approvals(&connection, NOW, "2026-12-16T00:00:00+00:00", 10)
        .expect("maintenance");
    let counts = crate::browser_prompt_counts::site_counts(&connection).expect("counts");
    assert_eq!(counts.values().map(|count| count.expired).sum::<i64>(), 1);
}

#[test]
fn the_routes_list_and_ask_again() {
    let connection = store();
    file(
        &connection,
        "expired-browser",
        "expired",
        None,
        Some(&intent()),
    );

    let (code, body) = route(&connection, "GET", EXPIRED_ASKS, b"");
    assert_eq!(code, 200);
    assert_eq!(
        body,
        json!({"asks": [{
            "request_id": "expired-browser",
            "harness": "claude-code",
            "intent": "browser.navigation",
            "site": ORIGIN,
            "expired_at": "2026-12-14T09:00:00+00:00",
            "can_ask_again": true,
        }]})
    );

    let (code, body) = route(
        &connection,
        "POST",
        ASK_AGAIN,
        br#"{"request_id":"expired-browser"}"#,
    );
    assert_eq!(
        (code, body),
        (
            200,
            json!({"request_id": "expired-browser", "asked_again": true})
        )
    );
    assert_eq!(
        status(&connection, "expired-browser").2.as_deref(),
        Some(NOW)
    );

    let (code, _) = route(
        &connection,
        "POST",
        ASK_AGAIN,
        br#"{"request_id":"expired-browser"}"#,
    );
    assert_eq!(code, 404);
    for body in [
        &br#"{"request_id":"expired-browser","scope":"always"}"#[..],
        br#"{"request_id":"../x"}"#,
        br#"{}"#,
        b"not json",
    ] {
        assert_eq!(route(&connection, "POST", ASK_AGAIN, body).0, 400);
    }
    assert!(answer(
        &mut ProofLedger::new(),
        &BrowserContext {
            connection: &connection,
            now_ms: NOW_MS
        },
        "POST",
        EXPIRED_ASKS,
        b""
    )
    .is_none());
}

fn expired_stats(connection: &Connection) -> i64 {
    connection
        .query_row("select sum(expired) from browser_prompt_stats", [], |row| {
            row.get(0)
        })
        .expect("stats")
}

#[test]
fn a_newer_card_for_the_same_action_replaces_the_expired_one() {
    let connection = store();
    let browser = intent();
    file(&connection, "old-browser", "expired", None, Some(&browser));
    file(&connection, "new-browser", "pending", None, Some(&browser));
    file(&connection, "other-agent", "pending", None, Some(&browser));
    connection
        .execute_batch(
            "update approval_requests set queue_group_id = 'group-a'; \
             update approval_requests set created_at = '2026-12-14T10:00:00+00:00' \
             where request_id != 'old-browser'; \
             update approval_requests set harness = 'codex' where request_id = 'other-agent'",
        )
        .expect("group");

    assert!(expired_asks(&connection, 10).expect("list").is_empty());
    assert_eq!(
        ask_again(&connection, "old-browser", NOW).expect("again"),
        Err(AgainRefused::NotFound)
    );
    assert_eq!(status(&connection, "old-browser").0, "expired");

    // Another agent's card for the same action does not replace it.
    connection
        .execute(
            "delete from approval_requests where request_id = 'new-browser'",
            [],
        )
        .expect("delete");
    assert_eq!(expired_asks(&connection, 10).expect("list").len(), 1);
}

#[test]
fn a_card_asked_again_that_expires_again_is_counted_once() {
    let connection = store();
    file(&connection, "browser", "pending", None, Some(&intent()));
    expire_stale_pending_approvals(&connection, NOW, "2026-12-16T00:00:00+00:00", 10)
        .expect("maintenance");
    assert_eq!(expired_stats(&connection), 1);

    assert_eq!(
        ask_again(&connection, "browser", NOW).expect("again"),
        Ok(())
    );
    expire_stale_pending_approvals(&connection, NOW, "2026-12-16T00:00:00+00:00", 10)
        .expect("maintenance");
    assert_eq!(status(&connection, "browser").0, "expired");
    assert_eq!(expired_stats(&connection), 1);
}

#[test]
fn a_deleted_card_leaves_no_asked_again_mark() {
    let connection = store();
    file(&connection, "browser", "expired", None, Some(&intent()));
    file(&connection, "kept", "expired", None, Some(&intent()));
    assert_eq!(
        ask_again(&connection, "browser", NOW).expect("again"),
        Ok(())
    );
    assert_eq!(ask_again(&connection, "kept", NOW).expect("again"), Ok(()));
    connection
        .execute(
            "delete from approval_requests where request_id = 'browser'",
            [],
        )
        .expect("delete");

    assert_eq!(forget_deleted_asks(&connection).expect("forget"), 1);
    let marks: Vec<String> = connection
        .prepare("select request_id from browser_ask_again")
        .expect("marks")
        .query_map([], |row| row.get(0))
        .expect("rows")
        .collect::<Result<_, _>>()
        .expect("collect");
    assert_eq!(marks, vec!["kept".to_owned()]);
}
