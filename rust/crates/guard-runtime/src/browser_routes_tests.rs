use guard_contracts::BrowserProfileModeV1;
use rusqlite::{params, Connection};
use serde_json::{json, Value};

use super::*;
use crate::browser_session_store::{
    ensure_browser_session_schema, record_browser_session, BrowserSessionObservation,
};
use crate::provider_integration_proof::PROOF_TTL_MS;

/// 2027-01-15T08:00:00Z.
const NOW_UNIX: i64 = 1_800_000_000;
const NOW_MS: u64 = 1_800_000_000_000;
const ORIGIN: &str = "https://shop.example.test";

fn digest_of(byte: char) -> String {
    byte.to_string().repeat(64)
}

fn store() -> Connection {
    let connection = Connection::open_in_memory().expect("store");
    connection
        .execute_batch(
            "create table policy_decisions (
               decision_id integer primary key, harness text not null, scope text not null,
               artifact_id text, action text not null, artifact_hash text, workspace text,
               publisher text, source text not null, reason text, owner text,
               created_at text not null, updated_at text not null, expires_at text);",
        )
        .expect("policy table");
    ensure_browser_session_schema(&connection).expect("session schema");
    connection
}

fn record_session(connection: &Connection, origin: Option<&str>, mode: BrowserProfileModeV1) {
    let session = digest_of('a');
    let harness_session = digest_of('b');
    let driver = digest_of('c');
    record_browser_session(
        connection,
        &BrowserSessionObservation {
            session_digest: &session,
            harness: "codex",
            harness_session_digest: &harness_session,
            driver_identity_hash: &driver,
            profile_mode: mode,
            origin,
            debugging_port: Some(9222),
            now_unix: NOW_UNIX - 60,
        },
    )
    .expect("record");
}

fn file_grant(connection: &Connection, artifact_id: &str, expires_at: Option<&str>) -> i64 {
    file_row(connection, artifact_id, expires_at, "allow", GRANT_SOURCE)
}

fn file_row(
    connection: &Connection,
    artifact_id: &str,
    expires_at: Option<&str>,
    action: &str,
    source: &str,
) -> i64 {
    connection
        .execute(
            "insert into policy_decisions (harness, scope, artifact_id, action, source, \
             created_at, updated_at, expires_at) values ('codex', 'artifact', ?1, ?2, ?3, \
             '2027-01-15T07:00:00+00:00', '2027-01-15T07:00:00+00:00', ?4)",
            params![artifact_id, action, source, expires_at],
        )
        .expect("grant");
    connection.last_insert_rowid()
}

fn site_selector() -> String {
    let origin = guard_policy_snapshot::digest_bytes(ORIGIN.as_bytes());
    format!(
        "browser-grant:v2:{}:site:{origin}:category:browser_navigation",
        digest_of('c')
    )
}

fn run(
    ledger: &mut ProofLedger,
    connection: &Connection,
    method: &str,
    path: &str,
    body: Value,
) -> Step {
    let context = BrowserContext {
        connection,
        now_ms: NOW_MS,
    };
    let bytes = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(&body).expect("body")
    };
    answer(ledger, &context, method, path, &bytes).expect("owned route")
}

fn done(step: Step) -> RouteAnswer {
    match step {
        Step::Done(answer) => answer,
        other => panic!("unexpected step {other:?}"),
    }
}

#[test]
fn owns_only_the_browser_routes() {
    assert!(owns("GET", "/v1/browser/sessions"));
    assert!(owns("GET", "/v1/browser/grants"));
    assert!(owns("POST", "/v1/browser/grants/revoke/preview"));
    assert!(owns("POST", "/v1/browser/grants/revoke"));
    assert!(!owns("POST", "/v1/browser/sessions"));
    assert!(!owns("GET", "/v1/browser/grants/revoke"));
    assert!(owns("GET", "/v1/browser/sites"));
    assert!(owns("POST", "/v1/browser/sites/forget/preview"));
    assert!(owns("POST", "/v1/browser/sites/forget"));
    assert!(owns("POST", "/v1/browser/sites/block/preview"));
    assert!(owns("POST", "/v1/browser/sites/block"));
    assert!(!owns("GET", "/v1/browser/sites/block"));
    assert!(!owns("POST", "/v1/browser/sites"));
    assert!(owns("GET", "/v1/browser/drivers"));
    assert!(!owns("POST", "/v1/browser/drivers"));
    let connection = store();
    let context = BrowserContext {
        connection: &connection,
        now_ms: NOW_MS,
    };
    assert!(answer(&mut ProofLedger::new(), &context, "GET", "/v1/browser", b"").is_none());
}

#[test]
fn sessions_list_live_sessions_with_their_posture() {
    let connection = store();
    record_session(&connection, Some(ORIGIN), BrowserProfileModeV1::Shared);
    let answer = done(run(
        &mut ProofLedger::new(),
        &connection,
        "GET",
        "/v1/browser/sessions",
        Value::Null,
    ));
    assert_eq!(answer.status, 200);
    let session = &answer.body["sessions"][0];
    assert_eq!(session["session_digest"], json!(digest_of('a')));
    assert_eq!(session["profile_mode"], "shared");
    assert_eq!(session["shared_profile"], true);
    assert_eq!(session["current_origin"], ORIGIN);
    assert_eq!(session["debugging_ports"], json!([9222]));
}

#[test]
fn idle_sessions_are_not_listed() {
    let connection = store();
    record_session(&connection, Some(ORIGIN), BrowserProfileModeV1::Isolated);
    let context = BrowserContext {
        connection: &connection,
        now_ms: NOW_MS + 3 * 60 * 60 * 1_000,
    };
    let answer = done(
        answer(
            &mut ProofLedger::new(),
            &context,
            "GET",
            "/v1/browser/sessions",
            b"",
        )
        .expect("owned"),
    );
    assert_eq!(answer.body, json!({ "sessions": [] }));
}

#[test]
fn grants_list_live_browser_grants_only() {
    let connection = store();
    record_session(&connection, Some(ORIGIN), BrowserProfileModeV1::Dedicated);
    let site = file_grant(
        &connection,
        &site_selector(),
        Some("2027-01-15T08:15:00+00:00"),
    );
    let server = file_grant(&connection, "mcp-temporary-grant:v1:abc:server", None);
    file_grant(
        &connection,
        &site_selector(),
        Some("2027-01-15T07:59:00+00:00"),
    );
    file_row(&connection, &site_selector(), None, "block", GRANT_SOURCE);
    file_row(&connection, &site_selector(), None, "allow", "user");
    file_grant(&connection, "some-other-artifact", None);
    let answer = done(run(
        &mut ProofLedger::new(),
        &connection,
        "GET",
        "/v1/browser/grants",
        Value::Null,
    ));
    let grants = answer.body["grants"].as_array().expect("grants");
    let ids: Vec<i64> = grants
        .iter()
        .map(|grant| grant["decision_id"].as_i64().expect("id"))
        .collect();
    assert_eq!(ids, vec![server, site]);
    assert_eq!(grants[1]["target"], "site-category");
    assert_eq!(grants[1]["site"], ORIGIN);
    assert_eq!(grants[1]["category"], "browser_navigation");
    assert_eq!(grants[1]["remaining_seconds"], 900);
    assert_eq!(grants[0]["target"], "server");
    assert_eq!(grants[0]["site"], Value::Null);
    assert_eq!(grants[0]["remaining_seconds"], Value::Null);
}

#[test]
fn a_store_without_policy_rows_lists_no_grants() {
    let connection = Connection::open_in_memory().expect("store");
    ensure_browser_session_schema(&connection).expect("schema");
    let answer = done(run(
        &mut ProofLedger::new(),
        &connection,
        "GET",
        "/v1/browser/grants",
        Value::Null,
    ));
    assert_eq!(answer.body, json!({ "grants": [] }));
}

#[test]
fn grant_shapes_name_their_target() {
    let driver = digest_of('c');
    let shape = grant_shape("mcp-temporary-grant:v1:exact:ff");
    assert_eq!(shape.target, "exact");
    let group = format!("browser-grant:v2:{driver}:group:example");
    assert_eq!(grant_shape(&group).target, "site-group");
    let session = format!("browser-grant:v2:{driver}:session:s1:site:d1");
    let shape = grant_shape(&session);
    assert_eq!(shape.target, "session-site");
    assert_eq!(shape.origin_digest, Some("d1"));
    assert_eq!(grant_shape("browser-grant:v2:x:bogus").target, "unknown");
    assert_eq!(grant_shape("anything").target, "unknown");
}

fn preview(ledger: &mut ProofLedger, connection: &Connection, id: i64) -> String {
    let answer = done(run(
        ledger,
        connection,
        "POST",
        "/v1/browser/grants/revoke/preview",
        json!({ "decision_id": id }),
    ));
    assert_eq!(answer.status, 200, "{}", answer.body);
    answer.body["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned()
}

#[test]
fn a_previewed_revoke_names_the_row_once() {
    let connection = store();
    let id = file_grant(&connection, &site_selector(), None);
    let mut ledger = ProofLedger::new();
    let proof = preview(&mut ledger, &connection, id);
    let body = json!({ "decision_id": id, "proof": proof });
    let Step::Revoke(grant) = run(
        &mut ledger,
        &connection,
        "POST",
        "/v1/browser/grants/revoke",
        body.clone(),
    ) else {
        panic!("expected a revoke");
    };
    assert_eq!(grant.decision_id, id);
    assert_eq!(clear_filters(&grant)["decision_ids"], json!([id]));
    assert_eq!(clear_filters(&grant)["source"], GRANT_SOURCE);
    assert_eq!(revoked(&grant, Some(1)).body["revoked"], true);
    assert_eq!(revoked(&grant, None).status, 503);
    let again = done(run(
        &mut ledger,
        &connection,
        "POST",
        "/v1/browser/grants/revoke",
        body,
    ));
    assert_eq!(again.status, 403);
    assert_eq!(again.body["error"], PROOF_INVALID);
}

#[test]
fn a_grant_past_the_listed_rows_can_still_be_revoked() {
    let connection = store();
    let oldest = file_grant(&connection, &site_selector(), None);
    for _ in 0..MAX_LISTED {
        file_grant(&connection, &site_selector(), None);
    }
    let context = BrowserContext {
        connection: &connection,
        now_ms: NOW_MS,
    };
    let listed = live_grants(&context).expect("list");
    assert_eq!(listed.len(), MAX_LISTED);
    assert!(listed.iter().all(|grant| grant.decision_id != oldest));
    let mut ledger = ProofLedger::new();
    let proof = preview(&mut ledger, &connection, oldest);
    let Step::Revoke(grant) = run(
        &mut ledger,
        &connection,
        "POST",
        "/v1/browser/grants/revoke",
        json!({ "decision_id": oldest, "proof": proof }),
    ) else {
        panic!("expected a revoke");
    };
    assert_eq!(grant.decision_id, oldest);
}

#[test]
fn a_proof_for_another_grant_is_refused_and_spent() {
    let connection = store();
    let first = file_grant(&connection, &site_selector(), None);
    let second = file_grant(&connection, "mcp-temporary-grant:v1:abc:server", None);
    let mut ledger = ProofLedger::new();
    let proof = preview(&mut ledger, &connection, first);
    let refused = done(run(
        &mut ledger,
        &connection,
        "POST",
        "/v1/browser/grants/revoke",
        json!({ "decision_id": second, "proof": proof }),
    ));
    assert_eq!(refused.status, 403);
    assert_eq!(ledger.pending(), 0);
}

#[test]
fn a_revoke_of_a_missing_grant_discards_the_proof() {
    let connection = store();
    let id = file_grant(&connection, &site_selector(), None);
    let mut ledger = ProofLedger::new();
    let proof = preview(&mut ledger, &connection, id);
    connection
        .execute("delete from policy_decisions", [])
        .expect("delete");
    let missing = done(run(
        &mut ledger,
        &connection,
        "POST",
        "/v1/browser/grants/revoke",
        json!({ "decision_id": id, "proof": proof }),
    ));
    assert_eq!(missing.status, 404);
    assert_eq!(missing.body["error"], GRANT_NOT_FOUND);
    assert_eq!(ledger.pending(), 0);
}

#[test]
fn an_expired_proof_is_refused() {
    let connection = store();
    let id = file_grant(&connection, &site_selector(), None);
    let mut ledger = ProofLedger::new();
    let proof = preview(&mut ledger, &connection, id);
    let context = BrowserContext {
        connection: &connection,
        now_ms: NOW_MS + PROOF_TTL_MS,
    };
    let body = serde_json::to_vec(&json!({ "decision_id": id, "proof": proof })).expect("body");
    let refused = answer(
        &mut ledger,
        &context,
        "POST",
        "/v1/browser/grants/revoke",
        &body,
    )
    .expect("owned");
    assert_eq!(refused, Step::Done(error(403, PROOF_INVALID)));
}

#[test]
fn malformed_revoke_bodies_are_refused() {
    let connection = store();
    let id = file_grant(&connection, &site_selector(), None);
    let mut ledger = ProofLedger::new();
    for body in [
        json!({ "decision_id": id }),
        json!({ "decision_id": "1", "proof": "x" }),
        json!({ "decision_id": 0, "proof": "x" }),
        json!([id]),
    ] {
        let refused = done(run(
            &mut ledger,
            &connection,
            "POST",
            "/v1/browser/grants/revoke",
            body,
        ));
        assert_eq!(refused.status, 400);
    }
    let preview_missing = done(run(
        &mut ledger,
        &connection,
        "POST",
        "/v1/browser/grants/revoke/preview",
        json!({ "decision_id": id + 1 }),
    ));
    assert_eq!(preview_missing.status, 404);
    let oversized = vec![b' '; MAX_ROUTE_BODY_BYTES + 1];
    let context = BrowserContext {
        connection: &connection,
        now_ms: NOW_MS,
    };
    let refused = answer(
        &mut ledger,
        &context,
        "POST",
        "/v1/browser/grants/revoke/preview",
        &oversized,
    )
    .expect("owned");
    assert_eq!(refused, Step::Done(error(400, INVALID_REQUEST)));
}

#[test]
fn a_grant_unused_for_thirty_days_is_marked() {
    let connection = store();
    crate::browser_live::prepare(&connection).expect("tables");
    let day = 24 * 60 * 60;
    connection
        .execute(
            "update browser_grant_uses set last_unix = ?1",
            [NOW_UNIX - 90 * day],
        )
        .expect("tracking start");
    let used = "browser-grant:v2:driver:site:used";
    let left = "browser-grant:v2:driver:site:left";
    for selector in [used, left] {
        file_grant(&connection, selector, None);
    }
    connection
        .execute(
            "update policy_decisions set updated_at = '2026-11-01T08:00:00+00:00'",
            [],
        )
        .expect("saved long ago");
    connection
        .execute(
            "insert into browser_grant_uses (harness, selector, last_unix) values ('codex', ?1, ?2)",
            params![used, NOW_UNIX - 2 * day],
        )
        .expect("use");
    let ledger = &mut ProofLedger::default();
    let answer = done(run(ledger, &connection, "GET", GRANTS, json!({})));
    let rows = answer.body["grants"].as_array().expect("grants");
    assert_eq!(rows[0]["unused"], true);
    assert_eq!(rows[0]["unused_days"], 75);
    assert_eq!(rows[0]["last_used_unix"], Value::Null);
    assert_eq!(rows[1]["unused"], false);
    assert_eq!(rows[1]["last_used_unix"], NOW_UNIX - 2 * day);
}
