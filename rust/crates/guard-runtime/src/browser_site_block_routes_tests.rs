use rusqlite::{params, Connection};
use serde_json::{json, Value};

use super::*;
use crate::browser_routes::answer as route;
use crate::browser_site_deny::call_deny_selectors;

/// 2027-01-15T08:00:00Z.
const NOW_MS: u64 = 1_800_000_000_000;
const ORIGIN: &str = "https://shop.example.test";
const GROUP: &str = "example.test";

fn store() -> Connection {
    let connection = Connection::open_in_memory().expect("store");
    connection
        .execute_batch(
            "create table policy_decisions (
               decision_id integer primary key, harness text not null, scope text not null,
               artifact_id text, action text not null, source text not null,
               created_at text not null, updated_at text not null, expires_at text);",
        )
        .expect("policy table");
    connection
}

fn file(
    connection: &Connection,
    harness: &str,
    artifact_id: &str,
    source: &str,
    expires_at: Option<&str>,
) -> i64 {
    connection
        .execute(
            "insert into policy_decisions (harness, scope, artifact_id, action, source, \
             created_at, updated_at, expires_at) values (?1, 'artifact', ?2, 'block', ?3, \
             '2027-01-15T07:00:00+00:00', '2027-01-15T07:00:00+00:00', ?4)",
            params![harness, artifact_id, source, expires_at],
        )
        .expect("row");
    connection.last_insert_rowid()
}

fn run(ledger: &mut ProofLedger, connection: &Connection, path: &str, body: Value) -> Step {
    let context = BrowserContext {
        connection,
        now_ms: NOW_MS,
    };
    let bytes = serde_json::to_vec(&body).expect("body");
    route(ledger, &context, "POST", path, &bytes).expect("owned")
}

fn done(step: Step) -> RouteAnswer {
    match step {
        Step::Done(answer) => answer,
        other => panic!("unexpected step {other:?}"),
    }
}

fn preview(ledger: &mut ProofLedger, connection: &Connection, site: &str) -> RouteAnswer {
    done(run(
        ledger,
        connection,
        "/v1/browser/sites/block/preview",
        json!({ "site": site }),
    ))
}

fn challenge(answer: &RouteAnswer) -> String {
    assert_eq!(answer.status, 200, "{}", answer.body);
    answer.body["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned()
}

#[test]
fn the_routes_are_post_only() {
    assert!(owns("POST", "/v1/browser/sites/block/preview"));
    assert!(owns("POST", "/v1/browser/sites/block"));
    assert!(!owns("GET", "/v1/browser/sites/block"));
    assert!(!owns("POST", "/v1/browser/sites/blocks"));
}

#[test]
fn an_origin_block_files_the_selector_the_live_lookup_reads() {
    let connection = store();
    let mut ledger = ProofLedger::new();
    let shown = preview(&mut ledger, &connection, "HTTPS://Shop.Example.Test:443/");
    let proof = challenge(&shown);
    assert_eq!(shown.body["site"], ORIGIN);
    assert_eq!(shown.body["target"], "deny-site");
    assert_eq!(shown.body["already_blocked"], false);
    let body = json!({ "site": ORIGIN, "proof": proof });
    let Step::Block(block) = run(&mut ledger, &connection, "/v1/browser/sites/block", body) else {
        panic!("expected a block");
    };
    let live = call_deny_selectors(Some("https://shop.example.test/cart"), None);
    assert_eq!(block.artifact_id, live[0]);
    assert_eq!(block.target, "deny-site");
    let row = block_row(&block);
    assert_eq!(row["harness"], "*");
    assert_eq!(row["scope"], "artifact");
    assert_eq!(row["action"], "block");
    assert_eq!(row["source"], "approval-gate");
    assert_eq!(row["expires_at"], Value::Null);
    assert_eq!(row["artifact_id"], live[0]);
}

#[test]
fn a_group_block_covers_every_origin_of_the_group() {
    let connection = store();
    let mut ledger = ProofLedger::new();
    let shown = preview(&mut ledger, &connection, "Example.Test.");
    let proof = challenge(&shown);
    assert_eq!(shown.body["site"], GROUP);
    assert_eq!(shown.body["target"], "deny-site-group");
    let body = json!({ "site": GROUP, "proof": proof });
    let Step::Block(block) = run(&mut ledger, &connection, "/v1/browser/sites/block", body) else {
        panic!("expected a block");
    };
    for origin in ["https://docs.example.test", "http://example.test:8080"] {
        let live = call_deny_selectors(Some(origin), None);
        assert_eq!(block.artifact_id, live[1], "{origin}");
    }
}

#[test]
fn a_subdomain_is_not_a_site_group() {
    let connection = store();
    let refused = preview(&mut ProofLedger::new(), &connection, "docs.example.test");
    assert_eq!(refused.status, 400);
    assert_eq!(refused.body["error"], GROUP_NOT_REGISTRABLE);
}

#[test]
fn a_malformed_site_is_refused() {
    let connection = store();
    for site in [
        "",
        "ftp://example.test",
        "example.test/path",
        "user@example.test",
        "exa mple.test",
    ] {
        let refused = preview(&mut ProofLedger::new(), &connection, site);
        assert_eq!(refused.status, 400, "{site}");
    }
}

#[test]
fn an_existing_durable_block_answers_already_blocked() {
    let connection = store();
    let selector = call_deny_selectors(Some(ORIGIN), None)[0].clone();
    let id = file(&connection, "*", &selector, "approval-gate", None);
    let mut ledger = ProofLedger::new();
    let shown = preview(&mut ledger, &connection, ORIGIN);
    assert_eq!(shown.status, 200);
    assert_eq!(shown.body["already_blocked"], true);
    assert_eq!(shown.body["decision_id"], id);
    assert_eq!(shown.body["challenge"], Value::Null);
    let again = done(run(
        &mut ledger,
        &connection,
        "/v1/browser/sites/block",
        json!({ "site": ORIGIN }),
    ));
    assert_eq!(again.status, 200);
    assert_eq!(again.body["already_blocked"], true);
}

#[test]
fn a_card_block_for_one_harness_or_a_timed_block_still_previews() {
    let connection = store();
    let selector = call_deny_selectors(Some(ORIGIN), None)[0].clone();
    file(&connection, "codex", &selector, "approval-gate", None);
    file(
        &connection,
        "*",
        &selector,
        "approval-gate",
        Some("2027-01-15T09:00:00+00:00"),
    );
    file(&connection, "*", &selector, "remote", None);
    let shown = preview(&mut ProofLedger::new(), &connection, ORIGIN);
    assert_eq!(shown.body["already_blocked"], false);
    challenge(&shown);
}

#[test]
fn a_block_needs_the_proof_for_its_own_site() {
    let connection = store();
    let mut ledger = ProofLedger::new();
    let proof = challenge(&preview(&mut ledger, &connection, ORIGIN));
    let other = json!({ "site": "https://other.test", "proof": proof });
    let refused = done(run(
        &mut ledger,
        &connection,
        "/v1/browser/sites/block",
        other,
    ));
    assert_eq!(refused.status, 403);
    assert_eq!(refused.body["error"], PROOF_INVALID);
    // The refused block spent the proof.
    let body = json!({ "site": ORIGIN, "proof": proof });
    let spent = done(run(
        &mut ledger,
        &connection,
        "/v1/browser/sites/block",
        body,
    ));
    assert_eq!(spent.status, 403);
}

#[test]
fn a_block_without_a_proof_is_refused() {
    let connection = store();
    let refused = done(run(
        &mut ProofLedger::new(),
        &connection,
        "/v1/browser/sites/block",
        json!({ "site": ORIGIN }),
    ));
    assert_eq!(refused.status, 400);
}

#[test]
fn a_proof_is_spent_once() {
    let connection = store();
    let mut ledger = ProofLedger::new();
    let proof = challenge(&preview(&mut ledger, &connection, ORIGIN));
    let body = json!({ "site": ORIGIN, "proof": proof });
    assert!(matches!(
        run(
            &mut ledger,
            &connection,
            "/v1/browser/sites/block",
            body.clone()
        ),
        Step::Block(_)
    ));
    let again = done(run(
        &mut ledger,
        &connection,
        "/v1/browser/sites/block",
        body,
    ));
    assert_eq!(again.status, 403);
}

#[test]
fn the_answer_names_the_filed_row_or_the_failure() {
    let block = SiteBlock {
        site: ORIGIN.to_owned(),
        target: "deny-site",
        artifact_id: "browser-deny:v1:site:x".to_owned(),
    };
    let filed = blocked(&block, Some(7));
    assert_eq!(
        filed.body,
        json!({
            "site": ORIGIN,
            "target": "deny-site",
            "decision_id": 7,
            "already_blocked": false,
        })
    );
    let failed = blocked(&block, None);
    assert_eq!(failed.status, 503);
    assert_eq!(failed.body["error"], STORE_UNAVAILABLE);
}
