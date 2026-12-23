use guard_contracts::BrowserProfileModeV1;
use rusqlite::{params, Connection};
use serde_json::{json, Value};

use super::*;
use crate::browser_session_store::{
    ensure_browser_session_schema, record_browser_session, BrowserSessionObservation,
};

/// 2027-01-15T08:00:00Z.
const NOW_UNIX: i64 = 1_800_000_000;
const NOW_MS: u64 = 1_800_000_000_000;
const ORIGIN: &str = "https://shop.example.test";
const OTHER: &str = "https://docs.other.test";
const GROUP: &str = "example.test";

fn digest_of(byte: char) -> String {
    byte.to_string().repeat(64)
}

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
    ensure_browser_session_schema(&connection).expect("session schema");
    connection
}

fn record_session(connection: &Connection, origin: &str) {
    let (session, harness_session, driver) = (digest_of('a'), digest_of('b'), digest_of('c'));
    record_browser_session(
        connection,
        &BrowserSessionObservation {
            session_digest: &session,
            harness: "codex",
            harness_session_digest: &harness_session,
            driver_identity_hash: &driver,
            profile_mode: BrowserProfileModeV1::Isolated,
            origin: Some(origin),
            debugging_port: None,
            now_unix: NOW_UNIX - 60,
        },
    )
    .expect("record");
}

fn file(connection: &Connection, harness: &str, artifact_id: &str, action: &str) -> i64 {
    file_full(
        connection,
        harness,
        artifact_id,
        action,
        "approval-gate",
        None,
    )
}

fn file_full(
    connection: &Connection,
    harness: &str,
    artifact_id: &str,
    action: &str,
    source: &str,
    expires_at: Option<&str>,
) -> i64 {
    connection
        .execute(
            "insert into policy_decisions (harness, scope, artifact_id, action, source, \
             created_at, updated_at, expires_at) values (?1, 'artifact', ?2, ?3, ?4, \
             '2027-01-15T07:00:00+00:00', '2027-01-15T07:00:00+00:00', ?5)",
            params![harness, artifact_id, action, source, expires_at],
        )
        .expect("row");
    connection.last_insert_rowid()
}

fn digest(text: &str) -> String {
    guard_policy_snapshot::digest_bytes(text.as_bytes())
}

fn grant(suffix: &str) -> String {
    format!("browser-grant:v2:{}:{suffix}", digest_of('c'))
}

fn verb_grant(origin: &str) -> String {
    grant(&format!(
        "site:{}:category:browser_navigation:verb:navigate:profile:isolated",
        digest(origin)
    ))
}

fn site_deny(origin: &str) -> String {
    format!("browser-deny:v1:site:{}", digest(origin))
}

fn group_deny(group: &str) -> String {
    format!("browser-deny:v1:group:{}", digest(group))
}

fn run(ledger: &mut ProofLedger, connection: &Connection, path: &str, body: Value) -> Step {
    let context = BrowserContext {
        connection,
        now_ms: NOW_MS,
    };
    let bytes = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(&body).expect("body")
    };
    answer(ledger, &context, path, &bytes)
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
        "/v1/browser/sites/forget/preview",
        json!({ "site": site }),
    ))
}

#[test]
fn the_list_shows_blocks_and_durable_allows_only() {
    let connection = store();
    record_session(&connection, ORIGIN);
    let verb = file(&connection, "codex", &verb_grant(ORIGIN), "allow");
    let deny = file(&connection, "claude-code", &site_deny(ORIGIN), "block");
    let group = file(&connection, "codex", &group_deny(GROUP), "block");
    file(
        &connection,
        "codex",
        &grant(&format!("site:{}", digest(ORIGIN))),
        "allow",
    );
    file(&connection, "codex", &site_deny(OTHER), "allow");
    file_full(
        &connection,
        "codex",
        &site_deny(OTHER),
        "block",
        "local",
        None,
    );
    let gone = Some("2027-01-15T07:30:00+00:00");
    file_full(
        &connection,
        "codex",
        &site_deny(OTHER),
        "block",
        "approval-gate",
        gone,
    );
    let answer = done(run(
        &mut ProofLedger::new(),
        &connection,
        "/v1/browser/sites",
        Value::Null,
    ));
    let sites = answer.body["sites"].as_array().expect("sites");
    let ids: Vec<i64> = sites
        .iter()
        .map(|s| s["decision_id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, vec![group, deny, verb]);
    assert_eq!(sites[0]["target"], "deny-site-group");
    assert_eq!(sites[0]["site_group"], GROUP);
    assert_eq!(sites[1]["target"], "deny-site");
    assert_eq!(sites[1]["decision"], "block");
    assert_eq!(sites[1]["site"], ORIGIN);
    assert_eq!(sites[1]["harness"], "claude-code");
    assert_eq!(sites[2]["target"], "site-verb");
    assert_eq!(sites[2]["decision"], "allow");
    assert_eq!(sites[2]["verb"], "navigate");
    assert_eq!(sites[2]["profile_mode"], "isolated");
}

#[test]
fn an_unnamed_site_is_listed_by_target_only() {
    let connection = store();
    file(&connection, "codex", &site_deny(OTHER), "block");
    let answer = done(run(
        &mut ProofLedger::new(),
        &connection,
        "/v1/browser/sites",
        Value::Null,
    ));
    assert_eq!(answer.body["sites"][0]["site"], Value::Null);
    assert_eq!(answer.body["sites"][0]["target"], "deny-site");
}

#[test]
fn an_origin_forget_takes_its_block_and_every_grant_on_it() {
    let connection = store();
    let deny = file(&connection, "codex", &site_deny(ORIGIN), "block");
    let verb = file(&connection, "cursor", &verb_grant(ORIGIN), "allow");
    let site = file(
        &connection,
        "codex",
        &grant(&format!("site:{}", digest(ORIGIN))),
        "allow",
    );
    let session = grant(&format!(
        "session:{}:site:{}",
        digest_of('d'),
        digest(ORIGIN)
    ));
    let session = file(&connection, "codex", &session, "allow");
    file(&connection, "codex", &group_deny(GROUP), "block");
    file(&connection, "codex", &site_deny(OTHER), "block");
    file(&connection, "codex", &verb_grant(OTHER), "allow");
    file_full(
        &connection,
        "codex",
        &site_deny(ORIGIN),
        "block",
        "local",
        None,
    );
    let mut ledger = ProofLedger::new();
    // Any spelling a browser loads names the one origin.
    let shown = preview(&mut ledger, &connection, "HTTPS://Shop.Example.Test:443/");
    assert_eq!(shown.status, 200, "{}", shown.body);
    assert_eq!(shown.body["site"], ORIGIN);
    assert_eq!(shown.body["nothing_remembered"], false);
    let ids: Vec<i64> = shown.body["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["decision_id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, vec![session, site, verb, deny]);
    let proof = shown.body["challenge"].as_str().unwrap().to_owned();
    let body = json!({ "site": ORIGIN, "proof": proof });
    let Step::Forget(forget) = run(&mut ledger, &connection, "/v1/browser/sites/forget", body)
    else {
        panic!("expected a forget");
    };
    assert_eq!(forget.site, ORIGIN);
    let filters = forget_filters(&forget);
    assert_eq!(filters["decision_ids"], json!([session, site, verb, deny]));
    assert_eq!(filters["source"], "approval-gate");
    assert_eq!(filters["scope"], "artifact");
    let answer = forgotten(&forget, Some(4));
    assert_eq!(answer.body["forgotten"], 4);
    assert_eq!(forgotten(&forget, None).status, 503);
    assert_eq!(ledger.pending(), 0);
}

#[test]
fn a_group_forget_takes_the_group_block_and_group_grants() {
    let connection = store();
    let deny = file(&connection, "codex", &group_deny(GROUP), "block");
    let grant_row = file(
        &connection,
        "codex",
        &grant(&format!("group:{}", digest(GROUP))),
        "allow",
    );
    file(&connection, "codex", &site_deny(ORIGIN), "block");
    let mut ledger = ProofLedger::new();
    let shown = preview(&mut ledger, &connection, "Example.Test.");
    assert_eq!(shown.body["site"], GROUP);
    let ids: Vec<i64> = shown.body["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["decision_id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, vec![grant_row, deny]);
}

#[test]
fn nothing_remembered_needs_no_proof_and_repeats() {
    let connection = store();
    file(&connection, "codex", &site_deny(OTHER), "block");
    let mut ledger = ProofLedger::new();
    let shown = preview(&mut ledger, &connection, ORIGIN);
    assert_eq!(shown.status, 200);
    assert_eq!(shown.body["nothing_remembered"], true);
    assert_eq!(shown.body["challenge"], Value::Null);
    assert_eq!(ledger.pending(), 0);
    for _ in 0..2 {
        let again = done(run(
            &mut ledger,
            &connection,
            "/v1/browser/sites/forget",
            json!({ "site": ORIGIN }),
        ));
        assert_eq!(again.status, 200);
        assert_eq!(again.body["nothing_remembered"], true);
        assert_eq!(again.body["forgotten"], 0);
    }
}

#[test]
fn a_row_filed_after_the_preview_refuses_the_forget_and_spends_the_proof() {
    let connection = store();
    file(&connection, "codex", &site_deny(ORIGIN), "block");
    let mut ledger = ProofLedger::new();
    let shown = preview(&mut ledger, &connection, ORIGIN);
    let proof = shown.body["challenge"].as_str().unwrap().to_owned();
    file(&connection, "codex", &verb_grant(ORIGIN), "allow");
    let body = json!({ "site": ORIGIN, "proof": proof });
    let refused = done(run(
        &mut ledger,
        &connection,
        "/v1/browser/sites/forget",
        body,
    ));
    assert_eq!(refused.status, 403);
    assert_eq!(refused.body["error"], PROOF_INVALID);
    assert_eq!(ledger.pending(), 0);
}

#[test]
fn a_proof_for_another_site_is_refused() {
    let connection = store();
    file(&connection, "codex", &site_deny(ORIGIN), "block");
    file(&connection, "codex", &site_deny(OTHER), "block");
    let mut ledger = ProofLedger::new();
    let shown = preview(&mut ledger, &connection, ORIGIN);
    let proof = shown.body["challenge"].as_str().unwrap().to_owned();
    let body = json!({ "site": OTHER, "proof": proof });
    let refused = done(run(
        &mut ledger,
        &connection,
        "/v1/browser/sites/forget",
        body,
    ));
    assert_eq!(refused.status, 403);
    assert_eq!(ledger.pending(), 0);
}

#[test]
fn malformed_forget_bodies_are_refused() {
    let connection = store();
    file(&connection, "codex", &site_deny(ORIGIN), "block");
    let mut ledger = ProofLedger::new();
    for body in [
        json!({}),
        json!({ "site": "" }),
        json!({ "site": 7 }),
        json!({ "site": "ftp://shop.example.test" }),
        json!({ "site": "example.test/path" }),
        json!({ "site": "shop example.test" }),
        json!({ "site": "x".repeat(MAX_SITE_CHARS + 1) }),
        json!([ORIGIN]),
    ] {
        let refused = done(run(
            &mut ledger,
            &connection,
            "/v1/browser/sites/forget/preview",
            body,
        ));
        assert_eq!(refused.status, 400, "{}", refused.body);
    }
    let missing_proof = done(run(
        &mut ledger,
        &connection,
        "/v1/browser/sites/forget",
        json!({ "site": ORIGIN }),
    ));
    assert_eq!(missing_proof.status, 400);
}

#[test]
fn a_store_without_policy_rows_remembers_nothing() {
    let connection = Connection::open_in_memory().expect("store");
    ensure_browser_session_schema(&connection).expect("schema");
    let answer = done(run(
        &mut ProofLedger::new(),
        &connection,
        "/v1/browser/sites",
        Value::Null,
    ));
    assert_eq!(answer.body, json!({ "sites": [], "prompt_counts": [] }));
}

#[test]
fn the_list_counts_prompts_for_named_sites_and_suggests_the_uncovered_grant() {
    let connection = store();
    record_session(&connection, ORIGIN);
    for code in ["browser.click", "browser.click", "browser.type"] {
        let Value::Object(intent) = json!({"target_origin": ORIGIN, "intent": code}) else {
            unreachable!()
        };
        crate::browser_prompt_stats::record_raised(&connection, Some(&intent));
    }
    let Value::Object(other) = json!({"target_origin": OTHER, "intent": "browser.click"}) else {
        unreachable!()
    };
    crate::browser_prompt_stats::record_raised(&connection, Some(&other));
    connection
        .execute("update browser_prompt_stats set allowed = raised", [])
        .expect("answer");
    let mut ledger = ProofLedger::new();
    let listed = done(run(
        &mut ledger,
        &connection,
        "/v1/browser/sites",
        Value::Null,
    ));
    let body = &listed.body;
    assert_eq!(
        body["prompt_counts"],
        json!([{"site": ORIGIN, "raised": 3, "allowed": 3, "denied": 0, "expired": 0,
            "suggest_site_grant": true}])
    );
    assert!(
        !body.to_string().contains(OTHER),
        "an origin no session names is not listed"
    );
    // A read-only grant covers no click or typing, so the suggestion stays.
    let reading = grant(&format!("session:s1:read:{}", digest(ORIGIN)));
    file(&connection, "codex", &reading, "allow");
    let read_only = done(run(
        &mut ledger,
        &connection,
        "/v1/browser/sites",
        Value::Null,
    ));
    assert_eq!(
        read_only.body["prompt_counts"][0]["suggest_site_grant"],
        true
    );
    file(&connection, "codex", &verb_grant(ORIGIN), "allow");
    let granted = done(run(
        &mut ledger,
        &connection,
        "/v1/browser/sites",
        Value::Null,
    ));
    assert_eq!(
        granted.body["prompt_counts"][0]["suggest_site_grant"],
        false
    );
}

#[test]
fn newer_grants_on_other_sites_do_not_hide_a_named_sites_grant() {
    let connection = store();
    record_session(&connection, ORIGIN);
    for _ in 0..3 {
        let Value::Object(intent) = json!({"target_origin": ORIGIN, "intent": "browser.click"})
        else {
            unreachable!()
        };
        crate::browser_prompt_stats::record_raised(&connection, Some(&intent));
    }
    connection
        .execute("update browser_prompt_stats set allowed = raised", [])
        .expect("answer");
    file(&connection, "codex", &verb_grant(ORIGIN), "allow");
    for index in 0..=MAX_FORGOTTEN {
        let origin = format!("https://h{index}.other.test");
        file(&connection, "codex", &verb_grant(&origin), "allow");
    }
    let mut ledger = ProofLedger::new();
    let listed = done(run(
        &mut ledger,
        &connection,
        "/v1/browser/sites",
        Value::Null,
    ));
    assert_eq!(listed.body["prompt_counts"][0]["suggest_site_grant"], false);
}
