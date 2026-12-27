use rusqlite::{params, Connection};
use serde_json::{json, Value};

use super::run_command;
use crate::local_store_read::STORE_FILE_NAME;

fn store(home: &std::path::Path) -> Connection {
    let connection = Connection::open(home.join(STORE_FILE_NAME)).unwrap();
    connection
        .execute_batch(
            "create table approval_requests (request_id text primary key, harness text, \
             policy_action text, status text, resolution_action text, created_at text, \
             browser_intent_json text, risk_summary text, action_envelope_json text)",
        )
        .unwrap();
    connection
}

fn insert(connection: &Connection, request_id: &str, created_at: &str, intent: Option<Value>) {
    connection
        .execute(
            "insert into approval_requests values (?1, 'claude-code', 'review', 'pending', \
             null, ?2, ?3, null, null)",
            params![
                request_id,
                created_at,
                intent.map(|intent| intent.to_string())
            ],
        )
        .unwrap();
}

fn interaction_intent() -> Value {
    json!({
        "intent": "browser.interact",
        "operation": "click",
        "mcp_server_name": "playwright",
        "mcp_tool_name": "browser_click",
        "target_domain": "shop.example.test",
        "profile_mode": "isolated",
        "sensitive_surface_flags": [],
        "risk_categories": ["browser_interaction", "browser_external_domain", "secret_access"],
    })
}

fn why(home: &std::path::Path, request_id: &str) -> Value {
    let request = json!({"guard_home": home.to_str().unwrap(), "request_id": request_id});
    run_command(request.to_string().as_bytes())
}

#[test]
fn a_stored_browser_review_names_its_rule_facts_and_reasons() {
    let home = tempfile::tempdir().unwrap();
    let connection = store(home.path());
    insert(
        &connection,
        "req-1",
        "2026-12-01T10:00:00Z",
        Some(interaction_intent()),
    );
    let reply = why(home.path(), "req-1");
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(reply["request_id"], "req-1");
    assert_eq!(reply["rule"]["action"], "review");
    assert_eq!(reply["rule"]["source"], "approval_requests.policy_action");
    let facts = reply["facts"].as_array().unwrap();
    let site = facts.iter().find(|fact| fact["name"] == "site").unwrap();
    assert_eq!(site["value"], "shop.example.test");
    assert_eq!(
        site["source"],
        "approval_requests.browser_intent_json.target_domain"
    );
    // An empty list is not a fact.
    assert!(facts
        .iter()
        .all(|fact| fact["name"] != "sensitive_surfaces"));
    let codes: Vec<&str> = reply["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|reason| reason["code"].as_str().unwrap())
        .collect();
    assert_eq!(codes, ["browser_interaction", "browser_external_domain"]);
    for reason in reply["reasons"].as_array().unwrap() {
        assert!(!reason["why"].as_str().unwrap().is_empty());
        assert!(!reason["quieter"].as_str().unwrap().is_empty());
    }
    assert_eq!(reply["other_codes"], json!(["secret_access"]));
}

#[test]
fn last_picks_the_newest_browser_review() {
    let home = tempfile::tempdir().unwrap();
    let connection = store(home.path());
    insert(
        &connection,
        "req-old",
        "2026-12-01T10:00:00Z",
        Some(interaction_intent()),
    );
    insert(
        &connection,
        "req-new",
        "2026-12-02T10:00:00Z",
        Some(interaction_intent()),
    );
    // A newer review that is not a browser call is skipped.
    insert(&connection, "req-shell", "2026-12-03T10:00:00Z", None);
    let reply = why(home.path(), "last");
    assert_eq!(reply["request_id"], "req-new", "{reply}");
}

#[test]
fn a_review_that_is_not_a_browser_call_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let connection = store(home.path());
    insert(&connection, "req-shell", "2026-12-03T10:00:00Z", None);
    let reply = why(home.path(), "req-shell");
    assert_eq!(reply["error"]["code"], "not_a_browser_call", "{reply}");
}

#[test]
fn a_missing_request_or_store_is_not_found() {
    let home = tempfile::tempdir().unwrap();
    assert_eq!(
        why(home.path(), "last")["error"]["code"],
        "request_not_found"
    );
    store(home.path());
    assert_eq!(
        why(home.path(), "req-9")["error"]["code"],
        "request_not_found"
    );
}

#[test]
fn a_bad_request_id_or_home_is_refused() {
    let home = tempfile::tempdir().unwrap();
    assert_eq!(
        why(home.path(), "a b")["error"]["code"],
        "request_id_invalid"
    );
    let request = json!({"guard_home": "relative", "request_id": "last"});
    let reply = run_command(request.to_string().as_bytes());
    assert_eq!(reply["error"]["code"], "guard_home_invalid");
}

#[test]
fn stored_text_loses_control_characters() {
    let home = tempfile::tempdir().unwrap();
    let connection = store(home.path());
    let mut intent = interaction_intent();
    intent["target_domain"] = json!("shop\u{1b}[31m.example.test");
    insert(&connection, "req-1", "2026-12-01T10:00:00Z", Some(intent));
    let reply = why(home.path(), "req-1");
    let facts = reply["facts"].as_array().unwrap();
    let site = facts.iter().find(|fact| fact["name"] == "site").unwrap();
    assert_eq!(site["value"], "shop[31m.example.test");
}

#[test]
fn a_site_taken_from_the_reported_page_is_shown_from_its_origin() {
    let home = tempfile::tempdir().unwrap();
    let connection = store(home.path());
    let mut intent = interaction_intent();
    let object = intent.as_object_mut().unwrap();
    object.remove("target_domain");
    object.insert(
        "target_origin".to_owned(),
        json!("https://shop.example.test"),
    );
    insert(&connection, "req-1", "2026-12-01T10:00:00Z", Some(intent));
    let reply = why(home.path(), "req-1");
    let facts = reply["facts"].as_array().unwrap();
    let site = facts.iter().find(|fact| fact["name"] == "site").unwrap();
    assert_eq!(site["value"], "https://shop.example.test");
    assert_eq!(
        site["source"],
        "approval_requests.browser_intent_json.target_origin"
    );
}

#[test]
fn a_site_never_shows_the_user_part_of_its_origin() {
    let home = tempfile::tempdir().unwrap();
    let connection = store(home.path());
    let mut intent = interaction_intent();
    let object = intent.as_object_mut().unwrap();
    object.remove("target_domain");
    object.insert(
        "target_origin".to_owned(),
        json!("https://someone:hunter2@shop.example.test:8443/cart?x=1"),
    );
    insert(&connection, "req-1", "2026-12-01T10:00:00Z", Some(intent));
    let reply = why(home.path(), "req-1");
    let facts = reply["facts"].as_array().unwrap();
    let site = facts.iter().find(|fact| fact["name"] == "site").unwrap();
    assert_eq!(site["value"], "https://shop.example.test:8443/cart?x=1");
    assert!(!reply.to_string().contains("hunter2"));
}

#[test]
fn a_user_part_longer_than_the_display_cut_is_still_removed() {
    let home = tempfile::tempdir().unwrap();
    let connection = store(home.path());
    let mut intent = interaction_intent();
    let object = intent.as_object_mut().unwrap();
    object.remove("target_domain");
    let user_part = "q".repeat(300);
    object.insert(
        "target_origin".to_owned(),
        json!(format!("https://someone:{user_part}@shop.example.test")),
    );
    insert(&connection, "req-1", "2026-12-01T10:00:00Z", Some(intent));
    let reply = why(home.path(), "req-1");
    let facts = reply["facts"].as_array().unwrap();
    let site = facts.iter().find(|fact| fact["name"] == "site").unwrap();
    assert_eq!(site["value"], "https://shop.example.test");
    assert_eq!(
        site["source"],
        "approval_requests.browser_intent_json.target_origin"
    );
    assert!(!reply.to_string().contains("qqqq"));
}

#[test]
fn a_site_with_a_backslash_shows_no_site() {
    let home = tempfile::tempdir().unwrap();
    let connection = store(home.path());
    let mut intent = interaction_intent();
    let object = intent.as_object_mut().unwrap();
    object.remove("target_domain");
    object.insert(
        "target_origin".to_owned(),
        json!("https://evil.example.test\\@shop.example.test"),
    );
    insert(&connection, "req-1", "2026-12-01T10:00:00Z", Some(intent));
    let reply = why(home.path(), "req-1");
    let facts = reply["facts"].as_array().unwrap();
    assert!(facts.iter().all(|fact| fact["name"] != "site"), "{facts:?}");
    assert!(!reply.to_string().contains("shop.example.test"));
}

fn hold(connection: &Connection, request_id: &str, envelope: &str) {
    connection
        .execute(
            "update approval_requests set action_envelope_json = ?2, risk_summary = \
             'Guard did not run this step. The address holds text from a workspace file.' \
             where request_id = ?1",
            params![request_id, envelope],
        )
        .unwrap();
}

#[test]
fn a_held_step_says_what_it_was_held_for_and_that_nobody_was_asked() {
    let home = tempfile::tempdir().unwrap();
    let connection = store(home.path());
    let at = "2026-12-01T10:00:00Z";
    insert(&connection, "req-1", at, Some(interaction_intent()));
    hold(&connection, "req-1", r#"{"browser_held": true}"#);
    // A web fetch has no browser facts. Its hold is explained all the same, and is the newest.
    insert(&connection, "req-2", "2026-12-01T11:00:00Z", None);
    hold(&connection, "req-2", r#"{"browser_held": true}"#);
    for id in ["req-1", "req-2", super::LAST] {
        let held = why(home.path(), id)["held"].clone();
        assert_eq!(held["why"], "The address holds text from a workspace file.");
        assert_eq!(held["interrupted"], false);
    }
    assert_eq!(why(home.path(), super::LAST)["request_id"], "req-2");
}

#[test]
fn a_held_step_offers_buttons_only_while_it_can_still_be_answered() {
    let home = tempfile::tempdir().unwrap();
    let connection = store(home.path());
    insert(&connection, "req-1", "2026-12-01T10:00:00Z", None);
    hold(&connection, "req-1", r#"{"browser_held": true}"#);
    for (status, action, opening) in [
        ("pending", None, "Open the Browser area"),
        ("resolved", Some("allow"), "You allowed this step."),
        ("resolved", Some("block"), "You blocked this step."),
        ("expired", None, "This step is too old to allow."),
    ] {
        connection
            .execute(
                "update approval_requests set status = ?1, resolution_action = ?2",
                params![status, action],
            )
            .unwrap();
        let held = why(home.path(), "req-1")["held"].clone();
        let change = held["change"].as_str().unwrap();
        assert!(change.starts_with(opening), "{status}: {change}");
    }
}

#[test]
fn only_guards_own_mark_makes_a_review_a_hold() {
    let home = tempfile::tempdir().unwrap();
    let connection = store(home.path());
    let at = "2026-12-01T10:00:00Z";
    insert(&connection, "req-1", at, Some(interaction_intent()));
    insert(&connection, "req-2", at, None);
    for envelope in ["not json", r#"{"arguments": {"browser_held": true}}"#] {
        hold(&connection, "req-1", envelope);
        hold(&connection, "req-2", envelope);
        assert_eq!(why(home.path(), "req-1")["held"], Value::Null);
        let other = why(home.path(), "req-2");
        assert_eq!(other["error"]["code"], "not_a_browser_call");
    }
}
