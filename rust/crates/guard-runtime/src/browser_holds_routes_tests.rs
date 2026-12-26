use rusqlite::{params, Connection};
use serde_json::{json, Value};

use super::{forget_deleted_reports, HOLDS, WRONG};
use crate::browser_routes::{answer, BrowserContext, ProofLedger, Step};

const NOW_MS: u64 = 1_797_336_000_000;
const LEAVING: &str = "Guard did not run this step. This would send text from a page on \
     https://crm.example.test to https://paste.example.test. Leave out names, addresses, paths, \
     keys and copied text, then try again.";

fn store() -> Connection {
    let connection = Connection::open_in_memory().expect("store");
    connection
        .execute_batch(
            "create table approval_requests (request_id text primary key, harness text, \
             status text, resolution_action text, risk_summary text, created_at text, \
             action_envelope_json text, decision_v2_json text, risk_signals_json text, \
             browser_intent_json text)",
        )
        .expect("approval table");
    connection
}

fn file(connection: &Connection, id: &str, held: bool, status: &str, action: Option<&str>) {
    let mut envelope = json!({
        "tool_name": "WebFetch",
        "raw_payload_redacted": { "tool_input": {
            "url": "https://paste.example.test/?q=marisol@crm.example.test",
            "prompt": "Summarise it for Marisol",
        } },
    });
    if held {
        envelope["browser_held"] = json!(true);
    }
    connection
        .execute(
            "insert into approval_requests (request_id, harness, status, resolution_action, \
             risk_summary, created_at, action_envelope_json) \
             values (?1, 'claude-code', ?2, ?3, ?4, '2026-12-14T08:00:00+00:00', ?5)",
            params![id, status, action, LEAVING, envelope.to_string()],
        )
        .expect("approval row");
}

fn asked(connection: &Connection, method: &str, path: &str, body: &Value) -> (u16, Value) {
    let context = BrowserContext {
        connection,
        now_ms: NOW_MS,
    };
    let mut ledger = ProofLedger::new();
    let body = body.to_string();
    match answer(&mut ledger, &context, method, path, body.as_bytes()) {
        Some(Step::Done(answer)) => (answer.status, answer.body),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_list_names_each_held_step_and_why() {
    let connection = store();
    file(&connection, "held", true, "pending", None);
    file(&connection, "undone", true, "resolved", Some("allow"));
    file(&connection, "kept", true, "resolved", Some("block"));
    file(&connection, "old", true, "expired", None);
    file(&connection, "asked", false, "pending", None);
    let (status, body) = asked(&connection, "GET", HOLDS, &json!({}));
    assert_eq!(status, 200);
    let holds = body["holds"].as_array().expect("holds");
    let outcomes: Vec<_> = holds
        .iter()
        .map(|hold| (hold["request_id"].as_str(), hold["outcome"].as_str()))
        .collect();
    assert_eq!(
        outcomes,
        [
            (Some("held"), Some("held")),
            (Some("kept"), Some("blocked")),
            (Some("old"), Some("expired")),
            (Some("undone"), Some("allowed")),
        ]
    );
    assert_eq!(
        holds[0]["why"],
        "This would send text from a page on https://crm.example.test to \
         https://paste.example.test."
    );
    assert_eq!(holds[0]["report"], Value::Null);
}

#[test]
fn a_report_is_a_gate_row_with_every_value_masked() {
    let connection = store();
    file(&connection, "held", true, "pending", None);
    let (status, body) = asked(&connection, "POST", WRONG, &json!({"request_id": "held"}));
    assert_eq!(status, 200, "{body}");
    let row = &body["report"];
    assert_eq!(row["tool"], "WebFetch");
    assert_eq!(row["expect"], "allow");
    assert_eq!(row["state"], "private-text-seen");
    assert_eq!(row["arguments"]["url"], "https://site-a.example.test/");
    let text = body.to_string().to_lowercase();
    for value in ["marisol", "paste", "crm", "summarise"] {
        assert!(!text.contains(value), "{value} in {text}");
    }
    // It is kept on the device and shown with the step. Reporting allows nothing.
    let (_, listed) = asked(&connection, "GET", HOLDS, &json!({}));
    assert_eq!(&listed["holds"][0]["report"], row);
    assert_eq!(listed["holds"][0]["outcome"], "held");
}

#[test]
fn only_a_held_step_can_be_reported() {
    let connection = store();
    file(&connection, "asked", false, "pending", None);
    for (body, expected) in [
        (json!({"request_id": "asked"}), 404),
        (json!({"request_id": "nothing"}), 404),
        (json!({"request_id": "a b"}), 400),
        (json!({"request_id": "asked", "allow": true}), 400),
    ] {
        assert_eq!(
            asked(&connection, "POST", WRONG, &body).0,
            expected,
            "{body}"
        );
    }
}

#[test]
fn a_report_goes_with_its_review() {
    let connection = store();
    file(&connection, "held", true, "pending", None);
    assert_eq!(forget_deleted_reports(&connection), Ok(0));
    asked(&connection, "POST", WRONG, &json!({"request_id": "held"}));
    assert_eq!(forget_deleted_reports(&connection), Ok(0));
    connection
        .execute("delete from approval_requests", [])
        .expect("delete");
    assert_eq!(forget_deleted_reports(&connection), Ok(1));
}
