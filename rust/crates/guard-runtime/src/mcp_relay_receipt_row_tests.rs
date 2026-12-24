use serde_json::{json, Value};

use super::super::{compose, tests::record, Stamp};

/// A safe-alternative block of a browser click whose decision carried `intent`.
fn blocked_click(intent: Option<Value>) -> Value {
    let mut blocked = record("block", "policy-safe-alternative", "review");
    blocked["tool_name"] = json!("browser_click");
    blocked["params"] = json!({
        "name": "browser_click",
        "arguments": {"element": "Add to cart", "ref": "e4"},
    });
    blocked["arguments"] = json!({
        "format": "mapping",
        "entries": [["element", "Add to cart"], ["ref", "e4"]],
    });
    blocked["identity"]["artifact"]["artifact_id"] =
        json!("codex:project:playwright:browser_click");
    blocked["identity"]["artifact"]["name"] = json!("playwright:browser_click");
    blocked["review"] = json!({
        "redaction_level": "full",
        "approval_center_url": "http://127.0.0.1:4781",
    });
    if let Some(intent) = intent {
        blocked["review"]["browser_intent"] = intent;
    }
    blocked
}

fn composed(record: &Value) -> Option<Option<Value>> {
    let stamp = Stamp {
        receipt_id: "guard-receipt-00000000-0000-4000-8000-000000000000".to_owned(),
        device_id: "ffffffffffffffffffffffffffffffff".to_owned(),
        now: "2026-04-02T12:30:00+00:00".to_owned(),
        store_now: "2026-04-02T12:30:00.000000+00:00".to_owned(),
    };
    compose("/guard", record, &stamp).map(|(_, row)| row.map(|row| row["items"][0].clone()))
}

#[test]
fn a_silent_row_files_the_page_and_session_the_call_was_judged_on() {
    let intent = json!({
        "mcp_server_name": "playwright",
        "mcp_tool_name": "browser_click",
        "target_origin": "https://shop.example.test",
        "session_part": "relay-1",
        "first_visit_in_task": true,
    });
    let item = composed(&blocked_click(Some(intent.clone())))
        .unwrap()
        .expect("a silent row");
    for (key, value) in intent.as_object().unwrap() {
        assert_eq!(&item["browser_intent"][key], value, "{key}");
    }
    let envelope = &item["action_envelope_json"];
    assert_eq!(envelope["mcp_server"], "playwright");
    assert_eq!(envelope["mcp_tool"], "browser_click");
    assert_eq!(
        envelope["raw_payload_redacted"]["tool_input"]["element"],
        "Add to cart"
    );
}

#[test]
fn a_record_that_names_no_page_still_files_its_row() {
    let item = composed(&blocked_click(None)).unwrap().expect("a row");
    assert!(item["browser_intent"]["target_origin"]
        .as_str()
        .is_none_or(str::is_empty));
}

#[test]
fn a_record_whose_intent_is_not_an_object_is_refused() {
    assert!(composed(&blocked_click(Some(json!("https://shop.example.test")))).is_none());
}

/// Only the decision knows the session opened a public page first. A row without that category
/// would offer a site choice, and no site choice covers the retry.
#[test]
fn a_silent_row_keeps_the_risk_only_the_decision_found() {
    let mut blocked = blocked_click(Some(json!({"mcp_tool_name": "browser_click"})));
    blocked["decision"]["risk_categories"] = json!([
        "browser_interaction",
        "browser_local_after_public",
        "browser_interaction"
    ]);
    let item = composed(&blocked).unwrap().expect("a silent row");
    let filed: Vec<&str> = item["browser_intent"]["risk_categories"]
        .as_array()
        .expect("risk categories")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for wanted in ["browser_interaction", "browser_local_after_public"] {
        let count = filed.iter().filter(|found| **found == wanted).count();
        assert_eq!(count, 1, "{wanted} in {filed:?}");
    }
}

/// Some clients send a call's arguments as JSON text. The row names them as it does an object's.
#[test]
fn arguments_sent_as_json_text_are_named_on_the_row() {
    let mut blocked = blocked_click(Some(json!({
        "mcp_server_name": "playwright",
        "mcp_tool_name": "browser_click",
        "target_origin": "https://shop.example.test",
    })));
    let text = json!({"element": "Add to cart", "ref": "e4"}).to_string();
    blocked["params"]["arguments"] = json!(text);
    blocked["arguments"] = json!({"format": "json", "text": text});
    let item = composed(&blocked).unwrap().expect("a row");
    assert_eq!(
        item["action_envelope_json"]["raw_payload_redacted"]["tool_input"]["element"],
        "Add to cart"
    );
}
