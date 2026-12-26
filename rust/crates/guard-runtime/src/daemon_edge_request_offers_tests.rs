use serde_json::{json, Map, Value};

use super::attach;

fn attached(row: Value) -> Map<String, Value> {
    let Value::Object(mut row) = row else {
        panic!("a row is an object")
    };
    attach(&mut row);
    row
}

fn browser_intent(risks: Value) -> Value {
    json!({
        "version": 1,
        "intent": "browser.navigation",
        "operation": "navigate",
        "verb": "navigate",
        "target_origin": "https://shop.example.test",
        "target_domain": "shop.example.test",
        "site_group": "example.test",
        "mcp_server_name": "playwright",
        "mcp_server_identity_hash": "a1b2c3",
        "driver_identity_hash": "d".repeat(64),
        "risk_categories": risks,
    })
}

#[test]
fn a_browser_row_carries_what_the_card_may_allow_and_block() {
    let row = attached(json!({
        "browser_intent": browser_intent(json!(["browser_navigation", "browser_external_domain"])),
    }));
    let grant = &row["temporary_mcp_approval"];
    assert_eq!(grant["eligible"], json!(true));
    assert!(grant["allowed_targets"]
        .as_array()
        .unwrap()
        .contains(&json!("site-category")));
    assert_eq!(
        row["browser_site_deny"]["site"],
        json!("https://shop.example.test")
    );
    assert!(!row.contains_key("local_tool_approval"));
}

#[test]
fn a_risky_step_offers_no_grant_but_the_site_can_still_be_blocked() {
    let row = attached(json!({
        "browser_intent": browser_intent(json!(["browser_navigation", "browser_privileged"])),
    }));
    assert!(!row.contains_key("temporary_mcp_approval"));
    assert!(row.contains_key("browser_site_deny"));
}

#[test]
fn a_local_tool_row_carries_its_grant() {
    let entry = json!({
        "source": "trusted_local_tool",
        "eligible": true,
        "tool_name": "tsc",
        "tool_identity_hash": "a1".repeat(32),
        "capability": "read-only-inspect",
        "read_only_reason": "type check only",
        "trust_basis": "verified-files",
        "indefinite_allowed": false,
    });
    let row = attached(json!({"scanner_evidence": [entry]}));
    assert_eq!(row["local_tool_approval"]["tool_name"], json!("tsc"));
    assert!(!row.contains_key("temporary_mcp_approval"));
}

#[test]
fn a_row_with_nothing_to_offer_is_left_as_it_is() {
    for row in [
        json!({"request_id": "a"}),
        json!({"browser_intent": null, "scanner_evidence": []}),
        json!({"browser_intent": "x", "scanner_evidence": [{"source": "scanner"}]}),
    ] {
        assert_eq!(attached(row.clone()), *row.as_object().unwrap());
    }
}
