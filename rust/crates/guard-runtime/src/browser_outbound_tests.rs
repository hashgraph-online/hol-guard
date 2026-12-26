//! No upload carries browsing data (BPN-T111).
//!
//! Every field that holds something about a page is filled with one marker, then each payload that
//! leaves the machine is built from it. A new browser field joins `browsing_fields`, so a projection
//! that starts to copy it fails here. `hol-guard browser report-prompt` stays the only export: it
//! prints a report for the person to send, and uploads nothing.

use guard_plugin_telemetry::ReportEntry;
use serde_json::{json, Map, Value};

use super::cloud_receipt_payload::cloud_sync_receipt_payloads;
use super::cloud_request_payload::cloud_safe_local_request_payload;

const MARKER: &str = "browsing-marker";
const LEVELS: [&str; 3] = ["none", "partial", "full"];

/// What the approval rows, receipts and list summaries keep about a page.
fn browsing_fields() -> Map<String, Value> {
    let address = format!("https://{MARKER}.example.test/{MARKER}");
    let intent = json!({
        "origin": address, "url": address, "page_title": MARKER, "session_ref_digest": MARKER,
        "typed_text": MARKER, "element_name": MARKER, "secret_name": MARKER,
    });
    let fields = json!({
        "browser_card": {
            "headline": MARKER, "site": MARKER, "origin": address, "step": {"element": MARKER},
            "files": [MARKER], "script": MARKER, "providers": [{"text": MARKER}],
        },
        "browser_burst_key": MARKER, "unknown_tool_name": MARKER, "browser_intent": intent,
        "browser_session": MARKER, "browser_grant": MARKER, "browser_history": [MARKER],
        "browser_sites": [MARKER], "current_page": address, "page_origin": address,
        "download_source": address,
    });
    match fields {
        Value::Object(fields) => fields,
        _ => unreachable!(),
    }
}

fn row(envelope: &Value) -> Map<String, Value> {
    let mut row = browsing_fields();
    let known = json!({
        "request_id": "request-1", "receipt_id": "receipt-1", "status": "pending",
        "harness": "claude-code", "artifact_id": "mcp:playwright/browser_navigate",
        "artifact_name": "browser_navigate", "artifact_type": "tool_call",
        "policy_action": "review", "policy_decision": "review",
        "changed_capabilities": ["runtime_tool_call"], "action_envelope_json": envelope,
    });
    row.extend(known.as_object().unwrap().clone());
    row
}

fn envelope() -> Value {
    let mut envelope = json!({
        "schema_version": 1, "harness": "claude-code", "tool_name": "browser_navigate",
        "mcp_server": "playwright", "mcp_tool": "browser_navigate",
        "tool_input": {"url": format!("https://{MARKER}.example.test/"), "text": MARKER},
    });
    envelope.as_object_mut().unwrap().extend(browsing_fields());
    envelope
}

#[test]
fn a_request_uploaded_for_review_carries_no_browsing_field() {
    for action_type in ["browser_action", "mcp_tool"] {
        let mut envelope = envelope();
        envelope["action_type"] = json!(action_type);
        for level in LEVELS {
            let payload = cloud_safe_local_request_payload(&row(&envelope), level, None).unwrap();
            assert_eq!(payload["artifact_name"], "browser_navigate");
            let wire = Value::Object(payload).to_string();
            assert!(!wire.contains(MARKER), "{action_type} {level}: {wire}");
        }
    }
}

#[test]
fn an_uploaded_receipt_carries_no_browsing_field() {
    for level in LEVELS {
        let args = json!({
            "device_id": "device", "device_name": "name", "redaction_level": level, "now": "now",
            "receipts": [row(&envelope())],
        });
        let wire = cloud_sync_receipt_payloads(&args).unwrap().to_string();
        assert!(wire.contains("receipt-1"));
        assert!(!wire.contains(MARKER), "{level}: {wire}");
    }
}

#[test]
fn the_weekly_plugin_count_has_four_fields_and_none_is_about_browsing() {
    let entry = ReportEntry {
        slug: "octo/pdf".to_owned(),
        runtime: "codex",
        version: None,
        key: "0".repeat(64),
    };
    let wire = serde_json::to_value(&entry).unwrap();
    let names: Vec<&String> = wire.as_object().unwrap().keys().collect();
    assert_eq!(names, ["key", "runtime", "slug", "version"]);
}
