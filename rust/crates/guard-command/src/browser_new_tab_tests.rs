use guard_contracts::{
    BrowserAutomationIntentV1, BrowserIntentV1, BrowserMcpArtifactV1, BrowserVerbV1,
};
use serde_json::{json, Value};

use crate::browser_action_project::{
    project_browser_action, BrowserProjection, BrowserProjectionContext,
};
use crate::browser_driver_match::{match_browser_driver, BrowserToolCallIdentity};
use crate::browser_first_party_drivers::first_party_browser_drivers;
use crate::browser_mcp_intent::{browser_risk_facts, normalize_approval_intent};

const PAGE: &str = "https://docs.example.test/guide";

fn artifact() -> BrowserMcpArtifactV1 {
    BrowserMcpArtifactV1 {
        name: "browser_tabs".to_owned(),
        command: Some("browser_tabs".to_owned()),
        metadata: json!({"server_name": "playwright",
            "browser_current_page_url": "https://start.example.test/"})
        .as_object()
        .cloned()
        .unwrap(),
    }
}

fn filed(arguments: &Value) -> BrowserAutomationIntentV1 {
    normalize_approval_intent(&artifact(), arguments)
        .expect("normalizes")
        .expect("browser intent")
}

fn projected(arguments: &Value) -> (BrowserVerbV1, BrowserIntentV1, Option<String>) {
    let call = BrowserToolCallIdentity {
        harness_tool_name: "mcp__playwright__browser_tabs",
        mcp_server_name: Some("playwright"),
        mcp_tool_name: Some("browser_tabs"),
        ..Default::default()
    };
    let matched = match_browser_driver(first_party_browser_drivers(), &call).expect("matches");
    let context = BrowserProjectionContext::default();
    match project_browser_action(&matched, arguments.as_object().unwrap(), &context) {
        BrowserProjection::Classified(action) => {
            (action.verb, action.intent, action.target.origin.clone())
        }
        BrowserProjection::Unclassified { .. } => panic!("unclassified"),
    }
}

#[test]
fn a_new_tab_at_an_address_is_checked_like_a_page_open() {
    let arguments = json!({"action": "new", "url": PAGE});
    let (verb, intent, origin) = projected(&arguments);
    assert_eq!(verb, BrowserVerbV1::Navigate);
    assert_eq!(intent, BrowserIntentV1::Navigation);
    assert_eq!(origin.as_deref(), Some("https://docs.example.test"));
    let filed = filed(&arguments);
    assert_eq!(filed.intent, BrowserIntentV1::Navigation);
    assert_eq!(filed.target_url.as_deref(), Some(PAGE));
    let facts = browser_risk_facts(&artifact(), &arguments).expect("facts");
    assert_eq!(facts.intent, BrowserIntentV1::Navigation);
    assert_eq!(facts.destination.as_deref(), Some(PAGE));
}

#[test]
fn a_tab_call_that_does_not_open_its_address_stays_privileged() {
    for arguments in [
        json!({"action": "select", "index": 1, "url": PAGE}),
        json!({"action": "close", "index": 1, "url": PAGE}),
        json!({"action": "list", "url": PAGE}),
        json!({"action": ["new"], "url": PAGE}),
        json!({"url": PAGE}),
        json!({"action": "new"}),
        json!({"action": "new", "url": " "}),
        // Only the tab tool's own `url` opens an address: another destination key never does.
        json!({"action": "new", "href": PAGE}),
    ] {
        let (verb, intent, _) = projected(&arguments);
        assert_eq!(verb, BrowserVerbV1::TabControl, "{arguments}");
        assert_eq!(intent, BrowserIntentV1::Privileged, "{arguments}");
        assert_eq!(
            filed(&arguments).intent,
            BrowserIntentV1::Privileged,
            "{arguments}"
        );
        let facts = browser_risk_facts(&artifact(), &arguments).expect("facts");
        assert_eq!(facts.intent, BrowserIntentV1::Privileged, "{arguments}");
    }
}

#[test]
fn a_new_tab_that_runs_a_script_is_not_a_plain_page_open() {
    let (_, intent, _) = projected(&json!({"action": "new", "url": "javascript:alert(1)"}));
    assert_eq!(intent, BrowserIntentV1::Privileged);
}

#[test]
fn a_new_tab_at_guards_own_page_is_still_found() {
    let own = json!({"action": "new", "url": "http://127.0.0.1:4781/requests/1"});
    let navigate = BrowserMcpArtifactV1 {
        command: Some("browser_navigate".to_owned()),
        ..artifact()
    };
    let tab = browser_risk_facts(&artifact(), &own).expect("facts");
    let page = browser_risk_facts(&navigate, &own).expect("facts");
    assert_eq!(tab.guard_origin, page.guard_origin);
    assert_eq!(tab.external_domain, page.external_domain);
}
