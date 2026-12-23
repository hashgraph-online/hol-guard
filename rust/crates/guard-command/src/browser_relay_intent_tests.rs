//! Relayed protocol commands as normalized browser intents (BP-T087).

use guard_contracts::{
    BrowserAutomationIntentV1, BrowserIntentV1, BrowserMcpArtifactV1, BrowserProfileModeV1,
};
use serde_json::{json, Value};

use super::*;
use crate::browser_mcp_intent::{browser_risk_facts, normalize_approval_intent};

fn artifact(server: &str, tool: &str, page: Option<&str>) -> BrowserMcpArtifactV1 {
    let mut metadata = json!({"server_name": server});
    if let Some(page) = page {
        metadata["browser_current_page_url"] = json!(page);
    }
    BrowserMcpArtifactV1 {
        name: format!("{server}:{tool}"),
        command: Some(tool.to_owned()),
        metadata: metadata.as_object().cloned().unwrap(),
    }
}

fn relayed(arguments: Value, page: Option<&str>) -> Option<BrowserAutomationIntentV1> {
    let artifact = artifact(RELAY_SERVER_NAME, RELAY_TOOL, page);
    normalize_approval_intent(&artifact, &arguments).expect("normalizes")
}

#[test]
fn a_relayed_navigation_is_a_navigation_to_its_destination() {
    for method in URL_BEARING {
        let intent = relayed(
            json!({"method": method, "params": {"url": "https://docs.example.test/guide?q=1"}}),
            Some("https://other.example.test/"),
        )
        .unwrap_or_else(|| panic!("{method}"));
        assert_eq!(intent.intent, BrowserIntentV1::Navigation, "{method}");
        assert_eq!(
            intent.target_origin.as_deref(),
            Some("https://docs.example.test"),
            "{method}"
        );
        assert_eq!(intent.profile_mode, BrowserProfileModeV1::RemoteDebugging);
        assert!(intent.sensitive_surface_flags.is_empty(), "{method}");
        assert_eq!(intent.mcp_server_name, RELAY_SERVER_NAME);
        assert_eq!(intent.operation, RELAY_TOOL);
    }
}

#[test]
fn only_a_command_that_takes_a_destination_reads_params_url() {
    // `Page.reload` takes no destination, so its `url` names no page the browser loads.
    let reload = relayed(
        json!({"method": "Page.reload", "params": {"url": "https://docs.example.test/"}}),
        None,
    )
    .unwrap();
    assert_eq!(reload.target_origin, None);
    assert_eq!(reload.intent, BrowserIntentV1::Privileged);
    // A screenshot acts on the page the browser reports.
    let screenshot = relayed(
        json!({"method": "Page.captureScreenshot", "params": {"url": "https://docs.example.test/"}}),
        Some("https://shop.example.test/cart"),
    )
    .unwrap();
    assert_eq!(screenshot.intent, BrowserIntentV1::Inspect);
    assert_eq!(
        screenshot.target_origin.as_deref(),
        Some("https://shop.example.test")
    );
}

#[test]
fn a_relayed_cookie_read_keeps_its_sensitive_surface() {
    let cookies = relayed(json!({"method": "Network.getCookies", "params": {}}), None).unwrap();
    assert!(!cookies.sensitive_surface_flags.is_empty());
    let script = relayed(
        json!({"method": "Runtime.evaluate", "params": {"expression": "document.title"}}),
        None,
    )
    .unwrap();
    assert_eq!(script.intent, BrowserIntentV1::Privileged);
}

#[test]
fn a_call_with_no_method_or_another_server_or_tool_is_not_relayed() {
    assert_eq!(relayed(json!({"params": {}}), None), None);
    assert_eq!(relayed(json!({"method": "", "params": {}}), None), None);
    for (server, tool) in [
        ("cdp-relay", RELAY_TOOL),
        (RELAY_SERVER_NAME, "evaluate"),
        ("notes", RELAY_TOOL),
    ] {
        let artifact = artifact(server, tool, None);
        let arguments = json!({"method": "Page.navigate", "params": {"url": "https://a.test/"}});
        assert_eq!(
            normalize_approval_intent(&artifact, &arguments).unwrap(),
            None,
            "{server} {tool}"
        );
        assert!(browser_risk_facts(&artifact, &arguments).is_none());
    }
}

#[test]
fn relayed_risk_facts_name_the_destination_and_a_shared_profile() {
    let artifact = artifact(RELAY_SERVER_NAME, RELAY_TOOL, None);
    let facts = browser_risk_facts(
        &artifact,
        &json!({"method": "Page.navigate", "params": {"url": "https://docs.example.test/a"}}),
    )
    .unwrap();
    assert_eq!(facts.intent, BrowserIntentV1::Navigation);
    assert_eq!(
        facts.destination.as_deref(),
        Some("https://docs.example.test/a")
    );
    assert!(facts.shared_profile);
    assert!(facts.external_domain);
    assert!(!facts.sensitive_surface);
    let cookies = browser_risk_facts(
        &artifact,
        &json!({"method": "Network.getCookies", "params": {}}),
    )
    .unwrap();
    assert!(cookies.sensitive_surface);
}

#[test]
fn a_page_load_that_sends_a_form_is_an_interaction_with_its_destination() {
    let load = |params: Value| relayed(json!({"method": "Page.navigate", "params": params}), None);
    let url = "https://shop.example.test/order";
    let form = load(json!({"url": url, "method": "POST"})).unwrap();
    assert_eq!(form.intent, BrowserIntentV1::Interact);
    assert_eq!(
        form.target_origin.as_deref(),
        Some("https://shop.example.test")
    );
    assert!(form.sensitive_surface_flags.is_empty());
    let read = load(json!({"url": url, "method": "GET"})).unwrap();
    assert_eq!(read.intent, BrowserIntentV1::Navigation);
    // With no address the form method changes nothing: it stays the unreadable navigation it was.
    let blind = load(json!({"method": "POST"})).unwrap();
    let bare = load(json!({})).unwrap();
    assert_eq!(blind.intent, bare.intent);
    assert_ne!(blind.intent, BrowserIntentV1::Interact);
    assert_eq!(blind.sensitive_surface_flags, bare.sensitive_surface_flags);
}

/// A relayed navigation's address sits inside `params`, so the special-address and script checks
/// read the parsed destination as well as top-level arguments.
#[test]
fn a_relayed_special_address_adds_its_categories() {
    let artifact = artifact(RELAY_SERVER_NAME, RELAY_TOOL, None);
    for (url, category) in [
        (
            "data:text/html,<p>x</p>",
            crate::browser_address::SPECIAL_ADDRESS_CATEGORY,
        ),
        (
            "chrome://settings/",
            crate::browser_address::SPECIAL_ADDRESS_CATEGORY,
        ),
        ("javascript:void(0)", "browser_privileged"),
    ] {
        let arguments = json!({"method": "Page.navigate", "params": {"url": url}});
        let categories =
            crate::mcp_tool_risk::evaluate_tool_risk(&artifact, &arguments).expect("evaluates");
        assert!(
            categories.iter().any(|name| name == category),
            "{url}: {categories:?}"
        );
    }
    let arguments =
        json!({"method": "Page.navigate", "params": {"url": "https://docs.example.test/"}});
    let categories = crate::mcp_tool_risk::evaluate_tool_risk(&artifact, &arguments).unwrap();
    assert!(
        !categories
            .iter()
            .any(|name| name == crate::browser_address::SPECIAL_ADDRESS_CATEGORY),
        "{categories:?}"
    );
}

#[test]
fn a_relayed_command_says_which_secret_it_moves() {
    let secret = Some(guard_contracts::BrowserSecretKindV1::SignInDetails);
    let signed_in = format!("https://{}:{}@shop.example.test/", "sam", "word");
    for (arguments, kind) in [
        (
            json!({"method": "Fetch.continueWithAuth", "params": {}}),
            secret,
        ),
        (
            json!({"method": "Page.navigate", "params": {"url": signed_in}}),
            secret,
        ),
        (
            json!({"method": "Page.navigate", "params": {"url": "https://shop.example.test/"}}),
            None,
        ),
    ] {
        assert_eq!(relayed(arguments.clone(), None).unwrap().secret_kind, kind);
        let facts = browser_risk_facts(&artifact(RELAY_SERVER_NAME, RELAY_TOOL, None), &arguments);
        assert_eq!(facts.unwrap().secret_kind, kind);
    }
}
