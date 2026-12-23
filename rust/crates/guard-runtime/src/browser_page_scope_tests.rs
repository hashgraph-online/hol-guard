use serde_json::{json, Map, Value};

use super::{page_origin, with_step_page};

const PAGE: Option<&str> = Some("https://shop.example.test/cart");

fn map(value: Value) -> Map<String, Value> {
    value.as_object().cloned().expect("object")
}

fn interact() -> Map<String, Value> {
    map(json!({"intent": "browser.interact", "operation": "browser_click"}))
}

#[test]
fn a_call_without_a_url_acts_on_the_page_origin() {
    let arguments = map(json!({"ref": "e12", "element": "Add to cart"}));
    assert_eq!(
        page_origin(&interact(), &arguments, PAGE).as_deref(),
        Some("https://shop.example.test")
    );
}

#[test]
fn a_call_with_its_own_url_is_decided_on_that_destination() {
    let navigate = map(json!({
        "intent": "browser.navigation",
        "target_url": "https://partner.example.invalid/",
        "target_origin": "https://partner.example.invalid",
    }));
    assert_eq!(page_origin(&navigate, &Map::new(), PAGE), None);
    // A URL the intent could not place on an origin is not given the page's.
    let relative = map(json!({"intent": "browser.interact", "target_url": "/checkout"}));
    assert_eq!(page_origin(&relative, &Map::new(), PAGE), None);
}

#[test]
fn a_navigation_without_a_url_has_no_known_destination() {
    let back = map(json!({"intent": "browser.navigation", "operation": "browser_navigate_back"}));
    assert_eq!(page_origin(&back, &Map::new(), PAGE), None);
}

#[test]
fn a_call_aimed_at_a_frame_has_no_known_origin() {
    for arguments in [
        json!({"ref": "f2e7", "element": "Pay"}),
        json!({"frameSelector": "iframe#checkout", "selector": "button"}),
        json!({"fields": [{"ref": "e3"}, {"ref": "f1e4"}]}),
        // A drag from the page into a frame, and from a frame onto the page.
        json!({"startRef": "e3", "endRef": "f1e4", "startElement": "Card"}),
        json!({"startRef": "f2e1", "endRef": "e9"}),
    ] {
        assert_eq!(
            page_origin(&interact(), &map(arguments.clone()), PAGE),
            None,
            "{arguments}"
        );
    }
}

#[test]
fn an_unknown_or_blank_page_gives_no_origin() {
    let arguments = map(json!({"ref": "e12"}));
    assert_eq!(page_origin(&interact(), &arguments, None), None);
    assert_eq!(
        page_origin(&interact(), &arguments, Some("about:blank")),
        None
    );
}

#[test]
fn a_page_that_is_not_a_web_page_names_no_site() {
    let arguments = map(json!({"ref": "e12"}));
    for url in [
        "file://fileserver.example.test/share/report.html",
        "chrome-extension://abcdefghijklmnop/popup.html",
        "chrome://settings/passwords",
        "ftp://files.example.test/pub/",
    ] {
        assert_eq!(
            page_origin(&interact(), &arguments, Some(url)),
            None,
            "{url}"
        );
    }
    assert!(page_origin(&interact(), &arguments, Some("HTTPS://Shop.example.test/")).is_some());
}

const CONSENT: &str = "https://id.example.test/oauth/consent";

fn click_metadata() -> Map<String, Value> {
    map(json!({
        "server_name": "playwright",
        "mcp_tool_identity": {"tool_name": "browser_click"},
    }))
}

fn click(metadata: Map<String, Value>) -> guard_contracts::BrowserMcpArtifactV1 {
    guard_contracts::BrowserMcpArtifactV1 {
        name: "playwright:browser_click".to_owned(),
        command: Some("browser_click".to_owned()),
        metadata,
    }
}

fn high_stakes(metadata: Map<String, Value>, arguments: &Value) -> bool {
    guard_command::mcp_tool_risk::evaluate_tool_risk(&click(metadata), arguments)
        .unwrap()
        .iter()
        .any(|risk| risk == guard_command::browser_step_kind::HIGH_STAKES_STEP_CATEGORY)
}

/// BPN-T042: a click on "Allow" on a consent page the relay reports carries the high-stakes
/// category, so a site grant does not cover it.
#[test]
fn a_consent_click_on_the_relay_page_is_high_stakes() {
    let arguments = json!({"element": "Allow", "ref": "e2"});
    let paged = with_step_page(&click_metadata(), &map(arguments.clone()), Some(CONSENT));
    assert!(high_stakes(paged, &arguments));
    assert!(!high_stakes(click_metadata(), &arguments));
}

/// A frame may belong to another site, so a click inside one is not read on the top page.
#[test]
fn a_frame_click_is_not_read_on_the_top_page() {
    for arguments in [
        json!({"element": "Allow", "ref": "f2e7"}),
        json!({"element": "Allow", "frameSelector": "iframe#widget"}),
    ] {
        let paged = with_step_page(&click_metadata(), &map(arguments.clone()), Some(CONSENT));
        assert_eq!(paged, click_metadata(), "{arguments}");
        assert!(!high_stakes(paged, &arguments), "{arguments}");
    }
}

/// The step page reaches step detection alone. A routine click keeps the intent it had, so every
/// approval saved for it before still matches.
#[test]
fn the_step_page_changes_no_routine_intent() {
    let arguments = json!({"element": "Next", "ref": "e2"});
    let mapping = map(arguments.clone());
    assert_eq!(
        with_step_page(&click_metadata(), &mapping, None),
        click_metadata()
    );
    assert_eq!(
        with_step_page(&click_metadata(), &mapping, Some("")),
        click_metadata()
    );
    let paged = with_step_page(&click_metadata(), &mapping, PAGE);
    assert_ne!(paged, click_metadata());
    let typed: guard_contracts::McpToolArgumentsV1 = serde_json::from_value(json!({
        "format": "mapping",
        "entries": [["element", "Next"], ["ref", "e2"]],
    }))
    .unwrap();
    let intent = |metadata| {
        let intent =
            crate::mcp_tool_policy_grants::normalized_browser_intent(&click(metadata), &typed)
                .unwrap()
                .expect("browser intent");
        serde_json::to_value(intent).unwrap()
    };
    assert_eq!(intent(paged), intent(click_metadata()));
}
