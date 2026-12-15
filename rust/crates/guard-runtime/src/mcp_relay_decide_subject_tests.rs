//! The relay's page reaches the browser intent of a call that names no page of its own.

use super::*;
use guard_command::browser_step_kind::HIGH_STAKES_STEP_CATEGORY;
use guard_command::mcp_tool_risk::evaluate_tool_risk;
use serde_json::json;

fn click_metadata() -> Map<String, Value> {
    serde_json::from_value(json!({
        "server_name": "playwright",
        "mcp_tool_identity": {"tool_name": "browser_click"},
    }))
    .unwrap()
}

#[test]
fn the_relay_page_fills_only_an_absent_current_page() {
    let page = "https://id.example.test/oauth/consent";
    let filled = with_page(&click_metadata(), Some(page));
    assert_eq!(filled[CURRENT_PAGE_KEY], json!(page));
    assert_eq!(with_page(&click_metadata(), None), click_metadata());
    assert_eq!(with_page(&click_metadata(), Some("")), click_metadata());
    let mut named = click_metadata();
    named.insert(
        CURRENT_PAGE_KEY.to_owned(),
        json!("https://shop.example.test/"),
    );
    assert_eq!(
        with_page(&named, Some(page))[CURRENT_PAGE_KEY],
        json!("https://shop.example.test/")
    );
}

/// Greptile review on BPN-T042: a click on "Allow" on a consent page the relay reports carries the
/// high-stakes category, so a site grant does not cover it.
#[test]
fn a_consent_click_on_the_relay_page_is_high_stakes() {
    let artifact = |metadata| BrowserMcpArtifactV1 {
        name: "playwright:browser_click".to_owned(),
        command: Some("browser_click".to_owned()),
        metadata,
    };
    let arguments = json!({"element": "Allow", "ref": "e2"});
    let paged = with_page(
        &click_metadata(),
        Some("https://id.example.test/oauth/consent"),
    );
    let risks = evaluate_tool_risk(&artifact(paged), &arguments).unwrap();
    assert!(
        risks.iter().any(|risk| risk == HIGH_STAKES_STEP_CATEGORY),
        "{risks:?}"
    );
    let unpaged = evaluate_tool_risk(&artifact(click_metadata()), &arguments).unwrap();
    assert!(
        !unpaged.iter().any(|risk| risk == HIGH_STAKES_STEP_CATEGORY),
        "{unpaged:?}"
    );
}
