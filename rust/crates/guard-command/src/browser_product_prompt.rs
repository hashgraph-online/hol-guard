//! BPN-T089: a browser that an agent product ships and that asks the user about each site itself.
//!
//! Claude in Chrome and the browser pane of the Claude desktop app ask before an agent works on a
//! site, so Guard does not ask a second time (PRD D2 and O3). This classifier names those calls; it
//! authorizes nothing. The runtime first checks the user's saved blocks and settings. The product
//! asks only in the modes where Claude Code asks before it acts; in the automatic and bypass
//! modes it does not, and Guard's own review stays.
//!
//! Only a navigation with a named HTTP(S) destination is covered. Reads, screenshots, scrolls and
//! history navigation name no authenticated current page on this route. A tab ID or a caller-supplied
//! page hint cannot rule out Guard's own approval center, so they keep Guard's review. So do script,
//! files, sign-in data and every sensitive address.

use guard_contracts::BrowserVerbV1;
use serde_json::Value;

use crate::browser_action_project::{
    project_browser_action, BrowserProjection, BrowserProjectionContext,
};
use crate::browser_driver_match::{
    match_browser_driver, BrowserDriverMatch, BrowserToolCallIdentity,
};
use crate::browser_first_party_drivers::{
    first_party_browser_drivers, CLAUDE_BROWSER_PANE_DRIVER_ID, CLAUDE_IN_CHROME_DRIVER_ID,
};
use crate::browser_hook_mcp::hook_browser_mcp_call;
use crate::mcp_tool_risk::evaluate_tool_risk;

/// The harness whose product ships both browsers.
const HARNESS: &str = "claude-code";
const PRODUCTS: [&str; 2] = [CLAUDE_IN_CHROME_DRIVER_ID, CLAUDE_BROWSER_PANE_DRIVER_ID];
/// The permission modes in which the product asks about a site.
const ASKING_MODES: [&str; 3] = ["default", "acceptEdits", "plan"];

/// Whether the call runs in a mode where the product asks about each site.
pub fn product_asks(payload: &Value) -> bool {
    payload
        .get("permission_mode")
        .and_then(Value::as_str)
        .is_some_and(|mode| ASKING_MODES.contains(&mode))
}

/// The product browser server `payload` calls, when the product itself asks the user about the
/// site and the step navigates to an explicit destination. The caller must still establish that
/// the user's own configuration declares no server of that name and Guard's own saved site
/// decisions have been verified. This result is not permission to skip a review.
pub fn product_asked_server(harness: &str, payload: &Value) -> Option<String> {
    if harness != HARNESS || !product_asks(payload) {
        return None;
    }
    let call = hook_browser_mcp_call(harness, payload)?;
    let server = call.artifact.metadata.get("server_name")?.as_str()?;
    let lowered = server.to_lowercase();
    let matched = match_browser_driver(
        first_party_browser_drivers(),
        &BrowserToolCallIdentity {
            harness_tool_name: "",
            mcp_server_name: Some(&lowered),
            mcp_tool_name: call.artifact.command.as_deref(),
            package: None,
        },
    )?;
    if matched.is_unclassified() || !PRODUCTS.contains(&matched.driver.id.as_str()) {
        return None;
    }
    let categories = evaluate_tool_risk(&call.artifact, &call.arguments).ok()?;
    (opens_named_page(&matched, &call.arguments) && routine_navigation(&categories))
        .then(|| server.to_owned())
}

/// Whether opening `address` in a product browser is a routine navigation: an address on the web or
/// on this computer that carries no secret, is no sensitive surface and is not Guard's own page.
pub(crate) fn routine_address(address: &str) -> bool {
    let payload = serde_json::json!({
        "tool_name": "mcp__claude-in-chrome__navigate",
        "tool_input": {"url": address},
        "permission_mode": ASKING_MODES[0],
    });
    product_asked_server(HARNESS, &payload).is_some()
}

/// The profiled Navigate verb actually consumes its URL as a destination. A URL on a Read,
/// Screenshot or Scroll call does not describe the page that the browser will read.
fn opens_named_page(matched: &BrowserDriverMatch<'_, '_>, arguments: &Value) -> bool {
    let Value::Object(arguments) = arguments else {
        return false;
    };
    let context = BrowserProjectionContext::default();
    match project_browser_action(matched, arguments, &context) {
        BrowserProjection::Classified(action) => {
            action.verb == BrowserVerbV1::Navigate
                && action.sensitive_surface_flags.is_empty()
                && !action.target.is_guard_origin
                && action
                    .target
                    .origin
                    .as_deref()
                    .is_some_and(|origin| !crate::browser_guard_origin::is_guard_origin(origin))
        }
        _ => false,
    }
}

/// A known navigation destination still passes the native risk screen.
fn routine_navigation(categories: &[String]) -> bool {
    let mut routine = false;
    for category in categories {
        match category.as_str() {
            "browser_navigation" => routine = true,
            "browser_inspection" | "browser_external_domain" | "browser_shared_profile" => {}
            _ => return false,
        }
    }
    routine
}

#[cfg(test)]
#[path = "browser_product_prompt_tests.rs"]
mod tests;
