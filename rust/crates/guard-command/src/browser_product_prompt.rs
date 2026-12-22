//! BPN-T089: a browser that an agent product ships and that asks the user about each site itself.
//!
//! Claude in Chrome and the browser pane of the Claude desktop app ask before an agent works on a
//! site, so Guard does not ask about the same site a second time (PRD D2 and O3). The product
//! asks only in the modes where Claude Code asks before it acts; in the automatic and bypass
//! modes it does not, and Guard's own review stays.
//!
//! Only a step that opens, lists, reads or looks at a page is covered. A click or typed text names
//! no page here, so Guard cannot rule out its own approval center or a payment form behind it, and
//! the step keeps its review. So do script, files, sign-in data and every sensitive address.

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

/// The product browser server `payload` calls, when the product itself asks the user about the
/// site and the step only opens or reads a page. The caller must still establish that the user's
/// own configuration declares no server of that name.
pub fn product_asked_server(harness: &str, payload: &Value) -> Option<String> {
    let mode = payload.get("permission_mode").and_then(Value::as_str)?;
    if harness != HARNESS || !ASKING_MODES.contains(&mode) {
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
    opens_or_reads(&categories, looks_only(&matched, &call.arguments)).then(|| server.to_owned())
}

/// One tool takes screenshots, scrolls and clicks. The risk names it by its strongest step, so the
/// driver profile says which step this call is.
fn looks_only(matched: &BrowserDriverMatch<'_, '_>, arguments: &Value) -> bool {
    let Value::Object(arguments) = arguments else {
        return false;
    };
    let context = BrowserProjectionContext::default();
    match project_browser_action(matched, arguments, &context) {
        BrowserProjection::Classified(action) => matches!(
            action.verb,
            BrowserVerbV1::Read | BrowserVerbV1::Screenshot | BrowserVerbV1::Scroll
        ),
        _ => false,
    }
}

/// Opening or reading a page, on any site and in any browser profile, and nothing else.
fn opens_or_reads(categories: &[String], looks_only: bool) -> bool {
    let mut routine = false;
    for category in categories {
        match category.as_str() {
            "browser_navigation" | "browser_inspection" => routine = true,
            "browser_interaction" if looks_only => routine = true,
            "browser_external_domain" | "browser_shared_profile" => {}
            _ => return false,
        }
    }
    routine
}

#[cfg(test)]
#[path = "browser_product_prompt_tests.rs"]
mod tests;
