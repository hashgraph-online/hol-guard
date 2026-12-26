//! The fixed words a browser call is recorded under: the step it takes, its site and the driver
//! profile it came through. None of them holds page text, typed text or a server's own name.

use guard_command::browser_action_project::{
    project_browser_action, BrowserProjection, BrowserProjectionContext,
};
use guard_command::browser_driver_match::{
    match_browser_driver, BrowserDriverMatch, BrowserToolCallIdentity,
};
use guard_command::browser_first_party_drivers::first_party_browser_drivers;
use guard_contracts::BrowserVerbV1;
use serde_json::{Map, Value};

/// The route of a browser tool no shipped profile describes.
pub(crate) const OTHER_DRIVER: &str = "browser.other";

/// A server name as the shipped profiles write it. The Claude desktop app registers its pane as
/// `Claude_Browser`; read by case, its calls were counted under [`OTHER_DRIVER`].
fn profile_name(server: Option<&str>) -> Option<String> {
    server.map(str::to_lowercase)
}

/// The shipped profile that claims `tool` on `server`, a [`profile_name`].
fn matched<'c>(server: Option<&'c str>, tool: &'c str) -> Option<BrowserDriverMatch<'static, 'c>> {
    let named = BrowserToolCallIdentity {
        harness_tool_name: tool,
        mcp_server_name: server,
        mcp_tool_name: server.is_some().then_some(tool),
        package: None,
    };
    // Cursor's hook names a server by the package its launch runs.
    let launched = BrowserToolCallIdentity {
        package: server,
        ..named
    };
    let drivers = first_party_browser_drivers();
    match_browser_driver(drivers, &named).or_else(|| match_browser_driver(drivers, &launched))
}

/// The id of the driver profile a call came through. A server the user named themselves is not
/// written down; it counts as [`OTHER_DRIVER`].
pub(crate) fn driver_id(server: Option<&str>, tool: &str) -> &'static str {
    matched(profile_name(server).as_deref(), tool)
        .map_or(OTHER_DRIVER, |matched| matched.driver.id.as_str())
}

/// The word for the step `intent` takes: the high-stakes step when it takes one, else its class.
pub(crate) fn verb(intent: &Value) -> &'static str {
    let named = |key: &str| intent.get(key).and_then(Value::as_str);
    match named("step_kind") {
        Some("pay") => return "pay",
        Some("delete") => return "delete",
        Some("send") => return "send",
        Some("sign_in") => return "sign-in",
        Some("grant_access") => return "grant-access",
        Some("security_setting") => return "security-setting",
        Some("install") => return "install",
        _ => {}
    }
    match named("intent") {
        Some("browser.navigation") => "open",
        Some("browser.inspect") => "read",
        Some("browser.interact") => "act",
        Some("browser.transfer") => "transfer",
        _ => "control",
    }
}

/// The word the history counts `tool` under: what its driver's profile says the call does, or
/// `verb` for a high-stakes step and for a tool no profile lists.
pub(crate) fn step(
    server: Option<&str>,
    tool: &str,
    arguments: &Map<String, Value>,
    verb: &'static str,
) -> &'static str {
    if !matches!(verb, "open" | "read" | "act" | "transfer" | "control") {
        return verb;
    }
    let server = profile_name(server);
    let projected = matched(server.as_deref(), tool).map(|matched| {
        project_browser_action(&matched, arguments, &BrowserProjectionContext::default())
    });
    let Some(BrowserProjection::Classified(action)) = projected else {
        return verb;
    };
    match action.verb {
        BrowserVerbV1::Navigate => "open",
        BrowserVerbV1::Read | BrowserVerbV1::Screenshot | BrowserVerbV1::Scroll => "read",
        BrowserVerbV1::Click => "click",
        BrowserVerbV1::Type => "type",
        BrowserVerbV1::Upload => "upload",
        BrowserVerbV1::Download => "download",
        _ => verb,
    }
}

/// The site `intent` names, as an origin.
pub(crate) fn site(intent: &Value) -> Option<String> {
    let named = |key: &str| intent.get(key).and_then(Value::as_str);
    guard_browser_relay::targets::origin(named("target_origin").or_else(|| named("target_url"))?)
}
