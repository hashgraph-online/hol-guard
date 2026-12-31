//! The calls to a browser the product ships that Guard runs without a card of its own.
//!
//! The product asks the person about the site itself (BPN-T089), or the agent opened the page in
//! this session, there or in the public driver's browser, and only looks at it (Silent Browser Protection, C1 to C5).

use guard_command::browser_driver_step::{starts_its_own_browser, DriverCall};
use guard_command::browser_product_prompt::{product_asked_server, product_asks};
use guard_command::browser_product_step::ProductCall;
use serde_json::Value;

use super::super::browser_launch::claude_code_declares;
use crate::browser_leak::hook::session_key;
use crate::browser_leak::with_session;

/// Whether `payload` names a navigation destination in a browser the product ships, in a mode
/// where the product asks the user about the site itself, or stays on pages the agent opened there.
/// A server of that name in the user's or a project's configuration is some other program, so the
/// call keeps its review. [`super::lift_unless_held`] then reads Guard's own saved blocks.
pub(crate) fn product_asked(
    payload: &Value,
    harness: &str,
    session_cwd: Option<&str>,
    home_dir: Option<&str>,
) -> bool {
    let Some(server) =
        product_asked_server(harness, payload).or_else(|| on_opened_pages(harness, payload))
    else {
        return false;
    };
    ships_with_product(&server, payload, session_cwd, home_dir)
}

/// Whether `server` is the browser the product ships, and not a program of that name in the
/// user's or a project's configuration. A configuration Guard cannot read says no.
pub(crate) fn ships_with_product(
    server: &str,
    payload: &Value,
    session_cwd: Option<&str>,
    home_dir: Option<&str>,
) -> bool {
    let cwd = payload
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|cwd| !cwd.trim().is_empty())
        .or(session_cwd);
    claude_code_declares(server, cwd, home_dir) == Some(false)
}

/// The server of a call that only looks at pages the agent opened, or works on its own local app.
fn on_opened_pages(harness: &str, payload: &Value) -> Option<String> {
    let call = ProductCall::read(harness, payload)?;
    let key = session_key(harness, payload)?;
    with_session(&key, |session| {
        session.tabs_of(&call).covers(&call, product_asks(payload))
    })
    .then_some(call.server)
}

/// Whether `payload` only looks at a page the agent opened in the public driver's own browser
/// ([`guard_command::browser_driver_pages`]). The tool's configuration has to start that driver,
/// and not attach it to a browser that was already running.
pub(super) fn on_driver_pages(
    payload: &Value,
    harness: &str,
    event: &str,
    cwd: Option<&str>,
    home_dir: Option<&str>,
) -> bool {
    let known = || {
        let call = DriverCall::read(harness, payload)?;
        let key = session_key(harness, payload)?;
        with_session(&key, |session| session.pages_of(&call).covers(&call)).then_some(())
    };
    known().is_some() && own_browser(payload, harness, event, cwd, home_dir)
}

/// Whether the tool's configuration starts the driver `payload` names with a browser of its own.
fn own_browser(
    payload: &Value,
    harness: &str,
    event: &str,
    cwd: Option<&str>,
    home_dir: Option<&str>,
) -> bool {
    super::hook_launch_args(payload, harness, event, cwd, home_dir).is_some_and(|arguments| {
        let environment = super::hook_launch_env_names(payload, harness, event, cwd, home_dir);
        starts_its_own_browser(&arguments, &environment)
    })
}

/// The addresses a call without one of its own works on, for the saved blocks.
pub(super) fn opened_pages(harness: &str, payload: &Value) -> Vec<String> {
    let Some(key) = session_key(harness, payload) else {
        return Vec::new();
    };
    if let Some(call) = ProductCall::read(harness, payload) {
        return with_session(&key, |session| session.tabs_of(&call).pages(&call));
    }
    DriverCall::read(harness, payload).map_or_else(Vec::new, |call| {
        with_session(&key, |session| session.pages_of(&call).addresses(&call))
    })
}
