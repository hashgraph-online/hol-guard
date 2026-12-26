//! BPN-T074: the relay side of typing a saved secret.
//!
//! The MCP relay that started the browser also runs the protocol relay, so both share one
//! [`Fills`]. When the resident allows a call that names saved secrets (`browser_fill.rs`), this
//! module reads their values from the keychain and opens an order for each, just before the call
//! is written to the driver. The order closes with the call's cover (`browser_relay_cover.rs`).
//!
//! The site an order is bound to comes from the keychain record, so an edited list of names cannot
//! point a value at another site. A value that cannot be read refuses the call: the driver would
//! otherwise type the placeholder itself.

use std::path::Path;
use std::sync::{Arc, OnceLock};

use guard_browser_relay::fills::{FillOrder, Fills};
use guard_command::browser_driver_match::BrowserToolCallIdentity;
use serde_json::{Map, Value};

use crate::browser_fill::{named, types_text, Named, Refusal};
use crate::browser_secrets::{placeholder, read, Keychain, SystemKeychain};

const VALUE_UNREADABLE: Refusal = (
    "browser_secret_value_unreadable",
    "Guard could not read this secret from the system keychain. Nothing was typed.",
);

/// The orders of this process, shared by the MCP relay and its protocol relay.
pub(crate) fn shared() -> &'static Arc<Fills> {
    static FILLS: OnceLock<Arc<Fills>> = OnceLock::new();
    FILLS.get_or_init(Arc::default)
}

/// The secrets the call `params` of the driver `package` asks Guard to type. `package` is the
/// driver whose browser Guard started; without one nothing can swap a value in.
fn wanted(package: Option<&str>, params: &Map<String, Value>) -> Option<Named> {
    let tool = params.get("name").and_then(Value::as_str)?;
    let arguments = params.get("arguments")?.as_object()?;
    let named = named(arguments)?;
    let call = BrowserToolCallIdentity {
        harness_tool_name: tool,
        mcp_server_name: None,
        mcp_tool_name: Some(tool),
        package: Some(package?),
    };
    types_text(&call, arguments).then_some(named)
}

/// Whether this relay can type the secrets the call names.
pub(crate) fn ready(package: Option<&str>, params: &Map<String, Value>) -> bool {
    wanted(package, params).is_some()
}

/// Opens an order for every secret the allowed call `message` names.
pub(crate) fn open(
    guard_home: &Path,
    package: Option<&str>,
    message: &Value,
) -> Result<(), Refusal> {
    open_in(shared(), &SystemKeychain, guard_home, package, message)
}

fn open_in(
    fills: &Fills,
    keychain: &dyn Keychain,
    guard_home: &Path,
    package: Option<&str>,
    message: &Value,
) -> Result<(), Refusal> {
    let params = message.get("params").and_then(Value::as_object);
    let Some(named) = params.and_then(|params| wanted(package, params)) else {
        return Ok(());
    };
    let call = crate::browser_relay_cover::call_key(message).ok_or(VALUE_UNREADABLE)?;
    let mut orders = Vec::new();
    for (name, uses) in named.uses {
        let saved = read(guard_home, keychain, &name)
            .ok()
            .flatten()
            .ok_or(VALUE_UNREADABLE)?;
        orders.push(FillOrder {
            placeholder: placeholder(&name),
            site: saved.site,
            value: saved.value,
            uses,
        });
    }
    fills.open(&call, orders);
    Ok(())
}

/// Closes the orders of the call `call`: it was answered or not written.
pub(crate) fn close(call: &str) {
    shared().close(call);
}

/// Takes every typed secret out of `response`, an answer on its way to the agent.
pub(crate) fn clean(package: Option<&str>, response: &mut Value) {
    if package.is_some() {
        shared().clean(response);
    }
}

#[cfg(test)]
#[path = "browser_fill_relay_tests.rs"]
mod tests;
