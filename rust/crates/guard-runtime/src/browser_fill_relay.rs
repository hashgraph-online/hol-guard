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
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use guard_browser_relay::fills::{FillOrder, Fills};
use guard_browser_relay::sign_in::SignInWords;
use guard_command::browser_driver_match::BrowserToolCallIdentity;
use serde_json::{Map, Value};

use crate::browser_fill::{
    clicks_sign_in, is_other_step, is_sign_in_button, is_user_name, named, types_text, Named,
    Refusal,
};
use crate::browser_secrets::{note_try, placeholder, read, Keychain, SystemKeychain};

const VALUE_UNREADABLE: Refusal = (
    "browser_secret_value_unreadable",
    "Guard could not read this secret from the system keychain. Nothing was typed.",
);

const TRIES_USED: Refusal = (
    "browser_secret_tries_used",
    "Guard just typed this password for you twice. Nothing was typed now. Try again, and the person is asked.",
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
    types_text(&identity(tool, package?), arguments).then_some(named)
}

fn identity<'a>(tool: &'a str, package: &'a str) -> BrowserToolCallIdentity<'a> {
    BrowserToolCallIdentity {
        harness_tool_name: tool,
        mcp_server_name: None,
        mcp_tool_name: Some(tool),
        package: Some(package),
    }
}

/// Whether the call clicks a sign-in button while a password this relay typed still waits on
/// `page`, or on some page when the relay does not know the open one.
///
/// `button` is the words the page gave that button, when the relay has read them.
fn sign_in_ready(
    package: Option<&str>,
    params: &Map<String, Value>,
    page: Option<&str>,
    button: Option<&str>,
) -> bool {
    let (Some(package), Some(tool), Some(arguments)) = (
        package,
        params.get("name").and_then(Value::as_str),
        params.get("arguments").and_then(Value::as_object),
    ) else {
        return false;
    };
    let site = page.map(|url| guard_browser_relay::targets::origin(url).unwrap_or_default());
    clicks_sign_in(&identity(tool, package), arguments, button)
        && shared().typed_on(site.as_deref())
}

/// Tells the resident, in `request`, what this relay knows about the call. Each fact is sent only
/// when it is set.
pub(crate) fn note(
    package: Option<&str>,
    params: &Map<String, Value>,
    page: Option<&str>,
    button: Option<&str>,
    request: &mut Value,
) {
    if ready(package, params) {
        request["browser_fill_ready"] = Value::Bool(true);
    }
    if sign_in_ready(package, params, page, button) {
        request["browser_sign_in_ready"] = Value::Bool(true);
    }
}

/// Lets the allowed call `message` press the sign-in button, and nothing else. The protocol relay
/// checks the form and its target right before the press.
pub(crate) fn arm(message: &Value) {
    let words = SignInWords {
        button: is_sign_in_button,
        user_name: is_user_name,
        other_step: is_other_step,
    };
    if let Some(key) = crate::browser_relay_cover::call_key(message) {
        shared().arm(&key, words);
    }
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
        let now = crate::approval_browser_surface::now_unix();
        if !note_try(guard_home, &name, now).map_err(|_| VALUE_UNREADABLE)? {
            return Err(TRIES_USED);
        }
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
    if shared().close(call).iter().any(|filled| filled.times > 0) {
        let mut typed = TYPED.lock().unwrap_or_else(PoisonError::into_inner);
        typed.truncate(MAX_TYPED - 1);
        typed.insert(0, call.to_owned());
    }
}

/// The closed calls in which a saved secret was typed, newest first, until the relay asks.
static TYPED: Mutex<Vec<String>> = Mutex::new(Vec::new());
const MAX_TYPED: usize = 16;

/// Whether Guard typed a saved secret in the closed call `message`. Says so once.
pub(crate) fn typed(message: &Value) -> bool {
    let Some(call) = crate::browser_relay_cover::call_key(message) else {
        return false;
    };
    let mut typed = TYPED.lock().unwrap_or_else(PoisonError::into_inner);
    let place = typed.iter().position(|typed| *typed == call);
    place.map(|place| typed.remove(place)).is_some()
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
