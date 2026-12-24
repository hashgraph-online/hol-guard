//! Name the browser call on the approval row a relay files.
//!
//! A relayed call reaches Guard with no hook payload, so its row's envelope held only the exact
//! version an Always allow binds to. The approval card reads the tool and its arguments from the
//! envelope (`approval_browser_card.rs`); without them a relayed browser call had no card, and
//! `hol-guard browser asks` never listed it. Prompted and silent rows both go through here.
//!
//! The arguments are redacted as a hook payload's are, and an address keeps no user name, query
//! value or fragment. The value a typing step enters is dropped whole: its text need not look like
//! a secret, and a call can name a password field by nothing but a reference.

use guard_command::browser_driver_match::{match_browser_driver, BrowserToolCallIdentity};
use guard_command::browser_first_party_drivers::first_party_browser_drivers;
use guard_command::hook_adapter_paths::PathEnv;
use serde_json::{json, Map, Value};

/// The argument names a driver takes typed text under, alone or for each field of a form.
const TYPED_VALUE_KEYS: [&str; 4] = ["text", "value", "values", "promptText"];
const REMOVED: &str = "[redacted]";

/// Adds the server, the tool and the redacted arguments to a row that files a browser intent.
/// Any other row, and one whose intent names no tool, is left as it is. `metadata` is the call's
/// artifact metadata: a server the user registered under a name of their own is filed under its
/// driver's name when the package it launches is one a driver profile claims.
pub(crate) fn name_call(
    item: &mut Map<String, Value>,
    arguments: &Map<String, Value>,
    metadata: &Map<String, Value>,
) {
    let Some(intent) = item.get("browser_intent").and_then(Value::as_object) else {
        return;
    };
    let named = |key: &str| {
        intent
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
    };
    let (Some(server), Some(tool)) = (named("mcp_server_name"), named("mcp_tool_name")) else {
        return;
    };
    let mut arguments = arguments.clone();
    let filed = driver_server(&server, &tool, metadata).to_owned();
    if intent.get("secret_kind").is_some_and(Value::is_string)
        || crate::browser_live::call::step(Some(&filed), &tool, &arguments, "act") == "type"
        // An answer to a page's dialog is typed text too.
        || tool.contains("dialog")
    {
        arguments.values_mut().for_each(drop_typed_values);
        drop_typed_keys(&mut arguments);
    }
    let redacted = guard_command::redacted_tool_input(&arguments, &path_env());
    let envelope = item
        .entry("action_envelope_json")
        .or_insert_with(|| json!({}));
    let Some(envelope) = envelope.as_object_mut() else {
        return;
    };
    envelope.insert("tool_name".to_owned(), json!(tool));
    envelope.insert("mcp_server".to_owned(), json!(filed));
    envelope.insert("mcp_tool".to_owned(), json!(tool));
    // Arguments that cannot be redacted are not stored.
    if let Some(redacted) = redacted {
        envelope.insert(
            "raw_payload_redacted".to_owned(),
            json!({ "tool_input": redacted }),
        );
    }
}

/// The name the approval card finds the driver by: `server` itself when a profile claims it, else
/// the name the profile of its launched package claims.
fn driver_server<'a>(server: &'a str, tool: &'a str, metadata: &'a Map<String, Value>) -> &'a str {
    let drivers = first_party_browser_drivers();
    let named = BrowserToolCallIdentity::named(tool, Some(server), Some(tool));
    if match_browser_driver(drivers, &named).is_some() {
        return server;
    }
    metadata
        .get("mcp_server_identity")
        .and_then(|identity| identity.get("package_name"))
        .and_then(Value::as_str)
        .and_then(|package| {
            let launched = BrowserToolCallIdentity {
                package: Some(package),
                ..named
            };
            match_browser_driver(drivers, &launched)
        })
        .and_then(|matched| matched.driver.matches.mcp_server_names.first())
        .map_or(server, String::as_str)
}

fn drop_typed_values(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            fields.values_mut().for_each(drop_typed_values);
            drop_typed_keys(fields);
        }
        Value::Array(items) => items.iter_mut().for_each(drop_typed_values),
        _ => {}
    }
}

fn drop_typed_keys(fields: &mut Map<String, Value>) {
    for key in TYPED_VALUE_KEYS {
        if let Some(typed) = fields.get_mut(key) {
            *typed = json!(REMOVED);
        }
    }
}

fn path_env() -> PathEnv {
    let home =
        crate::vault_path_browse::user_home_dir().map(|home| home.to_string_lossy().into_owned());
    PathEnv {
        tilde_home: home.clone(),
        default_home: home,
        cwd: std::env::current_dir()
            .ok()
            .map(|cwd| cwd.to_string_lossy().into_owned()),
    }
}

#[cfg(test)]
#[path = "relay_row_browser_call_tests.rs"]
mod tests;
