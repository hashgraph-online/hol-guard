//! Name the browser call on the approval row a relay files.
//!
//! A relayed call reaches Guard with no hook payload, so its row's envelope held only the exact
//! version an Always allow binds to. The approval card reads the tool and its arguments from the
//! envelope (`approval_browser_card.rs`); without them a relayed browser call had no card, and
//! `hol-guard browser asks` never listed it. Prompted and silent rows both go through here.
//!
//! The arguments are redacted as a hook payload's are. A value typed into a field the decision
//! named as secret is dropped whole, since its text need not look like a secret.

use guard_command::hook_adapter_paths::PathEnv;
use serde_json::{json, Map, Value};

/// The argument names a driver takes typed text under, alone or for each field of a form.
const TYPED_VALUE_KEYS: [&str; 3] = ["text", "value", "values"];
const REMOVED: &str = "[redacted]";

/// Adds the server, the tool and the redacted arguments to a row that files a browser intent.
/// Any other row, and one whose intent names no tool, is left as it is.
pub(crate) fn name_call(item: &mut Map<String, Value>, arguments: &Map<String, Value>) {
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
    if intent.get("secret_kind").is_some_and(Value::is_string) {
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
    envelope.insert("mcp_server".to_owned(), json!(server));
    envelope.insert("mcp_tool".to_owned(), json!(tool));
    // Arguments that cannot be redacted are not stored.
    if let Some(redacted) = redacted {
        envelope.insert(
            "raw_payload_redacted".to_owned(),
            json!({ "tool_input": redacted }),
        );
    }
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
