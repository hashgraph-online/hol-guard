//! The `Other` lint behind `hol-guard extensions validate --browser` (BPN-T038).
//!
//! `Other` is always privileged, so a mistyped tool is never let through. It still hides what the
//! tool does: the card cannot name the action and no later class can be tied to it. A tool whose
//! name says it installs, signs in, runs code, moves files or reads credentials therefore needs a
//! real verb, or an `otherReason` that says why none fits. The lint reads the profile text, since
//! the compiled driver drops the reason.

use serde_json::Value;

/// Name words that point at an action with its own verb. A tool or case named with one of them
/// and typed `Other` needs a written reason.
const RISKY_STEMS: &[&str] = &[
    "act",
    "agent",
    "auth",
    "authenticate",
    "authenticator",
    "clipboard",
    "cookie",
    "cookies",
    "credential",
    "credentials",
    "download",
    "eval",
    "evaluate",
    "exec",
    "execute",
    "extension",
    "extensions",
    "header",
    "headers",
    "install",
    "login",
    "logon",
    "move",
    "mv",
    "permission",
    "permissions",
    "profile",
    "rename",
    "script",
    "session",
    "sign",
    "signin",
    "uninstall",
    "upload",
    "webauthn",
];

/// Every `tool` or `tool#case` typed `Other` whose name has a risky word and that gives no reason.
pub(crate) fn unexplained_other_tools(profile: &Value) -> Vec<String> {
    let mut found = Vec::new();
    let Some(tools) = profile.get("tools").and_then(Value::as_array) else {
        return found;
    };
    for tool in tools {
        let Some(name) = tool.get("name").and_then(Value::as_str) else {
            continue;
        };
        if unexplained(tool, &[name]) {
            found.push(name.to_owned());
        }
        let Some(cases) = tool.get("cases").and_then(Value::as_object) else {
            continue;
        };
        for (case, operation) in cases {
            if unexplained(operation, &[name, case]) {
                found.push(format!("{name}#{case}"));
            }
        }
    }
    found
}

fn unexplained(operation: &Value, names: &[&str]) -> bool {
    operation.get("verb").and_then(Value::as_str) == Some("Other")
        && names.iter().any(|name| has_risky_word(name))
        && operation
            .get("otherReason")
            .and_then(Value::as_str)
            .is_none_or(|reason| reason.trim().is_empty())
}

pub(crate) fn has_risky_word(name: &str) -> bool {
    name.split(|ch: char| !ch.is_ascii_alphanumeric())
        .any(|word| RISKY_STEMS.contains(&word.to_ascii_lowercase().as_str()))
}

#[cfg(test)]
#[path = "browser_driver_other_reason_tests.rs"]
mod tests;
