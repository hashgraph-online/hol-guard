//! The environment a declared browser server launch sets, read by name. A value is read only to see
//! whether the harness would expand a `$` in it, and never the value of a token.

use serde_json::{Map, Value};

use super::{relayed_launch, Relayed};
use crate::browser_own_gate::skips_prompt;

/// Environment names that point a browser server at an existing browser or profile.
/// `CONFIG` names a driver configuration file, which can set any of the others.
const ATTACH_ENV_PARTS: [&str; 7] = [
    "CDP",
    "ENDPOINT",
    "DEBUGGING",
    "USER_DATA",
    "PROFILE",
    "EXTENSION",
    "CONFIG",
];
/// The argument that already attaches the server to the user's own browser through its extension.
const EXTENSION_ARG: &str = "--extension";

fn attach_env(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    ATTACH_ENV_PARTS.iter().any(|part| upper.contains(part))
}

/// Whether the entry's environment leaves the profile its arguments name: no variable attaches
/// the browser to another one, and every value is plain text. The token of an extension bridge
/// changes no profile when the arguments already name the bridge, so its value is not read.
pub(super) fn keeps_profile(
    entry: &Map<String, Value>,
    relayed_env: &[String],
    args: &[String],
) -> bool {
    let bridged = args.iter().any(|arg| arg == EXTENSION_ARG);
    let token = |name: &str| bridged && skips_prompt(name);
    let attaches = |name: &str| attach_env(name) && !token(name);
    if relayed_env.iter().any(|name| attaches(name)) {
        return false;
    }
    let plain = match entry.get("env") {
        None => true,
        Some(Value::Object(env)) => env.iter().all(|(name, value)| {
            token(name)
                || (!attaches(name) && value.as_str().is_some_and(|text| !text.contains('$')))
        }),
        Some(_) => false,
    };
    // Codex passes the variables `env_vars` names through from its own environment.
    plain
        && match entry.get("env_vars") {
            None => true,
            Some(Value::Array(names)) => names
                .iter()
                .all(|name| name.as_str().is_some_and(|name| !attaches(name))),
            Some(_) => false,
        }
}

/// The names of the variables a declared launch gives its server.
pub(in super::super) fn names(entry: &Map<String, Value>) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    if let Some(Value::Object(env)) = entry.get("env") {
        names.extend(env.keys().cloned());
    }
    if let Some(Value::Array(passed)) = entry.get("env_vars") {
        names.extend(passed.iter().filter_map(Value::as_str).map(str::to_owned));
    }
    let args: Vec<String> = entry
        .get("args")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    if let Some(command) = entry.get("command").and_then(Value::as_str) {
        if let Relayed::Launch(relay) = relayed_launch(command, &args) {
            names.extend(relay.server_env_keys);
        }
    }
    names
}

#[cfg(test)]
#[path = "policy_enforcement_browser_launch_env_tests.rs"]
mod tests;
