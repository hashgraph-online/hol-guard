//! Non-string options of Oh My Pi's search and listing tools that only
//! shape a call inside its proven scope.

use serde_json::{Map, Value};

/// Modeled non-string options from the host tool schemas: grep takes
/// `case`, `gitignore` and a `skip` offset; glob/ls/find take `hidden`,
/// `gitignore` and a `limit`; read takes line paging. Pi's grep adds
/// `ignoreCase`, `literal`, `context` lines and a `limit`, which only shape
/// matches inside the proven scope. Anything else may change what the host
/// touches, so it goes to review.
///
/// A result `limit` on a listing or search only stops the host early: the
/// proven path scope decides what it can reach, so any whole count is the
/// same call. Agents routinely ask for a million names to mean "all of
/// them", which must not turn a workspace listing into a file-read review.
pub(super) fn modeled_scalar(tool: &str, key: &str, value: &Value) -> bool {
    let bounded = |value: &Value| value.as_u64().is_some_and(|count| count <= 100_000);
    let count = |value: &Value| value.as_u64().is_some();
    match (tool, key, value) {
        // Oh My Pi's session-tool wrapper takes a bounded `timeout` beside
        // the literal intent label `i`, on every tool it wraps. It bounds how
        // long the call may run and changes nothing about what runs, so the
        // standalone form of the call is the same call. Without it every
        // bridged `tool.bash({i, command, timeout})` — the shape code mode
        // writes — fell through to the unknown-tool review.
        (_, "timeout", number @ Value::Number(_)) => bounded(number),
        // A `null` timeout is the default, like an absent key.
        (_, "timeout", Value::Null) => true,
        ("grep", "case" | "gitignore", Value::Bool(_)) => true,
        ("grep", "skip", Value::Null) => true,
        ("grep", "skip", number @ Value::Number(_)) => bounded(number),
        ("grep", "ignoreCase" | "literal", Value::Bool(_)) => true,
        ("grep", "context", number @ Value::Number(_)) => bounded(number),
        ("grep", "limit", number @ Value::Number(_)) => count(number),
        ("ls" | "glob" | "find", "hidden" | "gitignore", Value::Bool(_)) => true,
        ("ls" | "glob" | "find", "limit", number @ Value::Number(_)) => count(number),
        // Older read schemas paged by line; the current one ignores them.
        ("read", "limit" | "offset", number @ Value::Number(_)) => bounded(number),
        _ => false,
    }
}

/// Scalar keys carry no path or command; strings are limited to `string_keys`
/// and other values to the tool's modeled options.
pub(super) fn scalar_keys(tool: &str, input: &Map<String, Value>, string_keys: &[&str]) -> bool {
    input.iter().all(|(key, value)| match value {
        Value::String(_) => string_keys.contains(&key.as_str()),
        Value::Bool(_) | Value::Number(_) | Value::Null => modeled_scalar(tool, key, value),
        _ => false,
    })
}
