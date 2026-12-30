//! Path-mention and raw-payload redaction for the hook action envelope.

use std::sync::LazyLock;

use fancy_regex::Regex as FancyRegex;

use crate::benign_request_api::ovalue_from_json;
use crate::hook_adapter_envelope_text::{normalized_secret_key, PATH_KEYS, PROMPT_PATH};
use crate::hook_adapter_paths::{redacted_target_path, PathEnv};
use crate::hook_adapter_prepare::AdapterError;
use crate::hook_adapter_pytext::{compile_fancy, fancy_replace_all, py_prefix_chars};
use crate::hook_adapter_value::{OMap, OValue};
use crate::redacted_command_tokens::redact_text;

const EXCERPT_LIMIT: usize = 240;
// Only these exact root keys are both unparsed and redacted wholesale.
// Sensitive inputs such as content must still reach the adapter intact.
pub const OUTPUT_BLOBS: &[&str] = &["output", "stderr", "stdout", "tool_response"];
pub const REDACTION: &str = "[redacted]";
const SENSITIVE_RAW_KEYS: &[&str] = &[
    "api_key",
    "apikey",
    "access_token",
    "auth",
    "authorization",
    "client_secret",
    "content",
    "cookie",
    "credential",
    "credentials",
    "id_token",
    "password",
    "private_key",
    "refresh_token",
    "secret",
    "session_token",
    "set_cookie",
    "token",
];

static POSIX_ABSOLUTE: LazyLock<FancyRegex> = LazyLock::new(|| {
    compile_fancy(
        r"(?<![:A-Za-z0-9_./-])(?P<path>/(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+)(?![A-Za-z0-9_.-])",
    )
});
static WINDOWS_ABSOLUTE: LazyLock<FancyRegex> = LazyLock::new(|| {
    compile_fancy(
        r#"(?<![A-Za-z0-9_./\\:-])(?P<path>[A-Za-z]:\\(?:[^\\\s\x1c-\x1f'"<>|]+\\)+[^\\\s\x1c-\x1f'"<>|]+)"#,
    )
});
static WINDOWS_UNC: LazyLock<FancyRegex> = LazyLock::new(|| {
    compile_fancy(
        r#"(?<![A-Za-z0-9_./\\:-])(?P<path>\\\\[^\\\s\x1c-\x1f'"<>|]+\\[^\\\s\x1c-\x1f'"<>|]+(?:\\[^\\\s\x1c-\x1f'"<>|]+)+)"#,
    )
});

fn substitute(
    pattern: &FancyRegex,
    text: &str,
    home_dir: Option<&str>,
    env: &PathEnv,
) -> Result<String, AdapterError> {
    let mut failure: Option<AdapterError> = None;
    let replaced = fancy_replace_all(pattern, text, |captures| {
        let path = captures.name("path").map_or("", |found| found.as_str());
        if failure.is_some() {
            return path.to_owned();
        }
        match redacted_target_path(path, home_dir, env) {
            Ok(Some(redacted)) if !redacted.is_empty() => redacted,
            Ok(_) => path.to_owned(),
            Err(error) => {
                failure = Some(error);
                path.to_owned()
            }
        }
    })?;
    failure.map_or(Ok(replaced), Err)
}

/// `_redact_path_mentions`.
pub fn redact_path_mentions(
    text: &str,
    home_dir: Option<&str>,
    env: &PathEnv,
) -> Result<String, AdapterError> {
    let redacted = substitute(&WINDOWS_UNC, text, home_dir, env)?;
    let redacted = substitute(&WINDOWS_ABSOLUTE, &redacted, home_dir, env)?;
    let redacted = substitute(&POSIX_ABSOLUTE, &redacted, home_dir, env)?;
    substitute(&PROMPT_PATH, &redacted, home_dir, env)
}

/// `_command_detail`.
pub fn command_detail(
    command: &str,
    home_dir: Option<&str>,
    env: &PathEnv,
) -> Result<String, AdapterError> {
    redact_path_mentions(&redact_text(command).text, home_dir, env)
}

fn is_sensitive_key(normalized: &str) -> bool {
    let squeezed = normalized.replace('_', "");
    SENSITIVE_RAW_KEYS.contains(&normalized)
        || OUTPUT_BLOBS.contains(&normalized)
        || SENSITIVE_RAW_KEYS
            .iter()
            .chain(OUTPUT_BLOBS)
            .any(|key| key.replace('_', "") == squeezed)
}

fn is_path_like_key(key: &str) -> bool {
    let normalized = normalized_secret_key(key);
    let squeezed = normalized.replace('_', "");
    PATH_KEYS.iter().any(|path_key| {
        let candidate = normalized_secret_key(path_key);
        candidate == normalized || candidate.replace('_', "") == squeezed
    })
}

fn redacted_string_value(
    key: &str,
    value: &str,
    home_dir: Option<&str>,
    env: &PathEnv,
) -> Result<String, AdapterError> {
    if is_path_like_key(key) {
        if let Some(redacted) = redacted_target_path(value, home_dir, env)? {
            return Ok(redacted);
        }
    }
    redact_path_mentions(&redact_text(value).text, home_dir, env)
}

fn redacted_value(
    key: &str,
    value: &OValue,
    home_dir: Option<&str>,
    env: &PathEnv,
) -> Result<OValue, AdapterError> {
    if is_sensitive_key(&normalized_secret_key(key)) {
        return Ok(OValue::str(REDACTION));
    }
    Ok(match value {
        OValue::Map(map) => {
            let mut out = OMap::new();
            for (child_key, child) in map.iter() {
                out.insert(child_key, redacted_value(child_key, child, home_dir, env)?);
            }
            OValue::Map(out)
        }
        OValue::List(items) => OValue::List(
            items
                .iter()
                .map(|item| redacted_value(key, item, home_dir, env))
                .collect::<Result<_, _>>()?,
        ),
        OValue::Str(text) => {
            let redacted = redacted_string_value(key, text, home_dir, env)?;
            OValue::str(bounded_excerpt(&redacted))
        }
        other => other.clone(),
    })
}

/// Marks a cut value so a reviewer never mistakes the excerpt for the full
/// tool input. The marked result still fits in `EXCERPT_LIMIT` characters.
fn bounded_excerpt(text: &str) -> String {
    if text.chars().nth(EXCERPT_LIMIT).is_none() {
        return text.to_owned();
    }
    format!("{}…", py_prefix_chars(text, EXCERPT_LIMIT - 1))
}

/// `_redacted_payload`.
pub fn redacted_payload(
    payload: &OMap,
    home_dir: Option<&str>,
    env: &PathEnv,
) -> Result<OMap, AdapterError> {
    let mut out = OMap::new();
    for (key, value) in payload.iter() {
        out.insert(key, redacted_value(key, value, home_dir, env)?);
    }
    Ok(out)
}

/// Takes the user name, the query values and the fragment out of every value that is a web address.
fn shorten_addresses(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => {
            if let Some(address) = crate::browser_action_target::without_address_values(text) {
                *text = address;
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(shorten_addresses),
        serde_json::Value::Object(fields) => fields.values_mut().for_each(shorten_addresses),
        _ => {}
    }
}

/// Tool arguments with no hook payload around them, redacted by the same rules. `None` when a
/// value cannot be read or redacted, so the caller stores nothing.
pub fn redacted_tool_input(
    arguments: &serde_json::Map<String, serde_json::Value>,
    env: &PathEnv,
) -> Option<serde_json::Value> {
    let mut arguments = serde_json::Value::Object(arguments.clone());
    shorten_addresses(&mut arguments);
    let input = ovalue_from_json(&arguments);
    let redacted = redacted_payload(input.as_map()?, env.tilde_home.as_deref(), env).ok()?;
    Some(super::hook_adapter_browser::plain_json(&OValue::Map(
        redacted,
    )))
}
