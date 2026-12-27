//! MCP tool-call runtime evidence: the `runtimeAction` record attached to
//! receipt scanner evidence and the separate human-readable command text.

use guard_contracts::McpRuntimeEnvelopeV1;
use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;

use guard_contracts::{
    MCP_RUNTIME_EVIDENCE_COMMAND_ARGUMENT_KEYS as COMMAND_ARGUMENT_KEYS,
    MCP_RUNTIME_EVIDENCE_PATH_ARGUMENT_KEYS as PATH_ARGUMENT_KEYS,
    MCP_RUNTIME_EVIDENCE_PATH_TOKENS as ARGUMENT_PATH_TOKENS,
};

/// One ordered argument entry: stringified key, string value (else `None`).
pub type ArgumentEntry = (String, Option<String>);

/// Python `str.isspace` (Unicode White_Space plus the C0 separators).
fn is_py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

fn py_strip(value: &str) -> &str {
    value.trim_matches(is_py_space)
}

fn package_manager_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(r"(?i)\b(npm|pnpm|yarn|bun|pip|uv|cargo|gem|brew)\b").expect("static pattern")
    })
}

fn sensitive_class_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(r"(?i)(secret|token|credential|password|api[_-]?key|pii|phi|payment)")
            .expect("static pattern")
    })
}

fn argument_value<'a>(entries: &'a [ArgumentEntry], key: &str) -> Option<&'a str> {
    // Mapping semantics: keys are unique, so at most one entry matches.
    entries
        .iter()
        .find(|(entry_key, _)| entry_key == key)
        .and_then(|(_, value)| value.as_deref())
}

/// `extract_mcp_command_text`: the command string, else `"<tool> <path>"`.
pub fn extract_command_text(
    artifact_name: &str,
    arguments: Option<&[ArgumentEntry]>,
) -> Option<String> {
    let entries = arguments?;
    for key in COMMAND_ARGUMENT_KEYS.iter().copied() {
        if let Some(value) = argument_value(entries, key) {
            let stripped = py_strip(value);
            if !stripped.is_empty() {
                return Some(stripped.to_owned());
            }
        }
    }
    for key in PATH_ARGUMENT_KEYS.iter().copied() {
        if let Some(value) = argument_value(entries, key) {
            let stripped = py_strip(value);
            if !stripped.is_empty() {
                return Some(format!("{artifact_name} {stripped}"));
            }
        }
    }
    None
}

fn argument_paths(arguments: Option<&[ArgumentEntry]>) -> Vec<&str> {
    arguments
        .unwrap_or_default()
        .iter()
        .filter_map(|(key, value)| {
            let normalized = key.to_lowercase();
            let value = value.as_deref()?;
            ARGUMENT_PATH_TOKENS
                .iter()
                .any(|token| normalized.contains(token))
                .then_some(value)
        })
        .collect()
}

/// The call is still a request, including when the eventual decision is deny.
/// Preserve the v1 arrays for readers, but never populate effects from intent.
pub fn runtime_action_record(
    tool_description: Option<&str>,
    arguments: Option<&[ArgumentEntry]>,
    risk_categories: &[String],
    envelope: Option<&McpRuntimeEnvelopeV1>,
) -> Option<Value> {
    let described = tool_description.is_some_and(|value| !py_strip(value).is_empty());
    let mut indicators = Vec::new();
    if argument_paths(arguments)
        .iter()
        .any(|v| !py_strip(v).is_empty())
        || envelope.is_some_and(|e| e.target_paths.iter().any(|v| !py_strip(v).is_empty()))
    {
        indicators.push("path");
    }
    if let Some(envelope) = envelope {
        if envelope
            .network_hosts
            .iter()
            .any(|v| !py_strip(v).is_empty())
        {
            indicators.push("network");
        }
        let program = envelope
            .command
            .as_deref()
            .and_then(|cmd| cmd.split(is_py_space).find(|v| !v.is_empty()));
        if program.is_some() {
            indicators.push("command");
        }
        if envelope
            .package_manager
            .as_deref()
            .is_some_and(|v| !py_strip(v).is_empty())
            || program.is_some_and(|v| package_manager_pattern().is_match(v))
        {
            indicators.push("package_manager");
        }
    }
    for risk in risk_categories {
        let indicator = match py_strip(risk) {
            "" => continue,
            "network" | "outbound_network" | "network_egress" => "network",
            "command_execution" | "runs_shell" | "executes_code" => "command",
            "reads_files" | "writes_files" | "deletes_files" => "path",
            value if sensitive_class_pattern().is_match(value) => "sensitive_data",
            _ => "other_risk",
        };
        if !indicators.contains(&indicator) {
            indicators.push(indicator);
        }
    }
    if !described && indicators.is_empty() {
        return None;
    }
    let claimed = if described {
        vec!["tool_description"]
    } else {
        vec![]
    };
    Some(json!({
        "basis": "request",
        "requestIndicators": indicators,
        "claimedCapabilities": claimed,
        "domainsContacted": [],
        "filesTouched": [],
        "observedCapabilities": [],
        "packageManagersInvoked": [],
        "sensitiveDataClasses": [],
        "subprocessesSpawned": [],
    }))
}
