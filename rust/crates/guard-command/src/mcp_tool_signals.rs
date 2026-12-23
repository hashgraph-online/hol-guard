//! MCP tool-call risk signals and summary text.
//!
//! Port of the Python `_risk_signals_from_categories`,
//! `_risk_summary_from_signals` and the policy `summary_code` mapping in
//! `mcp_tool_calls.py`. Category extraction, browser scope, target redaction
//! and sensitive-surface detection stay in `mcp_tool_risk` and
//! `browser_mcp_intent`; this module only composes them into display text.

use guard_contracts::{
    BrowserIntentV1, BrowserMcpArgumentsV1, BrowserMcpDisplayIntentV1, BrowserMcpRequestV1,
    BrowserMcpResultV1, McpToolArgumentsV1, McpToolRiskInputV1,
};
use serde_json::{json, Map, Value};

use crate::browser_mcp_intent::evaluate_browser_mcp;
use crate::mcp_tool_risk::evaluate_tool_risk;

const ERR_CATEGORY: &str = "native_mcp_tool_evidence_unknown_category";
const ERR_SUMMARY: &str = "native_mcp_tool_evidence_unknown_summary_code";

/// The value the risk classifier reads, shaped like the Python argument.
pub fn risk_arguments(arguments: &McpToolArgumentsV1) -> Value {
    match arguments {
        McpToolArgumentsV1::Mapping { entries } => {
            Value::Object(entries.iter().cloned().collect::<Map<String, Value>>())
        }
        McpToolArgumentsV1::Json { text } => Value::String(text.clone()),
        McpToolArgumentsV1::Other { value } => value.clone(),
    }
}

pub fn browser_arguments(arguments: &McpToolArgumentsV1) -> BrowserMcpArgumentsV1 {
    match arguments {
        McpToolArgumentsV1::Mapping { entries } => BrowserMcpArgumentsV1::Mapping {
            entries: entries.clone(),
        },
        McpToolArgumentsV1::Json { text } => BrowserMcpArgumentsV1::Json { text: text.clone() },
        McpToolArgumentsV1::Other { .. } => BrowserMcpArgumentsV1::Other,
    }
}

struct BrowserSignalContext {
    target: String,
    surfaces: Vec<String>,
    step_kind: Option<guard_contracts::BrowserStepKindV1>,
    secret_kind: Option<guard_contracts::BrowserSecretKindV1>,
}

fn browser_context(
    input: &McpToolRiskInputV1,
) -> Result<Option<BrowserSignalContext>, &'static str> {
    let arguments = browser_arguments(&input.arguments);
    let normalized = evaluate_browser_mcp(&BrowserMcpRequestV1::Normalize {
        artifact: input.artifact.clone(),
        arguments: arguments.clone(),
    })?;
    let BrowserMcpResultV1::Normalize {
        intent: Some(intent),
    } = normalized
    else {
        return Ok(None);
    };
    let display_intent: BrowserIntentV1 = intent.intent;
    let displayed = evaluate_browser_mcp(&BrowserMcpRequestV1::Display {
        intent: BrowserMcpDisplayIntentV1 {
            intent: display_intent,
            operation: intent.operation.clone(),
            target_domain: intent.target_domain.clone(),
            target_origin: intent.target_origin.clone(),
        },
        arguments,
        card: None,
    })?;
    let BrowserMcpResultV1::Display { target, .. } = displayed else {
        return Err("native_mcp_tool_evidence_browser_display_invalid");
    };
    let surfaces = intent
        .sensitive_surface_flags
        .iter()
        .filter_map(|flag| serde_json::to_value(flag).ok())
        .filter_map(|flag| flag.as_str().map(str::to_owned))
        .collect();
    Ok(Some(BrowserSignalContext {
        target,
        surfaces,
        step_kind: intent.step_kind,
        secret_kind: intent.secret_kind,
    }))
}

/// The reason an agent and the dashboard read for an R-SELF block. It names no address: the
/// approval center's URL must never reach the agent that was stopped from opening it.
/// The signal an R-SELF block records. Receipts carry it in `changed_capabilities`, which is
/// how the block message and the dashboard recognise the block.
pub const GUARD_ORIGIN_SIGNAL: &str = "browser action on Guard's own approval center";

pub const GUARD_ORIGIN_SUMMARY: &str = "Guard blocked this browser action because it reaches \
     Guard's own approval center. Only the person using this computer answers Guard's requests; \
     do not open, click or read the approval center from an agent. Ask the user to review any \
     pending request themselves.";

fn signal_for(category: &str, browser: Option<&BrowserSignalContext>) -> Option<String> {
    let fixed = match category {
        "filesystem_access" => Some("call shape implies filesystem path access"),
        "destructive_mutation" => Some("tool name implies destructive file or system changes"),
        "command_execution" => Some("tool name implies shell or command execution"),
        "outbound_network" => Some("call arguments imply outbound network activity"),
        "secret_access" => Some("call arguments mention sensitive local files or secrets"),
        "privileged_system_mutation" => Some("call arguments imply privileged system mutation"),
        "tool_schema_mismatch" => Some("tool name understates dangerous schema capabilities"),
        "browser_guard_origin" => Some(GUARD_ORIGIN_SIGNAL),
        "browser_shared_profile" => {
            browser.map(|_| "browser MCP uses a shared or remote-debugging profile")
        }
        _ => None,
    };
    if let Some(text) = fixed {
        return Some(text.to_owned());
    }
    let browser = browser?;
    let target = &browser.target;
    Some(match category {
        "browser_navigation" => format!("browser navigation to {target}"),
        "browser_inspection" => format!("browser inspection of {target}"),
        "browser_interaction" => format!("browser interaction on {target}"),
        "browser_transfer" => format!("browser file transfer involving {target}"),
        "browser_privileged" => format!("privileged browser access to {target}"),
        "browser_external_domain" => format!("first navigation to external domain {target}"),
        "browser_sensitive_surface" => format!(
            "browser action touches sensitive surfaces: {}",
            browser.surfaces.join(", ")
        ),
        "browser_lookalike_site" => format!(
            "{target} looks like a known site but is a different site, or mixes letters of more than one script"
        ),
        "browser_special_address" => format!(
            "{target} is a file on this computer, a page held in the address, a browser settings \
             page, or an address that hid direction controls or sign-in details"
        ),
        "browser_local_after_public" => format!(
            "browser step opens {target} on this computer or its local network after a page on \
             the open web"
        ),
        "browser_cloud_metadata" => {
            format!("browser step reaches {target}, a cloud metadata address")
        }
        "browser_change" => format!(
            "browser step on {target} changes the browser itself: its extensions, profile, \
             passkeys, certificates, proxy, download folder, page security rules or request headers"
        ),
        "browser_sign_in_state" => {
            "browser step saves or loads a file that holds the browser's sign-ins".to_owned()
        }
        "browser_device_permission" => format!(
            "browser step on {target} gives pages the camera, microphone, screen, a connected \
             device, or a permission Guard cannot name"
        ),
        "browser_high_stakes_step" => format!(
            "browser step on {target} is high stakes: {}",
            browser
                .step_kind
                .map_or("unknown", crate::browser_step_kind::step_kind_label)
        ),
        "browser_typed_secret" => format!(
            "browser step types {} on {target}",
            browser
                .secret_kind
                .map_or("a secret", crate::browser_secret_kind::secret_kind_label)
        ),
        _ => return None,
    })
}

/// Python `str.capitalize`: first character upper-cased, the rest lower-cased.
fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => first
            .to_uppercase()
            .chain(chars.as_str().chars().flat_map(char::to_lowercase))
            .collect(),
    }
}

fn risk_summary(signals: &[String]) -> String {
    match signals {
        [] => "No high-risk signal was detected in this tool call.".to_owned(),
        [only] => format!("{}.", capitalize(only)),
        [first, rest @ ..] => format!(
            "{}, and it also {}.",
            capitalize(first),
            rest.join(", and it also ")
        ),
    }
}

/// `{risk_categories, signals, summary}` for one tool call.
pub fn evaluate_risk_evidence(input: &McpToolRiskInputV1) -> Result<Value, &'static str> {
    let categories = match &input.risk_categories {
        Some(categories) => categories.clone(),
        None => evaluate_tool_risk(&input.artifact, &risk_arguments(&input.arguments))?,
    };
    let browser = browser_context(input)?;
    let signals = categories
        .iter()
        .map(|category| signal_for(category, browser.as_ref()).ok_or(ERR_CATEGORY))
        .collect::<Result<Vec<_>, _>>()?;
    let summary = match input.summary_code.as_deref() {
        None | Some("risk") => risk_summary(&signals),
        Some("no_risk") => "Guard did not detect a high-risk signal in this tool call.".to_owned(),
        Some("guard_origin") => GUARD_ORIGIN_SUMMARY.to_owned(),
        Some("loopback_dev") => {
            "Guard allowed this routine browser action on a local development server.".to_owned()
        }
        Some("configuration_stricter") => {
            "Local Guard's current configuration is stricter than the tool-call-specific recommendation."
                .to_owned()
        }
        Some(_) => return Err(ERR_SUMMARY),
    };
    Ok(json!({
        "risk_categories": categories,
        "signals": signals,
        "summary": summary,
    }))
}

#[cfg(test)]
pub(crate) fn guard_origin_signal_for_test() -> String {
    signal_for("browser_guard_origin", None).unwrap_or_default()
}
