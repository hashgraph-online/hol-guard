//! The edge results the resident returns as the daemon would, and the
//! daemon's rule for which event a hook is.

use super::workspace::python_strip;
use super::{
    HookDirectDefer, EVENT_NAME_FIELDS, POST_TOOL_EVENT_NAMES, POST_TOOL_USE, PRE_TOOL_EVENT_NAMES,
    PRE_TOOL_USE, USER_PROMPT_EVENT_NAMES, USER_PROMPT_SUBMIT,
};
use serde_json::{Map, Value};

/// The edge result for `event`, when it carries the result and harness
/// response the daemon reads.
pub(super) fn reviewed_edge(edge: &[u8], event: &str) -> Result<Value, HookDirectDefer> {
    let parsed: Value = serde_json::from_slice(edge).map_err(|_| HookDirectDefer::EdgeFailed)?;
    if parsed.get("event_name").and_then(Value::as_str) != Some(event)
        || !parsed.get("result").is_some_and(Value::is_object)
        || !parsed.get("harness_response").is_some_and(Value::is_object)
    {
        return Err(HookDirectDefer::EdgeFailed);
    }
    Ok(parsed)
}

/// The edge result to return as is, when the daemon would pass it through
/// unchanged:
///
/// - an allow, with an allow or warn floor. The daemon asks for approval
///   only on review and require-reapproval floors, so a warn is recorded and
///   run like an allow.
/// - a terminal block or sandbox requirement. The daemon routes a Claude Code
///   sandbox requirement to contained execution, which defers here with
///   `contained` and is otherwise routed by the caller; any other denial keeps
///   the edge's harness response, the command-control repair link included. A
///   saved approval never lowers a terminal action, and the daemon checks
///   custom block rules only against an allow.
pub(super) fn pre_tool_answer(edge: &[u8], contained: bool) -> Result<Value, HookDirectDefer> {
    let parsed = reviewed_edge(edge, PRE_TOOL_USE)?;
    let result = parsed.get("result");
    let field = |name: &str| {
        result
            .and_then(|result| result.get(name))
            .and_then(Value::as_str)
    };
    let passed_through = match (field("decision"), field("minimum_action")) {
        (Some("allow"), Some("allow" | "warn")) => true,
        (Some("deny" | "block"), Some("block")) => true,
        (Some("deny" | "block"), Some("sandbox-required")) => !contained,
        _ => false,
    };
    if !passed_through {
        return Err(HookDirectDefer::NotAllow);
    }
    Ok(parsed)
}

/// Why the daemon, rather than the resident, should settle a review the edge
/// gave this `PreToolUse` when the resident's short budget may be all that
/// caused it: a Git read whose configuration could not be settled, which may
/// also mean a configured helper, or an extension check that ran out of time.
pub(super) fn budget_bound_review(edge: &[u8]) -> Option<HookDirectDefer> {
    budget_bound_reason(&reviewed_edge(edge, PRE_TOOL_USE).ok()?)
}

/// [`budget_bound_review`] for an edge answer already read.
pub(super) fn budget_bound_reason(parsed: &Value) -> Option<HookDirectDefer> {
    match parsed.pointer("/result/reason_code")?.as_str()? {
        "native_git_execution_context_review" | "native_git_helper_context_review" => {
            Some(HookDirectDefer::GitContextReview)
        }
        "native_command_extension_evaluation_timed_out" => Some(HookDirectDefer::ExtensionTimedOut),
        // A mandatory containment floor is still terminal. Only this typed
        // block gets another full check, not an approval or a no-verdict lane.
        "native_shell_deferred_text_containment_timed_out"
            if parsed["result"]["minimum_action"].as_str() == Some("block")
                && parsed["result"]["policy_action"].as_str() == Some("block")
                && parsed["result"]["decision"].as_str() == Some("deny")
                && parsed["result"]["explicitly_benign"].as_bool() == Some(false) =>
        {
            Some(HookDirectDefer::ExtensionTimedOut)
        }
        "native_command_extension_evaluation_failed"
            if parsed
                .pointer("/result/command_extensions/deadline_expired")
                .and_then(Value::as_bool)
                == Some(true)
                && parsed
                    .pointer("/result/minimum_action")
                    .and_then(Value::as_str)
                    == Some("review") =>
        {
            Some(HookDirectDefer::ExtensionTimedOut)
        }
        _ => None,
    }
}

/// Whether the edge classified this `PreToolUse` as one that runs a shell
/// command, the only kind an exact-command rule applies to. An edge the
/// resident cannot read counts as one, so the daemon decides it.
pub(super) fn shell_action(edge: &[u8]) -> bool {
    let Ok(parsed) = reviewed_edge(edge, PRE_TOOL_USE) else {
        return true;
    };
    matches!(
        parsed
            .pointer("/result/action/action_type")
            .and_then(Value::as_str),
        Some("command" | "package" | "process_service" | "network" | "shell" | "shell_command")
    )
}

/// The edge result to return as is: the daemon passes every reviewed
/// `PostToolUse` of these harnesses through unchanged.
pub(super) fn post_tool_answer(edge: &[u8]) -> Result<Value, HookDirectDefer> {
    reviewed_edge(edge, POST_TOOL_USE)
}

/// The edge result the daemon returns: it passes a reviewed
/// `UserPromptSubmit` through once it accepts the receipt, and answers one
/// without a receipt as unavailable. The edge already carries Guard's Claude
/// Code notice in its harness response.
pub(super) fn prompt_answer(edge: &[u8]) -> Result<Value, HookDirectDefer> {
    let parsed = reviewed_edge(edge, USER_PROMPT_SUBMIT)?;
    if !parsed.get("receipt").is_some_and(Value::is_object) {
        return Err(HookDirectDefer::EdgeFailed);
    }
    Ok(parsed)
}

/// The daemon's event name rule: the first non-blank name field decides, and
/// a payload without one is a `PreToolUse`. Only the two tool events and a
/// prompt can be answered here.
pub(super) fn direct_event(
    payload: &Map<String, Value>,
) -> Result<Option<&'static str>, HookDirectDefer> {
    for field in EVENT_NAME_FIELDS {
        let Some(value) = payload.get(field).and_then(Value::as_str) else {
            continue;
        };
        let Some(stripped) = python_strip(value)? else {
            continue;
        };
        let compact: String = stripped
            .chars()
            .filter(|character| !matches!(character, '_' | '-'))
            .collect();
        if !compact.is_ascii() {
            return Ok(None);
        }
        let compact = compact.to_ascii_lowercase();
        return Ok(if PRE_TOOL_EVENT_NAMES.contains(&compact.as_str()) {
            Some(PRE_TOOL_USE)
        } else if POST_TOOL_EVENT_NAMES.contains(&compact.as_str()) {
            Some(POST_TOOL_USE)
        } else if USER_PROMPT_EVENT_NAMES.contains(&compact.as_str()) {
            Some(USER_PROMPT_SUBMIT)
        } else {
            None
        });
    }
    Ok(Some(PRE_TOOL_USE))
}
