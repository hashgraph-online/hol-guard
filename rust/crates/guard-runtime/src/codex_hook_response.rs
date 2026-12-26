//! Keep daemon answers inside the hook output schema. Event identity and
//! permission aliases are shared with the resident and standalone renderer.

use crate::claude_hook_bridge_render::py_strip;
use crate::hook_env_stamp::{json_string, set_member};
pub(crate) use crate::hook_payload_facts_op::is_permission_request;
use crate::pyjson::PyVal;

pub(crate) const PRE_TOOL_USE: &str = "PreToolUse";
pub(crate) const POST_TOOL_USE: &str = "PostToolUse";
pub(crate) const FAIL_CLOSED_REASON: &str = "HOL Guard could not authenticate the local daemon. \
Run `hol-guard daemon repair` from a terminal, then retry.";

pub(crate) const UNAVAILABLE_REASON: &str = "HOL Guard could not authenticate the local daemon \
(daemon_unavailable). Guard may still be recovering: retry the same action once. If it fails \
again, ask the user to run `hol-guard daemon repair`.";

/// The daemon's refusal while it is still starting. The bridge waits a
/// bounded time and asks again before passing it on.
pub(crate) const STARTING_REASON: &str = "HOL Guard is still starting (it restarts after each update), so it could not review this action and did not run it. Retry in a few seconds.";

const UNIVERSAL_KEYS: [&str; 4] = ["continue", "stopReason", "suppressOutput", "systemMessage"];
const POST_TOOL_OUTPUT_KEYS: [&str; 3] =
    ["hookEventName", "additionalContext", "updatedMCPToolOutput"];

pub(crate) fn runtime_hook_event_name(payload: &[(String, PyVal)]) -> String {
    crate::hook_payload_facts_op::event_from_fields(|key| {
        match payload.iter().find(|(name, _)| name == key) {
            Some((_, PyVal::Str(value))) => Some(value.as_str()),
            _ => None,
        }
    })
}

/// The answer for a tool call the daemon gave no verdict on, naming the
/// state and the way out. It keeps the sentence Codex users already know and
/// adds the typed state `daemon_unavailable`. The hook schedules a restart,
/// so a retry usually succeeds; the agent is told to retry and to leave the
/// repair command to the user, since an agent shell may not have it on
/// PATH. Events other than a tool or permission call carry no tool to block
/// and keep `fail_closed`.
pub(crate) fn unavailable(event_name: &str) -> String {
    if event_name == PRE_TOOL_USE || is_permission_request(event_name) {
        fail_closed_with(event_name, UNAVAILABLE_REASON)
    } else {
        fail_closed(event_name)
    }
}

/// `json.dumps(_fail_closed(event_name), separators=(",", ":"))`.
pub(crate) fn fail_closed(event_name: &str) -> String {
    fail_closed_with(event_name, FAIL_CLOSED_REASON)
}

pub(crate) fn fail_closed_with(event_name: &str, reason: &str) -> String {
    let reason = json_string(reason, true, false);
    if is_permission_request(event_name) {
        format!(
            "{{\"hookSpecificOutput\":{{\"hookEventName\":\"PermissionRequest\",\
\"decision\":{{\"behavior\":\"deny\",\"message\":{reason}}}}}}}"
        )
    } else if event_name == PRE_TOOL_USE {
        format!(
            "{{\"hookSpecificOutput\":{{\"hookEventName\":\"PreToolUse\",\
\"permissionDecision\":\"deny\",\"permissionDecisionReason\":{reason}}}}}"
        )
    } else {
        format!("{{\"continue\":true,\"systemMessage\":{reason}}}")
    }
}

/// The PreToolUse `hookSpecificOutput` Codex accepts, from the daemon's.
fn cleaned_pre_tool_output(
    hook_output: &PyVal,
    response: &[(String, PyVal)],
    filtered: &mut Vec<(String, PyVal)>,
) -> PyVal {
    let mut cleaned = vec![(
        "hookEventName".to_owned(),
        PyVal::Str(PRE_TOOL_USE.to_owned()),
    )];
    let PyVal::Dict(_) = hook_output else {
        return PyVal::Dict(cleaned);
    };
    let policy_action = response
        .iter()
        .find(|(key, _)| key == "policy_action")
        .map(|(_, value)| value);
    let mut normalized = match hook_output.get("permissionDecision") {
        Some(PyVal::Str(decision)) => py_strip(decision).to_lowercase(),
        _ => String::new(),
    };
    if matches!(policy_action, Some(PyVal::Str(action)) if action == "deny") {
        normalized = "deny".to_owned();
    }
    let reason = hook_output.get("permissionDecisionReason");
    match normalized.as_str() {
        "deny" | "ask" => {
            cleaned.push((
                "permissionDecision".to_owned(),
                PyVal::Str(normalized.clone()),
            ));
            if let Some(PyVal::Str(text)) = reason {
                if !text.is_empty() {
                    cleaned.push((
                        "permissionDecisionReason".to_owned(),
                        PyVal::Str(text.clone()),
                    ));
                }
            }
        }
        "allow" => match hook_output.get("updatedInput") {
            Some(updated @ PyVal::Dict(_)) => {
                cleaned.push((
                    "permissionDecision".to_owned(),
                    PyVal::Str("allow".to_owned()),
                ));
                cleaned.push(("updatedInput".to_owned(), updated.clone()));
            }
            _ => {
                let warned = matches!(policy_action, Some(PyVal::Str(action)) if action == "warn");
                let has_message = filtered
                    .iter()
                    .find(|(key, _)| key == "systemMessage")
                    .is_some_and(|(_, value)| value.truthy());
                if let Some(PyVal::Str(text)) = reason {
                    if warned && !py_strip(text).is_empty() && !has_message {
                        set_member(filtered, "systemMessage", PyVal::Str(text.clone()));
                    }
                }
            }
        },
        _ => {}
    }
    PyVal::Dict(cleaned)
}

/// `codex_hook_response(response, event_name=event_name)`.
pub(crate) fn codex_hook_response(response: &[(String, PyVal)], event_name: &str) -> PyVal {
    let post_tool = event_name == POST_TOOL_USE;
    let allowed = |key: &str| {
        UNIVERSAL_KEYS.contains(&key)
            || key == "hookSpecificOutput"
            || (post_tool && (key == "decision" || key == "reason"))
    };
    let mut filtered: Vec<(String, PyVal)> = response
        .iter()
        .filter(|(key, _)| allowed(key))
        .cloned()
        .collect();
    let hook_output = filtered
        .iter()
        .position(|(key, _)| key == "hookSpecificOutput");
    if post_tool {
        if let Some(index) = hook_output {
            match &filtered[index].1 {
                PyVal::Dict(entries) => {
                    let kept = entries
                        .iter()
                        .filter(|(key, _)| POST_TOOL_OUTPUT_KEYS.contains(&key.as_str()))
                        .cloned()
                        .collect();
                    filtered[index].1 = PyVal::Dict(kept);
                }
                _ => {
                    filtered.remove(index);
                }
            }
        }
        return PyVal::Dict(filtered);
    }
    if event_name == PRE_TOOL_USE {
        if let Some(index) = hook_output {
            let original = filtered[index].1.clone();
            let cleaned = cleaned_pre_tool_output(&original, response, &mut filtered);
            filtered[index].1 = cleaned;
        }
    }
    PyVal::Dict(filtered)
}

#[cfg(all(test, unix))]
#[path = "codex_hook_response_tests.rs"]
mod tests;
