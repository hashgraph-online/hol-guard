//! CIGAR's lossless compaction of a finished Claude Code Bash call.
//!
//! Every byte a tool returns stays in the session and is read again on each
//! later model request. When CIGAR is on, an allowed Bash result whose output
//! has text that carries no information (pytest progress dots for passing
//! tests, session banners, rule padding, `git diff` index lines) is handed back
//! to Claude Code as `hookSpecificOutput.updatedToolOutput`, so the model reads
//! the shorter copy. Every failing, erroring or skipped outcome and every other
//! line stays exactly as the tool printed it. The rules live in the `hol-cigar`
//! library (`tool_output`), shared with CIGAR's own Claude Code hook.
use guard_cigar_native::tool_output::compacted_bash_result;
use serde_json::Value;

/// Puts the compacted copy of a Bash result into `response` for Claude Code.
/// Leaves `response` alone for any other app, a call Guard did not allow, a
/// result with an unknown shape, or output with too little to save.
pub(super) fn compact_bash_output(response: &mut Value, payload: &Value, harness: &str) {
    if harness != "claude-code" || !passes_output(response) {
        return;
    }
    let Some(updated) = payload.as_object().and_then(compacted_bash_result) else {
        return;
    };
    if let Some(output) = response
        .get_mut("hookSpecificOutput")
        .and_then(Value::as_object_mut)
    {
        output.insert("updatedToolOutput".into(), Value::Object(updated));
    }
}

/// Whether Guard's answer lets the original output through: an allow or a
/// warning with a `PostToolUse` slot, never a block.
fn passes_output(response: &Value) -> bool {
    let action = response.get("policy_action").and_then(Value::as_str);
    matches!(action, Some("allow" | "warn"))
        && response.get("decision").is_none()
        && response.get("continue").is_none()
        && response.pointer("/hookSpecificOutput/hookEventName")
            == Some(&Value::from("PostToolUse"))
}

#[cfg(test)]
#[path = "context_assistance_prompt_compact_tests.rs"]
mod tests;
