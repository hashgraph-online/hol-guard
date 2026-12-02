//! BP-T163: a browser MCP call a harness hook carries is answered with the
//! relay's rule (`browser_hook_mcp.rs`). Guard's own approval center is
//! blocked. Every other browser call keeps the ordinary MCP review here; the
//! runtime's policy floor lifts that review for routine page work only when it
//! reads the server's launch from the harness's own configuration
//! (`policy_enforcement_browser.rs`).
//!
//! The host-only source bootstrap (`guard-command-build`) mounts no browser
//! normalizer, so there every browser call keeps the ordinary MCP review.

use super::extract::GenericSignals;
#[cfg(not(guard_source_bootstrap))]
use super::result::{generic_action, generic_result};
#[cfg(not(guard_source_bootstrap))]
use crate::browser_hook_mcp::{hook_browser_decision, hook_browser_mcp_call, HookBrowserDecision};
use guard_contracts::PreToolResultV1;
#[cfg(not(guard_source_bootstrap))]
use guard_contracts::{PreToolActionTypeV1, PreToolOperationV1};
use serde_json::Value;

#[cfg(not(guard_source_bootstrap))]
const GUARD_ORIGIN_REASON_CODE: &str = crate::mcp_tool_policy::GUARD_ORIGIN;

#[cfg(guard_source_bootstrap)]
pub(super) fn evaluate(
    _harness: &str,
    _event: &str,
    _payload: &Value,
    _signals: &GenericSignals,
) -> Option<PreToolResultV1> {
    None
}

#[cfg(not(guard_source_bootstrap))]
pub(super) fn evaluate(
    harness: &str,
    event: &str,
    payload: &Value,
    signals: &GenericSignals,
) -> Option<PreToolResultV1> {
    if !matches!(event, "PreToolUse" | "beforeMCPExecution")
        || signals.sensitive_target
        || signals.exfil_intent
        || signals.prompt_injection_intent
        || signals.guard_bypass_intent
        || signals.destructive_intent
    {
        return None;
    }
    let call = hook_browser_mcp_call(harness, payload)?;
    let action = generic_action(
        harness,
        event,
        PreToolActionTypeV1::McpTool,
        PreToolOperationV1::Call,
        true,
        false,
    );
    match hook_browser_decision(&call)? {
        HookBrowserDecision::GuardOrigin => Some(generic_result(
            action,
            "block",
            GUARD_ORIGIN_REASON_CODE,
            "HOL Guard blocked a browser action on its own approval center.",
        )),
        HookBrowserDecision::Routine | HookBrowserDecision::Review(_) => None,
    }
}
