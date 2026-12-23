//! A command-line browser driver's command gets the browser decision (BPN-T087, PRD D1).
//!
//! `playwright-cli click e3` is a shell command and a browser click. The shell review has already
//! answered the first; this layer asks the browser rules about the second, as the hook asks them
//! about the MCP call that does the same, and keeps the stricter answer. Two shell reviews say no
//! more than the browser rules do, so the browser decision replaces them: the one for a program
//! Guard does not know, and the one from the command pack that names these same browser steps.
//! Every other finding of the shell review stands.

use std::path::Path;

use guard_command::browser_cli_driver::{as_mcp_payload, cli_browser_call};
use guard_contracts::{GuardHookEnvelopeV2, PreToolActionTypeV1, PreToolResultV1};
use serde_json::Value;

use crate::policy_enforcement::{
    action_rank, extension_evidence_clear, risk_action, AdmittedPolicySnapshot,
};

const UNRECORDED_REASON: &str = "browser_session_not_recorded";
const UNRECORDED_TEXT: &str = "Guard could not record which browser this command uses, so it \
     could not check the commands that follow. Try the command again.";

/// The command pack that names the browser step of each driver command.
const DRIVER_PACK: &str = "command.browser-drivers";
/// The reviews that say only that Guard does not know the program, or that a pack matched it.
const UNKNOWN_PROGRAM: &str = "native_command_review_required";
const PACK_MATCH: &str = "native_command_extension_review";

/// `shell` joined with the browser decision, when the call is one driver command. `native_review`
/// is the review the shell answer started from.
pub(crate) fn apply_to_envelope(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    policy_snapshot: Option<&AdmittedPolicySnapshot>,
    shell: PreToolResultV1,
    native_review: impl Fn(&Value) -> PreToolResultV1,
) -> Result<PreToolResultV1, String> {
    if shell.action.event != "PreToolUse" || shell.minimum_action == "block" {
        return Ok(shell);
    }
    let payload = &envelope.raw_payload;
    let (Some(call), Some(called)) = (cli_browser_call(payload), as_mcp_payload(payload)) else {
        return Ok(shell);
    };
    let guard_home = Path::new(&envelope.source.guard_home);
    if !crate::browser_cli_session::note_before(guard_home, harness, payload, &call) {
        return Ok(unrecorded(shell));
    }
    let native = native_review(&called);
    let browser = match policy_snapshot {
        // The policy reads the call from the command itself, so it knows which browser it drives.
        Some(snapshot) => {
            crate::policy_enforcement::apply_pre_tool_policy_for_hook(snapshot, envelope, native)?
        }
        None => native,
    };
    if policy_snapshot.is_some_and(|snapshot| commands_ask(snapshot, harness)) {
        return Ok(stricter(shell, browser));
    }
    Ok(join(shell, browser))
}

/// Records the browser a driver command started, once `verdict` is the answer of the whole chain:
/// a later layer may still hold a command this one let through, and a held command starts nothing.
pub(crate) fn note_verdict(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    verdict: &PreToolResultV1,
) {
    if verdict.action.event != "PreToolUse"
        || !matches!(verdict.minimum_action.as_str(), "allow" | "warn")
    {
        return;
    }
    if let Some(call) = cli_browser_call(&envelope.raw_payload) {
        crate::browser_cli_session::note_started(
            Path::new(&envelope.source.guard_home),
            harness,
            &envelope.raw_payload,
            &call,
        );
    }
}

/// Whether the person set every shell command to ask. The browser rules do not judge that setting,
/// so their answer may not replace the shell review it stands behind.
fn commands_ask(snapshot: &AdmittedPolicySnapshot, harness: &str) -> bool {
    let asks = |action: &str| action_rank(action) >= action_rank("review");
    asks(&snapshot.effective_policy.subprocess_action)
        || risk_action(snapshot, harness, "execution")
            .map_or(true, |action| action.is_some_and(|action| asks(&action)))
}

/// The payload `result` answers, when it is the browser call of a driver command.
pub(crate) fn judged_payload(result: &PreToolResultV1, payload: &Value) -> Option<Value> {
    (result.action.action_type == PreToolActionTypeV1::McpTool)
        .then(|| as_mcp_payload(payload))
        .flatten()
}

fn join(shell: PreToolResultV1, browser: PreToolResultV1) -> PreToolResultV1 {
    if shell.minimum_action == "allow" || only_names_the_browser_step(&shell) {
        return browser;
    }
    stricter(shell, browser)
}

fn stricter(shell: PreToolResultV1, browser: PreToolResultV1) -> PreToolResultV1 {
    if action_rank(&browser.minimum_action) > action_rank(&shell.minimum_action) {
        browser
    } else {
        shell
    }
}

/// Whether the shell review says nothing the browser rules do not judge themselves. A stronger
/// floor, such as one the person set on the pack, is not a plain review and stands. So does a
/// match from any other pack, and any match Guard was unsure of.
fn only_names_the_browser_step(shell: &PreToolResultV1) -> bool {
    if shell.minimum_action != "review" {
        return false;
    }
    match shell.reason_code.as_str() {
        UNKNOWN_PROGRAM => extension_evidence_clear(shell) || only_driver_pack(shell),
        PACK_MATCH => only_driver_pack(shell),
        _ => false,
    }
}

fn only_driver_pack(shell: &PreToolResultV1) -> bool {
    shell.command_extensions.as_ref().is_some_and(|evidence| {
        evidence.evaluation_error.is_none()
            && evidence.binding.uncertainty_count == 0
            && !(evidence.observations.is_empty() && evidence.permission_observations.is_empty())
            && evidence
                .observations
                .iter()
                .all(|seen| seen.extension_id == DRIVER_PACK && seen.uncertainty_reasons.is_empty())
            && evidence
                .permission_observations
                .iter()
                .all(|seen| seen.extension_id == DRIVER_PACK && seen.uncertainty_reasons.is_empty())
    })
}

fn unrecorded(mut result: PreToolResultV1) -> PreToolResultV1 {
    result.decision = "deny".into();
    result.minimum_action = "block".into();
    result.policy_action = "block".into();
    result.reason_code = UNRECORDED_REASON.into();
    result.reason = UNRECORDED_TEXT.into();
    result.explicitly_benign = false;
    result
}

#[cfg(test)]
#[path = "browser_cli_command_tests.rs"]
mod tests;
