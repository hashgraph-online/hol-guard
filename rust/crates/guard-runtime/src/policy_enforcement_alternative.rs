//! Proven alternatives and factual context for an action Guard stopped.
//!
//! Only the text changes here. The verdict, its reason code and what an
//! approval would cover are settled before this runs, and whatever the agent
//! runs next is judged on its own.
use guard_contracts::{PreToolActionTypeV1, PreToolOperationV1, PreToolResultV1};
use serde_json::Value;

use super::FloorCause;

/// The package script setting holds lifecycle scripts, not the install. These
/// are the forms `no_script_install_command` proves, which the setting skips.
const NO_SCRIPT_INSTALL: &str = "This setting holds package lifecycle scripts. \
An install of the committed lockfile with scripts turned off is not held by it: run \
`bun install --frozen-lockfile --ignore-scripts`, `npm ci --ignore-scripts` or \
`pnpm install --frozen-lockfile --ignore-scripts --ignore-pnpmfile` on its own, choosing the \
manager whose lockfile the project commits (`bun.lock`, `package-lock.json` or `pnpm-lock.yaml`), \
then run tests or builds as separate commands.";

/// A marker is not proof why a patch was stopped. Do not replace an
/// evaluator's explanation or suggest splitting an unproven action.
pub(super) const RENAME_MARKER_NOTICE: &str =
    "This patch input also contains a rename marker (`*** Move to:`). \
This alone does not establish why the request was stopped; the original reason still applies.";

/// Adds a proven alternative or factual context to a stopped action's text.
/// `raised_by` is the policy setting that stopped it, if one did.
pub(super) fn name_alternative(
    output: &mut PreToolResultV1,
    raised_by: Option<FloorCause>,
    payload: &Value,
) {
    match raised_by {
        Some(FloorCause::Risk("package_script"))
            if output.action.action_type == PreToolActionTypeV1::Package
                && output.action.operation == PreToolOperationV1::Install
                && guard_command::pretool::held_command_installs(payload) =>
        {
            append(output, NO_SCRIPT_INSTALL);
        }
        Some(FloorCause::Risk("persistence"))
            if output.decision == "deny"
                && matches!(
                    output.minimum_action.as_str(),
                    "review" | "require-reapproval"
                )
                && rename_marker_in_patch(payload) =>
        {
            append(output, RENAME_MARKER_NOTICE);
        }
        None => {
            // Extension evaluation failure can mean no verdict was reached.
            // Preserve its exact recovery explanation, including on a hard block.
            if output.decision == "deny"
                && output.minimum_action == "review"
                && output.reason_code == "native_command_review_required"
                && rename_marker_in_patch(payload)
            {
                append(output, RENAME_MARKER_NOTICE);
            }
        }
        _ => {}
    }
}

fn append(output: &mut PreToolResultV1, text: &str) {
    output.reason.push(' ');
    output.reason.push_str(text);
}

/// Whether a Codex patch input contains a rename marker. This is a text
/// observation only, not proof of valid patch syntax or of any policy cause.
fn rename_marker_in_patch(payload: &Value) -> bool {
    let named = |key: &str| payload.get(key).and_then(Value::as_str);
    if !named("tool_name").is_some_and(|name| name.trim().eq_ignore_ascii_case("apply_patch")) {
        return false;
    }
    ["command", "input", "patch"]
        .iter()
        .filter_map(|key| payload.pointer(&format!("/tool_input/{key}")))
        .filter_map(Value::as_str)
        .any(|patch| {
            let mut lines = patch.lines().skip_while(|line| line.trim().is_empty());
            lines
                .next()
                .is_some_and(|line| line.trim() == "*** Begin Patch")
                && lines
                    .take_while(|line| line.trim() != "*** End Patch")
                    .any(|line| line.starts_with("*** Move to:"))
        })
}
