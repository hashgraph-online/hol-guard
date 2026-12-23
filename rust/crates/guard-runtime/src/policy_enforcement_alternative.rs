//! What an agent can do instead of an action Guard stopped.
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

/// Codex renames a file inside the patch that edits it. Neither text it got
/// back said so: one named the persistence setting, the other a script it had
/// not run. It gave up, or reported the change as made.
pub(super) const RENAME_APART: &str =
    "This patch also renames a file (`*** Move to:`), and Guard does not \
let that through without a review. No part of the patch was applied. Rename the file with `mv` as \
its own command, then send the edits as a patch at the new path, without `*** Move to:`.";
const UNMATCHED_RENAME: &str =
    "HOL Guard could not match this patch to the installed extension controls, so it stays blocked.";

/// Adds what to do instead to the text of a stopped action, when Guard knows
/// it. `raised_by` is the policy setting that stopped it, if one did.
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
            if output.decision == "deny" && renames_in_a_patch(payload) =>
        {
            append(output, RENAME_APART);
        }
        None if output.decision == "deny" && renames_in_a_patch(payload) => {
            match output.reason_code.as_str() {
                "native_command_extension_evaluation_failed" => {
                    output.reason = UNMATCHED_RENAME.to_owned();
                    append(output, RENAME_APART);
                }
                "native_command_review_required" => append(output, RENAME_APART),
                _ => {}
            }
        }
        _ => {}
    }
}

fn append(output: &mut PreToolResultV1, text: &str) {
    output.reason.push(' ');
    output.reason.push_str(text);
}

/// Whether the call is a Codex patch with a rename line in it. Text after the
/// patch ends is not part of it.
fn renames_in_a_patch(payload: &Value) -> bool {
    let named = |key: &str| payload.get(key).and_then(Value::as_str);
    if !named("tool_name").is_some_and(|name| name.trim().eq_ignore_ascii_case("apply_patch")) {
        return false;
    }
    ["command", "input", "patch"]
        .iter()
        .filter_map(|key| payload.pointer(&format!("/tool_input/{key}")))
        .filter_map(Value::as_str)
        .any(|patch| {
            patch.trim_start().starts_with("*** Begin Patch")
                && (patch.lines())
                    .take_while(|line| line.trim_end() != "*** End Patch")
                    .any(|line| line.starts_with("*** Move to:"))
        })
}
