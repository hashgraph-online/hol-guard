//! Known problems of a Blood package, told before an agent's command installs it.
//!
//! The answer comes from the lists already on this machine: the workspace's
//! index and rules with an account, the public list of known problems without
//! one. Nothing is requested here, and a missing, old or unsigned list says
//! nothing. Allowing `blood` as a tool answers whether the tool may run, not
//! whether this package is fine, so no saved tool grant lifts the finding.

use std::path::Path;

use guard_contracts::{GuardHookEnvelopeV2, PreToolResultV1};
use serde_json::Value;

use crate::git_rules::{raise, shell_action, Rule};
use crate::local_store_read::{open_read_only_cached, STORE_FILE_NAME};
use crate::policy_enforcement::AdmittedPolicySnapshot;

const REVIEW: &str = "native_blood_package_review";
const STOP: &str = "native_blood_package_stop";
const OBSERVED: &str = "native_blood_package_observed";

/// Whether `reason_code` is a review this overlay holds before execution.
pub(crate) fn is_review_finding(reason_code: &str) -> bool {
    reason_code == REVIEW
}

pub(crate) fn apply(
    envelope: &GuardHookEnvelopeV2,
    policy_snapshot: Option<&AdmittedPolicySnapshot>,
    result: PreToolResultV1,
) -> PreToolResultV1 {
    if result.minimum_action == "block"
        || result.action.event != "PreToolUse"
        || !shell_action(&result.action.action_type)
    {
        return result;
    }
    let Some(command) = crate::runtime_known_vulnerable::command_text(&envelope.raw_payload)
        .filter(|text| text.contains("blood") && text.contains("pkg"))
    else {
        return result;
    };
    let Some((stop, warning)) = known(envelope, &command) else {
        return result;
    };
    let message = format!("Blood package check: {warning}");
    let rule = Rule {
        action: if stop { "block" } else { "review" }.into(),
        code: if stop { STOP } else { REVIEW },
        observed: OBSERVED,
        reason: &message,
    };
    let observe = policy_snapshot.is_some_and(|snapshot| snapshot.mode == "observe");
    let mut result = raise(result, &rule, observe);
    // A call already held for its own risk keeps that decision. The person
    // still reads what is known about the package first.
    if !result.reason.contains(&message) {
        result.reason = format!("{message} {}", result.reason).trim().into();
    }
    result
}

fn known(envelope: &GuardHookEnvelopeV2, command: &str) -> Option<(bool, String)> {
    let source = &envelope.source;
    let store = Path::new(&source.guard_home).join(STORE_FILE_NAME);
    let connection = open_read_only_cached(&store).ok()??;
    let row = |statement: &str, key: &str| -> Option<Value> {
        let text: String = connection
            .query_row(statement, [key], |row| row.get(0))
            .ok()?;
        serde_json::from_str(&text).ok()
    };
    guard_command::blood_index::command_warning(
        command,
        source
            .cwd
            .as_deref()
            .map(Path::new)
            .filter(|path| path.is_absolute()),
        Some(Path::new(&source.home_dir)),
        |key| {
            row(
                "SELECT payload_json FROM sync_state WHERE state_key = ?1 LIMIT 1",
                key,
            )
        },
        |workspace| {
            row(
                "SELECT response_json FROM guard_supply_chain_bundle_cache WHERE workspace_id = ?1 LIMIT 1",
                workspace,
            )
        },
    )
}

#[cfg(test)]
#[path = "blood_package_tests.rs"]
mod tests;
