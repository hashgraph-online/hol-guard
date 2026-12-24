//! Rejudge fixed literal spellings, preserving the original authority floor.
use super::{plain_names, spelled, written_out};
use super::super::{reviewed, EVALUATION_FAILED};
use crate::pretool::generic::optional_workspace_box::ProjectionVerdict;
use guard_contracts::{PreToolActionTypeV1, PreToolOperationV1, PreToolResultV1};
use serde_json::Value;

struct Projected {
    written: String,
    verdict: ProjectionVerdict,
}

// Historical untyped callers are allowed no optional-containment recovery.
#[cfg(test)]
pub(in crate::pretool) fn rejudge(
    raw: PreToolResultV1,
    payload: &Value,
    home: Option<&str>,
    judge: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    rejudge_with_optional(raw, payload, home, |payload| ProjectionVerdict {
        primary: judge(payload),
        optional_review: None,
    })
}

/// Judge fixed settings only for an evaluation failure or an existing
/// approval; preserve required containment and hard refusals.
pub(in crate::pretool) fn rejudge_with_optional(
    raw: PreToolResultV1,
    payload: &Value,
    home: Option<&str>,
    judge: impl Fn(&Value) -> ProjectionVerdict,
) -> PreToolResultV1 {
    let failed = raw.minimum_action == "block" && raw.reason_code == EVALUATION_FAILED;
    let required_failure =
        raw.minimum_action == "sandbox-required" && raw.reason_code == EVALUATION_FAILED;
    let asks = matches!(raw.minimum_action.as_str(), "review" | "require-reapproval");
    if !failed && !asks && !required_failure {
        return raw;
    }
    let Some(command) = crate::pretool::generic::extract_generic_signals(payload)
        .ok()
        .and_then(|signals| signals.command)
    else {
        return raw;
    };
    let spelled = spelled::plainly(&command);
    let text = spelled.as_deref().unwrap_or(&command);
    // A command that already asks changes its answer only for a danger found.
    let counts = |judged: &Projected| failed || names_a_danger(&judged.verdict.primary);
    // The second reader follows settings past constructs the first stops at.
    let judged = written_out(text)
        .or_else(|| spelled.clone())
        .and_then(|written| judged_as(payload, &command, written, &judge))
        .filter(counts)
        .or_else(|| {
            let written = plain_names::written_out(text, home)?;
            let judged = judged_as(payload, &command, written, &judge)?;
            // Credentials and Guard's own settings keep the stop they had.
            (judged.verdict.primary.minimum_action == "block"
                || !crate::native_command_controls::writes_out_a_protected_path(
                    text,
                    &judged.written,
                ))
            .then_some(judged)
            .filter(counts)
        });
    let Some(judged) = judged else {
        return raw;
    };
    // A protected path declined by the launch reader retains its stop.
    if judged.verdict.primary.minimum_action != "block"
        && crate::native_command_controls::launch_text_hides_a_protected_path(&command)
    {
        return raw;
    }
    let Projected { written, verdict } = judged;
    let ProjectionVerdict { primary, optional_review } = verdict;
    match primary.minimum_action.as_str() {
        "block" | "review" | "require-reapproval" => primary,
        // Only the actual completed local optional conversion can recover
        // the ordinary review it displaced. The raw execution is never
        // made sandbox-launchable, nor is a real required floor relaxed.
        "sandbox-required" if failed && original_command_refusal(&raw, &primary) => {
            optional_review
                .and_then(|witness| witness.into_review(&command, &written))
                .filter(|review| same_review_authority(&primary, review))
                .unwrap_or(raw)
        }
        "sandbox-required" => raw,
        "allow" | "warn" => reviewed(primary),
        _ => raw,
    }
}

fn original_command_refusal(raw: &PreToolResultV1, primary: &PreToolResultV1) -> bool {
    raw.policy_action == "block"
        && raw.decision == "deny"
        && !raw.explicitly_benign
        && !raw.action.sensitive_target
        && raw.action.event == "PreToolUse"
        && raw.action.action_type == PreToolActionTypeV1::Command
        && raw.action.operation == PreToolOperationV1::Execute
        && raw.schema == primary.schema
        && raw.version == primary.version
        && raw.authority == primary.authority
        && raw.action.harness == primary.action.harness
        && raw.prompt_risk_classes.iter().all(|risk| primary.prompt_risk_classes.contains(risk))
}

fn same_review_authority(primary: &PreToolResultV1, review: &PreToolResultV1) -> bool {
    matches!(review.minimum_action.as_str(), "review" | "require-reapproval")
        && review.policy_action == review.minimum_action
        && review.decision == "deny"
        && primary.policy_action == "sandbox-required"
        && primary.decision == "deny"
        && !primary.explicitly_benign
        && !review.explicitly_benign
        && !review.action.sensitive_target
        && review.action.bounded
        && review.action.event == "PreToolUse"
        && review.action.action_type == PreToolActionTypeV1::Command
        && review.action.operation == PreToolOperationV1::Execute
        && primary.schema == review.schema
        && primary.version == review.version
        && primary.authority == review.authority
        && primary.action == review.action
        && primary.command_extensions == review.command_extensions
        && primary.prompt_risk_classes == review.prompt_risk_classes
}

/// The verdict for `written` in place of `command`, or `None` when that text
/// could not be evaluated either.
fn judged_as(
    payload: &Value,
    command: &str,
    written: String,
    judge: impl Fn(&Value) -> ProjectionVerdict,
) -> Option<Projected> {
    let projected = crate::pretool::generic::payload_with_command(payload, command, &written);
    if projected == *payload {
        return None;
    }
    let verdict = judge(&projected);
    (verdict.primary.reason_code != EVALUATION_FAILED).then_some(Projected { written, verdict })
}

/// Whether `judged` stops the command for something it found. A block that
/// only says a rule could not be read is no reason to take an approval away.
fn names_a_danger(judged: &PreToolResultV1) -> bool {
    judged.minimum_action == "block" && judged.reason_code != "native_command_extension_uncertain"
}
