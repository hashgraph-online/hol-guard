//! Command extensions per enforcement mode (GSB-T104).
//!
//! On advisory and harness-contained hosts a command extension is the review
//! model: its matches raise the pre-tool floor, and this module changes
//! nothing. In enforced mode the box contains the command and the broker
//! classifies every crossing, so an extension match stops being an
//! enforcement input. It becomes an intent label for the audit log and the
//! preview ("this push came from `git push --force`").
//!
//! The person's own switches are not labels. A permission, extension or
//! lockdown the user turned off still denies in every mode. Evaluation
//! failures and uncertainty keep their floor too (S7): only the reason code
//! that means "an extension rule asked for a review" is relabelled. The
//! generic `native_command_review_required` is not: other proofs raise it,
//! and in a compound it may belong to a segment no extension matched.
//! User git rules and business policy run after this step in the hook chain
//! and are not touched here.

use guard_contracts::{EnforcementMode, PreToolResultV1};
use serde::Serialize;

/// The user's own switches. They deny in every mode.
pub const USER_SWITCH_REASONS: &[&str] = &[
    "native_command_permission_disabled",
    "native_command_extension_disabled",
    "native_command_control_authority_block",
];

/// An extension rule asked for a review. In enforced mode this is a label.
pub const EXTENSION_REVIEW_REASONS: &[&str] = &["native_command_extension_review"];

/// The reason an enforced-mode result names when it relabelled a review.
pub const INTENT_LABEL_REASON: &str = "native_command_extension_intent_label";

/// What an extension says the command means, for the audit log and preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IntentLabel {
    pub extension_id: String,
    pub rule_id: String,
    pub match_class: String,
}

/// The pre-tool result as one enforcement mode reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModeProjection {
    pub mode: EnforcementMode,
    pub decision: String,
    pub minimum_action: String,
    pub reason_code: String,
    /// True when an extension review was turned into a label.
    pub relabelled: bool,
    pub intent_labels: Vec<IntentLabel>,
}

/// The labels every matched extension rule supplies, in observation order.
pub fn intent_labels(result: &PreToolResultV1) -> Vec<IntentLabel> {
    let Some(extensions) = &result.command_extensions else {
        return Vec::new();
    };
    extensions
        .observations
        .iter()
        .map(|observation| IntentLabel {
            extension_id: observation.extension_id.clone(),
            rule_id: observation.rule_id.clone(),
            match_class: observation.match_class.clone(),
        })
        .collect()
}

/// Read one pre-tool result under `mode`.
pub fn project(mode: EnforcementMode, result: &PreToolResultV1) -> ModeProjection {
    let labels = intent_labels(result);
    let relabel = mode == EnforcementMode::Enforced
        && EXTENSION_REVIEW_REASONS.contains(&result.reason_code.as_str())
        // A required critical rule blocks under the same reason; only a
        // review floor becomes a label.
        && result.minimum_action == "review"
        && !labels.is_empty()
        && extension_evaluated(result);
    if relabel {
        return ModeProjection {
            mode,
            decision: "allow".to_owned(),
            minimum_action: "allow".to_owned(),
            reason_code: INTENT_LABEL_REASON.to_owned(),
            relabelled: true,
            intent_labels: labels,
        };
    }
    ModeProjection {
        mode,
        decision: result.decision.clone(),
        minimum_action: result.minimum_action.clone(),
        reason_code: result.reason_code.clone(),
        relabelled: false,
        intent_labels: labels,
    }
}

/// A failed or partial evaluation never becomes a label (S7).
fn extension_evaluated(result: &PreToolResultV1) -> bool {
    result
        .command_extensions
        .as_ref()
        .is_some_and(|extensions| {
            extensions.evaluation_error.is_none()
                && extensions
                    .observations
                    .iter()
                    .all(|observation| observation.uncertainty_reasons.is_empty())
        })
}

#[cfg(test)]
#[path = "extension_intent_tests.rs"]
mod tests;
