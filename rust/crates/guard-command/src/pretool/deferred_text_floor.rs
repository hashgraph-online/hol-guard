//! Deferred-text decisions compose without turning mandatory sandboxing into approval.

use guard_contracts::PreToolResultV1;
use serde_json::Value;

use super::{later_text_written_out, may_defer};
use crate::pretool::PathContext;

const REVIEW_CODE: &str = "native_shell_deferred_text_review";
const REVIEW_REASON: &str = "HOL Guard requires review because this command gives the shell text to run \
     later (`trap`, `alias` or a callback option) that cannot be checked in advance. Run that \
     step as a command of its own instead.";
pub(super) const CONFLICT_CODE: &str = "native_shell_deferred_text_containment_conflict";
const CONFLICT_REASON: &str = "HOL Guard blocked this command because its deferred shell text \
     cannot be checked under the mandatory containment floor. Run the deferred step separately.";

const REVIEW: usize = 2;
const REAPPROVAL: usize = 3;
const SANDBOXED: usize = 4;

fn strictness(result: &PreToolResultV1) -> usize {
    [
        "allow",
        "warn",
        "review",
        "require-reapproval",
        "sandbox-required",
        "block",
    ]
    .iter()
    .position(|action| *action == result.minimum_action)
    .unwrap_or(usize::MAX)
}

/// Judge the deferred text only on the existing allow/warn/contained lane.
/// The original review, reapproval and hard refusal routes stay intact.
pub(in crate::pretool) fn rejudge(
    raw: PreToolResultV1,
    payload: &Value,
    context: PathContext<'_>,
    judge: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    if !matches!(
        raw.minimum_action.as_str(),
        "allow" | "warn" | "sandbox-required"
    ) {
        return raw;
    }
    let Some(command) = super::super::extract_generic_signals(payload)
        .ok()
        .filter(|signals| !is_proven_patch(signals.tool_name.as_deref(), &raw))
        .and_then(|signals| signals.command)
        .filter(|command| may_defer(command))
    else {
        return raw;
    };
    let Some(projections) = later_text_written_out(&command) else {
        return unresolved(raw);
    };
    let mut verdict = raw;
    for projected in projections {
        let judged = judge(&super::super::payload_with_command(payload, &command, &projected));
        let launches = strictness(&judged) != SANDBOXED
            || strictness(&verdict) == SANDBOXED
            || super::super::chain_literals::launch::launches_as_judged(&judged, &command, context);
        verdict = compose(verdict, judged, launches);
    }
    verdict
}

fn unresolved(raw: PreToolResultV1) -> PreToolResultV1 {
    if strictness(&raw) == SANDBOXED {
        return containment_conflict(raw);
    }
    super::super::result::generic_result(raw.action, "review", REVIEW_CODE, REVIEW_REASON)
}

/// Containment and an approval requirement cannot be collapsed to either one:
/// the former may not run the unread text, and the latter may run uncontained.
/// Until a combined route is proved, the call is a terminal refusal.
fn compose(raw: PreToolResultV1, judged: PreToolResultV1, launches: bool) -> PreToolResultV1 {
    let old = strictness(&raw);
    let new = strictness(&judged);
    if (old == SANDBOXED && matches!(new, REVIEW | REAPPROVAL))
        || (new == SANDBOXED && matches!(old, REVIEW | REAPPROVAL))
        || (new == SANDBOXED && old < SANDBOXED && !launches)
    {
        return containment_conflict(raw);
    }
    if new <= old && !(raw.reason_code == CONFLICT_CODE && judged.minimum_action == "block") {
        return raw;
    }
    // Keep the original action identity, not that of a projected command.
    PreToolResultV1 {
        action: raw.action,
        ..judged
    }
}

fn containment_conflict(mut raw: PreToolResultV1) -> PreToolResultV1 {
    raw.minimum_action = "block".into();
    raw.policy_action = "block".into();
    raw.decision = "deny".into();
    raw.explicitly_benign = false;
    raw.reason_code = CONFLICT_CODE.into();
    raw.reason = CONFLICT_REASON.into();
    raw
}

/// Codex patch text goes into files rather than the shell.
fn is_proven_patch(tool: Option<&str>, raw: &PreToolResultV1) -> bool {
    tool == Some("apply_patch") && raw.reason_code == "native_exact_safe_file_write"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pretool::generic::result::{generic_action, generic_result};
    use guard_contracts::{PreToolActionTypeV1, PreToolOperationV1};

    fn verdict(minimum: &str, reason: &str) -> PreToolResultV1 {
        generic_result(
            generic_action(
                "claude-code",
                "PreToolUse",
                PreToolActionTypeV1::Command,
                PreToolOperationV1::Execute,
                false,
                false,
            ),
            minimum,
            reason,
            "synthetic deferred floor",
        )
    }

    fn assert_hard(result: &PreToolResultV1, reason: &str) {
        assert_eq!(result.minimum_action, "block");
        assert_eq!(result.policy_action, "block");
        assert_eq!(result.decision, "deny");
        assert!(!result.explicitly_benign);
        assert_eq!(result.reason_code, reason);
    }

    #[test]
    fn mandatory_containment_conflicts_have_no_approvable_floor() {
        for review in ["review", "require-reapproval"] {
            for launches in [false, true] {
                let raw = verdict("sandbox-required", "raw-sandbox");
                let result = compose(raw, verdict(review, "projected-review"), launches);
                assert_hard(&result, CONFLICT_CODE);
                let raw = verdict(review, "prior-projection");
                let result = compose(raw, verdict("sandbox-required", "later-sandbox"), launches);
                assert_hard(&result, CONFLICT_CODE);
            }
        }
        for raw in ["allow", "warn"] {
            let result = compose(
                verdict(raw, "raw"),
                verdict("sandbox-required", "projected"),
                false,
            );
            assert_hard(&result, CONFLICT_CODE);
            let result = compose(
                verdict(raw, "raw"),
                verdict("sandbox-required", "projected"),
                true,
            );
            assert_eq!(result.minimum_action, "sandbox-required");
            assert_eq!(result.reason_code, "projected");
        }
    }

    #[test]
    fn unread_deferred_text_cannot_turn_mandatory_containment_into_review() {
        let result = unresolved(verdict("sandbox-required", "raw-sandbox"));
        assert_hard(&result, CONFLICT_CODE);
        for raw in ["allow", "warn"] {
            let result = unresolved(verdict(raw, "raw"));
            assert_eq!(result.minimum_action, "review");
            assert_eq!(result.reason_code, REVIEW_CODE);
        }
    }

    #[test]
    fn explicit_hard_refusal_and_safe_contained_floor_stay_intact() {
        for later in [
            "allow",
            "warn",
            "review",
            "require-reapproval",
            "sandbox-required",
            "block",
        ] {
            let result = compose(verdict("block", "raw-hard"), verdict(later, "later"), false);
            assert_hard(&result, "raw-hard");
        }
        for raw in ["allow", "warn", "review", "require-reapproval", "sandbox-required"] {
            let result = compose(verdict(raw, "raw"), verdict("block", "later-hard"), false);
            assert_hard(&result, "later-hard");
        }
        let conflict = unresolved(verdict("sandbox-required", "raw-sandbox"));
        assert_hard(&compose(conflict, verdict("block", "later-hard"), false), "later-hard");
        for later in ["allow", "warn", "sandbox-required"] {
            let result = compose(
                verdict("sandbox-required", "raw-sandbox"),
                verdict(later, "later"),
                true,
            );
            assert_eq!(result.minimum_action, "sandbox-required");
            assert_eq!(result.reason_code, "raw-sandbox");
        }
    }
}
