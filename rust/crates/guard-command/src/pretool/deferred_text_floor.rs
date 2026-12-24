//! Deferred-text decisions compose without turning mandatory sandboxing into approval.

use guard_contracts::PreToolResultV1;

pub(super) const REVIEW_CODE: &str = "native_shell_deferred_text_review";
const REVIEW_REASON: &str =
    "HOL Guard requires review because this command gives the shell text to run \
     later (`trap`, `alias` or a callback option) that cannot be checked in advance. Run that \
     step as a command of its own instead.";
pub(super) const CONFLICT_CODE: &str = "native_shell_deferred_text_containment_conflict";
const CONFLICT_REASON: &str = "HOL Guard blocked this command because its deferred shell text \
     cannot be checked under the mandatory containment floor. Run the deferred step separately.";
const EXTENSION_TIMEOUT: &str = "native_command_extension_evaluation_timed_out";
const CONTAINMENT_TIMEOUT: &str = "native_shell_deferred_text_containment_timed_out";
const TIMEOUT_REASON: &str = "HOL Guard blocked this command because checking its deferred shell \
     text ran out of time under mandatory containment. Retry the same command when the check \
     can finish.";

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

pub(super) fn sandboxed(result: &PreToolResultV1) -> bool {
    strictness(result) == SANDBOXED
}

pub(super) fn unresolved(raw: PreToolResultV1) -> PreToolResultV1 {
    if strictness(&raw) == SANDBOXED {
        return containment_conflict(raw);
    }
    super::super::result::generic_result(raw.action, "review", REVIEW_CODE, REVIEW_REASON)
}

/// Containment and an approval requirement cannot be collapsed to either one:
/// the former may not run the unread text, and the latter may run uncontained.
/// Until a combined route is proved, the call is a terminal refusal.
pub(super) fn compose(
    raw: PreToolResultV1,
    judged: PreToolResultV1,
    launches: bool,
) -> PreToolResultV1 {
    let old = strictness(&raw);
    let new = strictness(&judged);
    if old == SANDBOXED && new == REVIEW && judged.reason_code == EXTENSION_TIMEOUT {
        let mut denied = containment_conflict(raw);
        denied.reason_code = CONTAINMENT_TIMEOUT.into();
        denied.reason = TIMEOUT_REASON.into();
        return denied;
    }
    // A later real review conflict is not just a spent budget. Keep it final.
    if raw.reason_code == CONTAINMENT_TIMEOUT
        && matches!(new, REVIEW | REAPPROVAL)
        && judged.reason_code != EXTENSION_TIMEOUT
    {
        return containment_conflict(raw);
    }
    if (old == SANDBOXED && matches!(new, REVIEW | REAPPROVAL))
        || (new == SANDBOXED && matches!(old, REVIEW | REAPPROVAL))
        || (new == SANDBOXED && old < SANDBOXED && !launches)
    {
        return containment_conflict(raw);
    }
    let deferred_refusal = matches!(
        raw.reason_code.as_str(),
        CONFLICT_CODE | CONTAINMENT_TIMEOUT
    );
    if new <= old && !(deferred_refusal && judged.minimum_action == "block") {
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
    fn projection_timeout_preserves_a_terminal_floor_and_cannot_mask_a_real_refusal() {
        let timed_out = || {
            compose(
                verdict("sandbox-required", "raw-sandbox"),
                verdict("review", EXTENSION_TIMEOUT),
                false,
            )
        };
        assert_hard(&timed_out(), CONTAINMENT_TIMEOUT);
        assert_hard(
            &compose(timed_out(), verdict("block", "later-hard"), false),
            "later-hard",
        );
        assert_hard(
            &compose(timed_out(), verdict("review", "later-review"), false),
            CONFLICT_CODE,
        );
        assert_hard(
            &compose(
                verdict("block", "raw-hard"),
                verdict("review", EXTENSION_TIMEOUT),
                false,
            ),
            "raw-hard",
        );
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
        for raw in [
            "allow",
            "warn",
            "review",
            "require-reapproval",
            "sandbox-required",
        ] {
            let result = compose(verdict(raw, "raw"), verdict("block", "later-hard"), false);
            assert_hard(&result, "later-hard");
        }
        let conflict = unresolved(verdict("sandbox-required", "raw-sandbox"));
        assert_hard(
            &compose(conflict, verdict("block", "later-hard"), false),
            "later-hard",
        );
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
