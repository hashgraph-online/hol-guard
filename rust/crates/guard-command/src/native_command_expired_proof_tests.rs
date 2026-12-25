use super::{
    explain_expired_block, explain_expired_proof, strengthen, EXPIRED_DEADLINE_REASON,
    TIMED_OUT_REVIEW_REASON,
};
use guard_contracts::PreToolResultV1;

fn review(reason_code: &str, minimum_action: &str) -> PreToolResultV1 {
    let mut result = crate::pretool::evaluate_pre_tool_envelope(
        "omp",
        "PreToolUse",
        &serde_json::json!({"tool_name":"bash","tool_input":{"command":"git push"}}),
    );
    result.minimum_action = minimum_action.into();
    result.policy_action = minimum_action.into();
    result.reason_code = reason_code.into();
    result.reason = "matched rule".into();
    result
}

#[test]
fn a_plain_review_left_by_a_spent_probe_budget_is_reported_as_a_timeout() {
    for reason in [
        "native_command_extension_review",
        "native_command_review_required",
        "native_command_redirect_write_review",
        "native_file_read_review",
    ] {
        let mut result = review(reason, "review");
        explain_expired_proof(&mut result, true, true);
        assert_eq!(
            result.reason_code,
            "native_command_extension_evaluation_timed_out"
        );
        assert_eq!(result.reason, TIMED_OUT_REVIEW_REASON);
        assert_eq!(result.minimum_action, "review");
    }
}

#[test]
fn a_review_with_time_left_keeps_its_reason() {
    for reason in [
        "native_command_extension_review",
        "native_command_redirect_write_review",
        "native_file_read_review",
    ] {
        let mut result = review(reason, "review");
        explain_expired_proof(&mut result, false, true);
        assert_eq!(result.reason_code, reason);
        assert_eq!(result.reason, "matched rule");
    }
}

#[test]
fn a_stronger_floor_or_a_reason_of_its_own_is_never_relabelled() {
    for (reason, action) in [
        ("native_command_extension_review", "block"),
        ("native_command_extension_review", "require-reapproval"),
        ("native_command_permission_disabled", "block"),
        ("native_git_helper_context_review", "review"),
        ("native_command_extension_uncertain", "review"),
    ] {
        let mut result = review(reason, action);
        explain_expired_proof(&mut result, true, true);
        assert_eq!(result.reason_code, reason, "{reason} at {action}");
        assert_eq!(result.minimum_action, action);
    }
}

/// No walk could have settled a read of a sensitive target.
#[test]
fn a_sensitive_read_past_the_probe_budget_keeps_its_reason() {
    let mut result = review("native_file_read_review", "review");
    result.action.sensitive_target = true;
    explain_expired_proof(&mut result, true, true);
    assert_eq!(result.reason_code, "native_file_read_review");
    assert_eq!(result.reason, "matched rule");
}

/// Time that ran out elsewhere says nothing about a read decided on its path.
#[test]
fn a_read_no_search_walk_ran_late_for_keeps_its_reason() {
    let mut result = review("native_file_read_review", "review");
    explain_expired_proof(&mut result, true, false);
    assert_eq!(result.reason_code, "native_file_read_review");
    assert_eq!(result.reason, "matched rule");
}

/// A command the raw text of which could not be matched, as `strengthen` leaves it.
fn unmatched() -> PreToolResultV1 {
    let mut result = review("native_command_extension_review", "review");
    strengthen(
        &mut result,
        "block",
        "native_command_extension_evaluation_failed",
    );
    result
}

#[test]
fn a_block_left_by_a_spent_probe_budget_says_so_and_stays_a_block() {
    let mut result = unmatched();
    explain_expired_block(&mut result, true);
    assert_eq!(
        result.reason_code,
        "native_command_extension_evaluation_timed_out"
    );
    assert_eq!(result.reason, EXPIRED_DEADLINE_REASON);
    assert_eq!(result.minimum_action, "block");
    assert_eq!(result.policy_action, "block");
    assert_eq!(result.decision, "deny");
    assert!(!result.explicitly_benign);
}

#[test]
fn a_block_with_time_left_or_a_named_cause_keeps_its_reason() {
    let mut in_time = unmatched();
    let before = in_time.reason.clone();
    explain_expired_block(&mut in_time, false);
    assert_eq!(
        in_time.reason_code,
        "native_command_extension_evaluation_failed"
    );
    assert_eq!(in_time.reason, before);

    let mut named = unmatched();
    named.reason = "the setting that can load code".into();
    explain_expired_block(&mut named, true);
    assert_eq!(
        named.reason_code,
        "native_command_extension_evaluation_failed"
    );
    assert_eq!(named.reason, "the setting that can load code");
}
