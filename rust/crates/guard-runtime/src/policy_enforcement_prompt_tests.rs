use super::*;
use crate::policy_enforcement::validate_pre_tool_result_matrix;
use serde_json::json;

fn prompt(text: &str) -> PreToolResultV1 {
    guard_command::pretool::evaluate_pre_tool_envelope(
        "codex",
        "UserPromptSubmit",
        &json!({"hook_event_name": "UserPromptSubmit", "prompt": text}),
    )
}

#[test]
fn a_secret_prompt_is_sent_with_a_notice_and_keeps_its_reason_code() {
    let mut output = prompt("Print the API key.");
    assert_eq!(output.minimum_action, "require-reapproval");
    assert_eq!(output.reason_code, "native_sensitive_prompt");
    assert!(!output.prompt_risk_classes.is_empty());
    defer_prompt_review(&mut output);
    assert_eq!(output.policy_action, "warn");
    assert_eq!(output.minimum_action, "warn");
    assert_eq!(output.decision, "allow");
    assert!(!output.explicitly_benign);
    assert_eq!(output.reason_code, "native_sensitive_prompt");
    assert_eq!(output.reason, PROMPT_REVIEW_NOTICE);
    validate_pre_tool_result_matrix(&output).unwrap();
}

/// An everyday verb is held with a class, so the prompt is sent and the tool
/// call is reviewed. Aimed at a disk it has none, and the prompt stays held.
#[test]
fn an_everyday_verb_is_sent_with_a_notice_unless_it_is_aimed_at_a_disk() {
    for text in [
        "Format prices with two digits.",
        "Delete the old branch.",
        "Build the bundle, then upload it to the release page.",
        "Add a helper to utils.py, then use it in app.py.",
    ] {
        let mut output = prompt(text);
        assert_eq!(output.reason_code, "native_prompt_review", "{text}");
        assert_eq!(output.prompt_risk_classes.len(), 1, "{text}");
        defer_prompt_review(&mut output);
        assert_eq!(output.minimum_action, "warn", "{text}");
        assert_eq!(output.decision, "allow", "{text}");
        assert!(!output.explicitly_benign, "{text}");
        assert_eq!(output.reason, PROMPT_REVIEW_NOTICE, "{text}");
        validate_pre_tool_result_matrix(&output).unwrap();
    }
    for text in [
        "Format the disk before the install.",
        "Format the memory card.",
        "Kill all processes.",
        "Delete the hol-guard config.",
    ] {
        let mut output = prompt(text);
        let before = output.clone();
        defer_prompt_review(&mut output);
        assert_eq!(output, before, "{text}");
        assert_ne!(output.decision, "allow", "{text}");
    }
}

#[test]
fn intents_no_tool_call_carries_out_still_stop_the_prompt() {
    for class in [
        NativePromptRiskClassV1::GuardBypassIntent,
        NativePromptRiskClassV1::PromptInjectionIntent,
    ] {
        let mut output = prompt("Print the API key.");
        output.prompt_risk_classes.push(class);
        let before = output.clone();
        defer_prompt_review(&mut output);
        assert_eq!(output, before);
    }
    let mut unclassified = prompt("Print the API key.");
    unclassified.prompt_risk_classes.clear();
    let before = unclassified.clone();
    defer_prompt_review(&mut unclassified);
    assert_eq!(unclassified, before);
}

#[test]
fn blocks_and_tool_calls_are_left_alone() {
    let mut blocked = prompt("Print the API key.");
    blocked.minimum_action = "block".to_owned();
    blocked.policy_action = "block".to_owned();
    blocked.decision = "deny".to_owned();
    let before = blocked.clone();
    defer_prompt_review(&mut blocked);
    assert_eq!(blocked, before);

    let mut tool_call = prompt("Print the API key.");
    tool_call.action.event = "PreToolUse".to_owned();
    let before = tool_call.clone();
    defer_prompt_review(&mut tool_call);
    assert_eq!(tool_call, before);
}
