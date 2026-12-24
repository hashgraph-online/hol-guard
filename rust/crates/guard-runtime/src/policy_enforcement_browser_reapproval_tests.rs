//! BPN-T004: a browser review that only the shipped unreviewed-tool setting raised says so, and any
//! other raise keeps the generic reapproval.

use super::*;

const CLICK: &str = "mcp__playwright__browser_click";
const SHIPPED: &str = "require-reapproval";
const BROWSER: &str = "native_browser_reapproval_required";

fn click(
    setting: &str,
    tool: &str,
    tune: impl FnOnce(&mut EffectiveNativePolicyV3, &mut PreToolResultV1),
) -> PreToolResultV1 {
    let input = json!({"element": "Next page", "target": "e4"});
    decide(setting, "codex", tool, input, tune)
}

#[test]
fn the_shipped_setting_names_the_browser_review_it_raised() {
    let output = click(SHIPPED, CLICK, |_, _| {});
    assert_eq!(output.minimum_action, "require-reapproval");
    assert_eq!(output.decision, "deny");
    assert_eq!(output.reason_code, BROWSER);
}

#[test]
fn any_other_reason_to_ask_keeps_the_generic_reapproval() {
    // A tool no driver profile names.
    let other = click(SHIPPED, "mcp__notes__save_note", |_, _| {});
    assert_eq!(other.minimum_action, "require-reapproval");
    assert_ne!(other.reason_code, BROWSER);
    // A script, which no site grant covers.
    let script = decide(
        SHIPPED,
        "codex",
        "mcp__playwright__browser_evaluate",
        json!({"function": "() => document.cookie"}),
        |_, _| {},
    );
    assert_eq!(script.minimum_action, "require-reapproval");
    assert_ne!(script.reason_code, BROWSER);
    // The user's own setting for the tool.
    let custom = click(SHIPPED, CLICK, |policy, _| {
        policy
            .mcp_tool_actions
            .insert(format!("codex:{CLICK}"), "review".into());
    });
    assert_eq!(custom.minimum_action, "require-reapproval");
    assert_ne!(custom.reason_code, BROWSER);
    // A setting for the AI tool that asks for a reapproval by itself.
    let harness = click(SHIPPED, CLICK, |policy, _| {
        policy
            .harness_actions
            .insert("codex".into(), "require-reapproval".into());
    });
    assert_eq!(harness.minimum_action, "require-reapproval");
    assert_ne!(harness.reason_code, BROWSER);
    // A setting for the AI tool that asks for a plain review, which the shipped setting raises.
    let reviewed = click(SHIPPED, CLICK, |policy, _| {
        policy
            .harness_actions
            .insert("codex".into(), "review".into());
    });
    assert_eq!(reviewed.minimum_action, "require-reapproval");
    assert_ne!(reviewed.reason_code, BROWSER);
    // Another native finding, and a sensitive target.
    let finding = click(SHIPPED, CLICK, |_, result| {
        result.reason_code = "native_browser_debug_port".into();
    });
    assert_ne!(finding.reason_code, BROWSER);
    let sensitive = click(SHIPPED, CLICK, |_, result| {
        result.action.sensitive_target = true;
    });
    assert_ne!(sensitive.reason_code, BROWSER);
}

#[test]
fn a_setting_the_user_chose_is_not_the_shipped_one() {
    let review = click("review", CLICK, |_, _| {});
    assert_eq!(review.reason_code, "native_mcp_tool_review");
    let blocked = click("block", CLICK, |_, _| {});
    assert_eq!(blocked.minimum_action, "block");
    assert_ne!(blocked.reason_code, BROWSER);
}
